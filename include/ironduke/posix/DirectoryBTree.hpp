#pragma once

#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief POSIX.1-2024 inodes, B+tree directories, sparse files, streams, paths, portals, and reflinks.
namespace ironduke::posix {

/// @brief Maximum byte length of a single directory entry name (`255 B`).
inline constexpr size_t kMaxNameBytes = 255U;

/// @brief Fixed wire size in bytes of one directory entry record (`288 + 32`).
inline constexpr size_t kDirEntryWireBytes = 320U;

/// @brief Byte offset of the trailing `32 B` `BLAKE3` digest inside a directory entry wire record.
inline constexpr size_t kDirEntryDigestOffset = 288U;

/// @brief Maximum active entries stored inside one bounded directory node.
inline constexpr size_t kMaxDirectoryEntries = 64U;

/// @brief Status codes emitted by directory index validation, lookup, and mutation calls.
/// @satisfies REQ-ID-004-02
enum class DirStatus : uint8_t {
    /// @brief Operation completed cleanly.
    Ok = 0U,
    /// @brief Name violated length, dot, slash, or null byte rules.
    InvalidName = 1U,
    /// @brief Entry name did not exist inside the directory.
    NotFound = 2U,
    /// @brief Identical raw entry name already exists inside the directory.
    AlreadyExists = 3U,
    /// @brief Directory reached `kMaxDirectoryEntries`.
    DirectoryFull = 4U,
    /// @brief Wire digest or decoded entry invariant failed.
    CorruptWire = 5U,
};

/// @brief Directory index entry pairing a `64`-bit `BLAKE3` prefix hash with raw name bytes.
/// @satisfies REQ-ID-004-02
struct DirEntry {
    /// @brief First `64` little-endian bits of the `BLAKE3` hash over `name`.
    uint64_t nameHash { 0ULL };
    /// @brief Target inode identifier referenced by this entry.
    InodeId targetInode { };
    /// @brief Target `POSIX` node kind cached in the directory entry.
    PosixNodeKind kind { PosixNodeKind::Regular };
    /// @brief Active byte length of `name` (`1..255`).
    uint8_t nameLength { 0U };
    /// @brief True while this directory slot holds a live entry.
    bool active { false };
    /// @brief Null-terminated raw entry name bytes used for collision-safe matching.
    char name[kMaxNameBytes + 1U] { };
};

/// @brief Directory container supporting standalone array or `cow::ShadowBTree` backing.
/// @satisfies REQ-ID-004-02
struct DirectoryBTree {
    /// @brief Owning directory inode identifier.
    InodeId dirInode { };
    /// @brief Owning subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Count of currently active entries.
    size_t count { 0U };
    /// @brief Fixed array of directory slots supporting standalone collision coexistence.
    DirEntry entries[kMaxDirectoryEntries] { };
    /// @brief Optional shadow `B+tree` mutation context backing unbounded directory entries.
    cow::ShadowMutationContext* shadowCtx { nullptr };
    /// @brief Active shadow `B+tree` root descriptor when `shadowCtx` is non-null.
    cow::ShadowTreeRoot btreeRoot { };
};

/// @brief Reject empty, oversized, dot, slash-bearing, or null-bearing directory names.
/// @satisfies REQ-ID-004-02
/// @param name Pointer to raw candidate entry name bytes.
/// @param len Byte length of the candidate name.
/// @return True when the name obeys `POSIX` component rules.
[[nodiscard]] constexpr bool isValidEntryName(const char* name, size_t len) noexcept
{
    if ((name == nullptr) || (len == 0U) || (len > kMaxNameBytes)) {
        return false;
    }
    if ((len == 1U) && (name[0] == '.')) {
        return false;
    }
    if ((len == 2U) && (name[0] == '.') && (name[1] == '.')) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        if ((name[i] == '/') || (name[i] == '\0')) {
            return false;
        }
    }
    return true;
}

/// @brief Compute the `64`-bit little-endian `BLAKE3` prefix hash for a directory entry name.
/// @satisfies REQ-ID-004-02
/// @param name Valid entry name bytes.
/// @param len Byte length of `name` (`1..255`).
/// @return `64`-bit digest prefix key, or `0` on invalid input.
[[nodiscard]] constexpr uint64_t hashEntryName(const char* name, size_t len) noexcept
{
    if (!isValidEntryName(name, len)) {
        return 0ULL;
    }
    uint8_t buf[kMaxNameBytes] { };
    for (size_t i = 0U; i < len; ++i) {
        buf[i] = static_cast<uint8_t>(name[i]);
    }
    const security::Digest256 digest = security::hashBytes(buf, len);
    uint64_t key                     = 0ULL;
    for (size_t b = 0U; b < 8U; ++b) {
        key = key | (static_cast<uint64_t>(digest.bytes[b]) << (b * 8U));
    }
    return key;
}

/// @brief Serialise one validated directory entry and trailing `BLAKE3` digest into `320 B`.
/// @satisfies REQ-ID-004-02
/// @param entry Source directory entry.
/// @param outWire Destination `320 B` wire buffer.
/// @return `DirStatus::Ok` or `InvalidName`.
[[nodiscard]] constexpr DirStatus encodeDirEntry(const DirEntry& entry, uint8_t (&outWire)[kDirEntryWireBytes]) noexcept
{
    const size_t len = static_cast<size_t>(entry.nameLength);
    if (!isValidEntryName(entry.name, len) || (entry.targetInode.value == 0ULL)) {
        return DirStatus::InvalidName;
    }
    for (size_t i = 0U; i < kDirEntryWireBytes; ++i) {
        outWire[i] = 0U;
    }
    for (size_t b = 0U; b < 8U; ++b) {
        outWire[b]      = static_cast<uint8_t>((entry.nameHash >> (b * 8U)) & 0xFFULL);
        outWire[8U + b] = static_cast<uint8_t>((entry.targetInode.value >> (b * 8U)) & 0xFFULL);
    }
    outWire[16U] = static_cast<uint8_t>(entry.kind);
    outWire[17U] = entry.nameLength;
    for (size_t i = 0U; i < len; ++i) {
        outWire[32U + i] = static_cast<uint8_t>(entry.name[i]);
    }
    const security::Digest256 digest = security::hashBytes(outWire, kDirEntryDigestOffset);
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outWire[kDirEntryDigestOffset + b] = digest.bytes[b];
    }
    return DirStatus::Ok;
}

/// @brief Return true when reserved header and trailing name padding bytes are zero.
/// @satisfies REQ-ID-004-10
/// @param wire Candidate `320 B` directory entry wire buffer.
/// @param nameLen Declared entry name byte length.
/// @return True when all padding bytes outside `[32, 32 + nameLen)` equal zero.
[[nodiscard]] constexpr bool hasCanonicalDirEntryPadding(
    const uint8_t (&wire)[kDirEntryWireBytes], uint8_t nameLen) noexcept
{
    for (size_t i = 18U; i < kDirEntryDigestOffset; ++i) {
        const bool inName = (i >= 32U) && (i < (32U + static_cast<size_t>(nameLen)));
        if (!inName && (wire[i] != 0U)) {
            return false;
        }
    }
    return true;
}

/// @brief Decode and digest-verify one `320 B` directory entry wire record.
/// @satisfies REQ-ID-004-02
/// @param wire Candidate `320 B` wire buffer.
/// @param outEntry Output entry populated on success.
/// @return `DirStatus::Ok` or `CorruptWire`.
// clean-allow: CC-004
[[nodiscard]] constexpr DirStatus decodeDirEntry(const uint8_t (&wire)[kDirEntryWireBytes], DirEntry& outEntry) noexcept
{
    security::Digest256 stored { };
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        stored.bytes[b] = wire[kDirEntryDigestOffset + b];
    }
    if (!security::constantTimeDigestEqual(stored, security::hashBytes(wire, kDirEntryDigestOffset))) {
        return DirStatus::CorruptWire;
    }
    uint64_t hashVal  = 0ULL;
    uint64_t inodeVal = 0ULL;
    for (size_t b = 0U; b < 8U; ++b) {
        hashVal  = hashVal | (static_cast<uint64_t>(wire[b]) << (b * 8U));
        inodeVal = inodeVal | (static_cast<uint64_t>(wire[8U + b]) << (b * 8U));
    }
    const uint8_t nameLen = wire[17U];
    const uint32_t kVal   = static_cast<uint32_t>(wire[16U]);
    if ((inodeVal == 0ULL) || (kVal < 1U) || (kVal > 5U) || (nameLen == 0U)
        || !hasCanonicalDirEntryPadding(wire, nameLen)) {
        return DirStatus::CorruptWire;
    }
    outEntry.nameHash          = hashVal;
    outEntry.targetInode.value = inodeVal;
    outEntry.kind              = static_cast<PosixNodeKind>(kVal);
    outEntry.nameLength        = nameLen;
    outEntry.active            = true;
    for (size_t i = 0U; i < kMaxNameBytes + 1U; ++i) {
        outEntry.name[i] = (i < static_cast<size_t>(nameLen)) ? static_cast<char>(wire[32U + i]) : '\0';
    }
    if (!isValidEntryName(outEntry.name, static_cast<size_t>(nameLen))
        || (hashVal != hashEntryName(outEntry.name, static_cast<size_t>(nameLen)))) {
        return DirStatus::CorruptWire;
    }
    return DirStatus::Ok;
}

/// @brief Insert a directory entry using hash indexing with exact raw name collision checks.
/// @satisfies REQ-ID-004-02
/// @param dir Target directory index updated in place.
/// @param name Valid entry name string.
/// @param len Entry name byte length (`1..255`).
/// @param target Target inode identifier.
/// @param kind Cached `POSIX` node kind.
/// @return `DirStatus::Ok`, `InvalidName`, `AlreadyExists`, or `DirectoryFull`.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline DirStatus insertDirEntry(
    DirectoryBTree& dir, const char* name, size_t len, InodeId target, PosixNodeKind kind) noexcept
{
    if (!isValidEntryName(name, len) || (target.value == 0ULL)) {
        return DirStatus::InvalidName;
    }
    if (dir.shadowCtx != nullptr) {
        if ((dir.shadowCtx->store == nullptr) || (dir.shadowCtx->allocator == nullptr)) {
            return DirStatus::InvalidName;
        }
        uint8_t buf[kMaxNameBytes] { };
        for (size_t i = 0U; i < len; ++i) {
            buf[i] = static_cast<uint8_t>(name[i]);
        }
        const security::Digest256 dig = security::hashBytes(buf, len);
        uint64_t lo                   = 0ULL;
        uint64_t hi                   = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            lo = lo | (static_cast<uint64_t>(dig.bytes[b]) << (b * 8U));
            hi = hi | (static_cast<uint64_t>(dig.bytes[8U + b]) << (b * 8U));
        }
        const cow::BTreeKey bKey { hi, lo };
        cow::BTreeChildPtr existing { };
        if (cow::lookup(*dir.shadowCtx->store, dir.btreeRoot, bKey, existing) == cow::TreeStatus::Ok) {
            return DirStatus::AlreadyExists;
        }
        const uint64_t meta = (static_cast<uint64_t>(kind) << 8U) | static_cast<uint64_t>(len);
        cow::ShadowTreeRoot nextRoot { };
        const cow::TreeStatus trc
            = cow::insertShadow(*dir.shadowCtx, dir.btreeRoot, { bKey, { meta, target.value, dig } }, nextRoot);
        if (trc != cow::TreeStatus::Ok) {
            return (trc == cow::TreeStatus::CorruptNode) ? DirStatus::CorruptWire : DirStatus::DirectoryFull;
        }
        dir.btreeRoot = nextRoot;
        for (size_t i = 0U; i < kMaxDirectoryEntries; ++i) {
            if (!dir.entries[i].active) {
                dir.entries[i].nameHash    = lo;
                dir.entries[i].targetInode = target;
                dir.entries[i].kind        = kind;
                dir.entries[i].nameLength  = static_cast<uint8_t>(len);
                dir.entries[i].active      = true;
                for (size_t c = 0U; c < kMaxNameBytes + 1U; ++c) {
                    dir.entries[i].name[c] = (c < len) ? name[c] : '\0';
                }
                break;
            }
        }
        ++dir.count;
        return DirStatus::Ok;
    }
    const uint64_t key = hashEntryName(name, len);
    size_t freeSlot    = kMaxDirectoryEntries;
    for (size_t i = 0U; i < kMaxDirectoryEntries; ++i) {
        if (!dir.entries[i].active) {
            if (freeSlot == kMaxDirectoryEntries) {
                freeSlot = i;
            }
            continue;
        }
        if ((dir.entries[i].nameHash == key) && (static_cast<size_t>(dir.entries[i].nameLength) == len)) {
            bool same = true;
            for (size_t c = 0U; c < len; ++c) {
                if (dir.entries[i].name[c] != name[c]) {
                    same = false;
                    break;
                }
            }
            if (same) {
                return DirStatus::AlreadyExists;
            }
        }
    }
    if (freeSlot == kMaxDirectoryEntries) {
        return DirStatus::DirectoryFull;
    }
    dir.entries[freeSlot].nameHash    = key;
    dir.entries[freeSlot].targetInode = target;
    dir.entries[freeSlot].kind        = kind;
    dir.entries[freeSlot].nameLength  = static_cast<uint8_t>(len);
    dir.entries[freeSlot].active      = true;
    for (size_t c = 0U; c < kMaxNameBytes + 1U; ++c) {
        dir.entries[freeSlot].name[c] = (c < len) ? name[c] : '\0';
    }
    ++dir.count;
    return DirStatus::Ok;
}

/// @brief Look up a directory entry matching both `64`-bit hash key and full raw name bytes.
/// @satisfies REQ-ID-004-02
/// @param dir Directory index to query.
/// @param name Target entry name bytes.
/// @param len Byte length of `name`.
/// @param outEntry Output copy populated on exact match.
/// @return `DirStatus::Ok`, `InvalidName`, or `NotFound`.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline DirStatus lookupDirEntry(
    const DirectoryBTree& dir, const char* name, size_t len, DirEntry& outEntry) noexcept
{
    if (!isValidEntryName(name, len)) {
        return DirStatus::InvalidName;
    }
    if (dir.shadowCtx != nullptr) {
        if (dir.shadowCtx->store == nullptr) {
            return DirStatus::NotFound;
        }
        uint8_t buf[kMaxNameBytes] { };
        for (size_t i = 0U; i < len; ++i) {
            buf[i] = static_cast<uint8_t>(name[i]);
        }
        const security::Digest256 dig = security::hashBytes(buf, len);
        uint64_t lo                   = 0ULL;
        uint64_t hi                   = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            lo = lo | (static_cast<uint64_t>(dig.bytes[b]) << (b * 8U));
            hi = hi | (static_cast<uint64_t>(dig.bytes[8U + b]) << (b * 8U));
        }
        cow::BTreeChildPtr val { };
        if (cow::lookup(*dir.shadowCtx->store, dir.btreeRoot, { hi, lo }, val) != cow::TreeStatus::Ok) {
            return DirStatus::NotFound;
        }
        if (!security::constantTimeDigestEqual(val.digest, dig)) {
            return DirStatus::NotFound;
        }
        const uint32_t kindVal = static_cast<uint32_t>((val.blockIdx >> 8U) & 0xFFU);
        const size_t metaLen   = static_cast<size_t>(val.blockIdx & 0xFFU);
        if ((val.generation == 0ULL) || (kindVal < 1U) || (kindVal > 5U) || (metaLen != len)) {
            return DirStatus::CorruptWire;
        }
        outEntry.nameHash    = lo;
        outEntry.targetInode = InodeId { val.generation };
        outEntry.kind        = static_cast<PosixNodeKind>(kindVal);
        outEntry.nameLength  = static_cast<uint8_t>(len);
        outEntry.active      = true;
        for (size_t c = 0U; c < kMaxNameBytes + 1U; ++c) {
            outEntry.name[c] = (c < len) ? name[c] : '\0';
        }
        return DirStatus::Ok;
    }
    const uint64_t key = hashEntryName(name, len);
    for (size_t i = 0U; i < kMaxDirectoryEntries; ++i) {
        if (!dir.entries[i].active) {
            continue;
        }
        const bool lenOk = static_cast<size_t>(dir.entries[i].nameLength) == len;
        if ((dir.entries[i].nameHash == key) && lenOk) {
            bool same = true;
            for (size_t c = 0U; c < len; ++c) {
                if (dir.entries[i].name[c] != name[c]) {
                    same = false;
                    break;
                }
            }
            if (same) {
                outEntry = dir.entries[i];
                return DirStatus::Ok;
            }
        }
    }
    return DirStatus::NotFound;
}

/// @brief Clear the mirrored `entries[]` slot matching `name` and `nameHash`.
/// @satisfies REQ-ID-004-10
/// @param dir Directory index owning the mirrored entries table.
/// @param name Target entry name bytes.
/// @param len Byte length of `name`.
/// @param nameHash Precomputed `64`-bit hash key for `name`.
constexpr void clearMirroredDirEntry(DirectoryBTree& dir, const char* name, size_t len, uint64_t nameHash) noexcept
{
    for (size_t i = 0U; i < kMaxDirectoryEntries; ++i) {
        if (!dir.entries[i].active || (static_cast<size_t>(dir.entries[i].nameLength) != len)
            || (dir.entries[i].nameHash != nameHash)) {
            continue;
        }
        bool same = true;
        for (size_t c = 0U; c < len; ++c) {
            if (dir.entries[i].name[c] != name[c]) {
                same = false;
                break;
            }
        }
        if (same) {
            dir.entries[i].active      = false;
            dir.entries[i].nameHash    = 0ULL;
            dir.entries[i].nameLength  = 0U;
            dir.entries[i].targetInode = { 0ULL };
            return;
        }
    }
}

/// @brief Remove a directory entry matching both hash key and full raw name bytes.
/// @satisfies REQ-ID-004-02
/// @param dir Directory index updated in place.
/// @param name Target entry name bytes.
/// @param len Byte length of `name`.
/// @param outRemoved Optional pointer receiving the removed entry copy.
/// @return `DirStatus::Ok`, `InvalidName`, or `NotFound`.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline DirStatus removeDirEntry(
    DirectoryBTree& dir, const char* name, size_t len, DirEntry* outRemoved = nullptr) noexcept
{
    if (!isValidEntryName(name, len)) {
        return DirStatus::InvalidName;
    }
    if (dir.shadowCtx != nullptr) {
        if ((dir.shadowCtx->store == nullptr) || (dir.shadowCtx->allocator == nullptr)) {
            return DirStatus::NotFound;
        }
        DirEntry found { };
        if (lookupDirEntry(dir, name, len, found) != DirStatus::Ok) {
            return DirStatus::NotFound;
        }
        uint8_t buf[kMaxNameBytes] { };
        for (size_t i = 0U; i < len; ++i) {
            buf[i] = static_cast<uint8_t>(name[i]);
        }
        const security::Digest256 dig = security::hashBytes(buf, len);
        uint64_t lo                   = 0ULL;
        uint64_t hi                   = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            lo = lo | (static_cast<uint64_t>(dig.bytes[b]) << (b * 8U));
            hi = hi | (static_cast<uint64_t>(dig.bytes[8U + b]) << (b * 8U));
        }
        cow::ShadowTreeRoot nextRoot { };
        const cow::TreeStatus trc = cow::removeShadow(*dir.shadowCtx, dir.btreeRoot, { hi, lo }, nextRoot);
        if (trc != cow::TreeStatus::Ok) {
            if (trc == cow::TreeStatus::NotFound) {
                return DirStatus::NotFound;
            }
            if (trc == cow::TreeStatus::OutOfSpace) {
                return DirStatus::DirectoryFull;
            }
            return DirStatus::CorruptWire;
        }
        if (outRemoved != nullptr) {
            *outRemoved = found;
        }
        dir.btreeRoot = nextRoot;
        clearMirroredDirEntry(dir, name, len, lo);
        --dir.count;
        return DirStatus::Ok;
    }
    const uint64_t key = hashEntryName(name, len);
    for (size_t i = 0U; i < kMaxDirectoryEntries; ++i) {
        if (!dir.entries[i].active) {
            continue;
        }
        const bool lenOk = static_cast<size_t>(dir.entries[i].nameLength) == len;
        if ((dir.entries[i].nameHash == key) && lenOk) {
            bool same = true;
            for (size_t c = 0U; c < len; ++c) {
                if (dir.entries[i].name[c] != name[c]) {
                    same = false;
                    break;
                }
            }
            if (same) {
                if (outRemoved != nullptr) {
                    *outRemoved = dir.entries[i];
                }
                dir.entries[i].active      = false;
                dir.entries[i].nameHash    = 0ULL;
                dir.entries[i].nameLength  = 0U;
                dir.entries[i].targetInode = { 0ULL };
                --dir.count;
                return DirStatus::Ok;
            }
        }
    }
    return DirStatus::NotFound;
}

} // namespace ironduke::posix
