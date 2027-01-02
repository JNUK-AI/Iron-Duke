#pragma once

#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief POSIX.1-2024 inodes, B+tree directories, sparse files, streams, paths, portals, and reflinks.
namespace ironduke::posix {

/// @brief Fixed wire size in bytes of the `POSIX` inode header region.
inline constexpr size_t kInodeHeaderBytes = 128U;

/// @brief Maximum inline payload bytes stored directly inside one inode wire record.
inline constexpr size_t kInodeInlineCapacity = 256U;

/// @brief Byte offset of the trailing `32 B` `BLAKE3` inode digest inside `416 B`.
inline constexpr size_t kInodeDigestOffset = 384U;

/// @brief Total wire byte width of one encoded `POSIX` inode record (`128 + 256 + 32`).
inline constexpr size_t kInodeWireBytes = 416U;

/// @brief Wire magic identifying an `Iron Duke` `POSIX` inode record (`"IDIN"`).
inline constexpr uint32_t kInodeMagic = 0x4944494EU;

/// @brief Wire format version for `POSIX` inode records.
inline constexpr uint32_t kInodeVersion = 1U;

/// @brief Maximum legal nanosecond field inside a `NanoTimestamp` (`1 s - 1 ns`).
inline constexpr uint32_t kMaxNanoseconds = 999999999U;

/// @brief Legal `POSIX.1-2024` permission and special mode bit mask.
inline constexpr uint32_t kPosixModeMask = 0x0FFFU;

/// @brief Supported `POSIX.1-2024` node kinds encoded inside inode records.
/// @satisfies REQ-ID-004-01
enum class PosixNodeKind : uint8_t {
    /// @brief Regular byte-stream file node.
    Regular = 1U,
    /// @brief Directory node indexing child names.
    Directory = 2U,
    /// @brief Symbolic link holding a target path string.
    Symlink = 3U,
    /// @brief Named pipe (`FIFO`) node.
    Fifo = 4U,
    /// @brief Subvolume portal attachment directory.
    Portal = 5U,
};

/// @brief Status codes emitted by `POSIX` inode encoding and decoding.
/// @satisfies REQ-ID-004-01
enum class InodeStatus : uint8_t {
    /// @brief Operation completed cleanly.
    Ok = 0U,
    /// @brief Inode fields violated mode, kind, inline, or timestamp bounds.
    InvalidArgs = 1U,
    /// @brief Wire header, padding, or `BLAKE3` digest check failed.
    CorruptWire = 2U,
};

/// @brief Strongly typed `64`-bit `POSIX` inode identifier.
/// @satisfies REQ-ID-004-01
struct InodeId {
    /// @brief Unique non-zero `64`-bit inode number within a subvolume.
    uint64_t value { 0ULL };
};

static_assert(sizeof(InodeId) == 8U, "InodeId must equal 8 B");

/// @brief Fixed `16 B` nanosecond timestamp pairing signed seconds and sub-second offset.
/// @satisfies REQ-ID-004-01
struct NanoTimestamp {
    /// @brief Signed seconds since the Unix epoch.
    int64_t seconds { 0LL };
    /// @brief Sub-second offset inside `0..999999999`.
    uint32_t nanoseconds { 0U };
    /// @brief Reserved padding bytes that equal zero on wire.
    uint32_t reserved { 0U };
};

static_assert(sizeof(NanoTimestamp) == 16U, "NanoTimestamp must equal 16 B");

/// @brief In-memory `POSIX.1-2024` inode record with four nanosecond timestamps.
/// @satisfies REQ-ID-004-01
struct InodeRecord {
    /// @brief Unique non-zero `64`-bit inode identifier.
    InodeId id { };
    /// @brief Owning `64`-bit subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Hard-link reference count.
    uint64_t linkCount { 0ULL };
    /// @brief Logical file length in bytes.
    uint64_t byteLength { 0ULL };
    /// @brief Monotonic commit generation of this inode snapshot.
    uint64_t generation { 1ULL };
    /// @brief Permission and special bits masked by `kPosixModeMask`.
    uint32_t mode { 420U };
    /// @brief Owning user identifier.
    uint32_t ownerUid { 0U };
    /// @brief Owning group identifier.
    uint32_t ownerGid { 0U };
    /// @brief Node kind discriminant (`1..5`).
    PosixNodeKind kind { PosixNodeKind::Regular };
    /// @brief True when bytes `0..inlineLength-1` reside inline inside this record.
    bool hasInlineData { false };
    /// @brief Active inline payload byte count (`<= 256 B`).
    uint16_t inlineLength { 0U };
    /// @brief Last data access timestamp.
    NanoTimestamp accessTime { };
    /// @brief Last data modification timestamp.
    NanoTimestamp modifyTime { };
    /// @brief Last inode metadata status change timestamp.
    NanoTimestamp changeTime { };
    /// @brief Immutable inode creation timestamp.
    NanoTimestamp birthTime { };
    /// @brief Inline payload bytes for small files up to `256 B`.
    uint8_t inlineBytes[kInodeInlineCapacity] { };
};

/// @brief Fixed `416 B` wire representation of one `POSIX` inode record.
/// @satisfies REQ-ID-004-01
struct InodeWire {
    /// @brief Serialised little-endian header, inline payload, and `BLAKE3` digest.
    uint8_t bytes[kInodeWireBytes] { };
};

static_assert(sizeof(InodeWire) == 416U, "InodeWire must equal 416 B");

/// @brief Validate sub-second bounds and zero reserved field of a timestamp.
/// @satisfies REQ-ID-004-01
/// @param ts Candidate nanosecond timestamp.
/// @return True when nanoseconds stay within `0..999999999` and reserved equals zero.
[[nodiscard]] constexpr bool isValidNanoTimestamp(const NanoTimestamp& ts) noexcept
{
    return (ts.nanoseconds <= kMaxNanoseconds) && (ts.reserved == 0U);
}

/// @brief Validate inode identity, node kind, mode mask, inline length, and timestamps.
/// @satisfies REQ-ID-004-01
/// @param record Candidate inode record.
/// @return True when all fields satisfy `POSIX` wire invariants.
// clean-allow: CC-004
[[nodiscard]] constexpr bool isValidInodeRecord(const InodeRecord& record) noexcept
{
    const uint32_t kindVal = static_cast<uint32_t>(record.kind);
    const bool idOk        = (record.id.value >= 1ULL) && (record.subvolumeId >= 1ULL) && (record.generation >= 1ULL);
    const bool kindOk      = (kindVal >= static_cast<uint32_t>(PosixNodeKind::Regular))
        && (kindVal <= static_cast<uint32_t>(PosixNodeKind::Portal));
    const bool modeOk   = (record.mode & (~kPosixModeMask)) == 0U;
    const bool inlineOk = (!record.hasInlineData && (record.inlineLength == 0U))
        || (record.hasInlineData && (static_cast<size_t>(record.inlineLength) <= kInodeInlineCapacity));
    const bool timesOk = isValidNanoTimestamp(record.accessTime) && isValidNanoTimestamp(record.modifyTime)
        && isValidNanoTimestamp(record.changeTime) && isValidNanoTimestamp(record.birthTime);
    return idOk && kindOk && modeOk && inlineOk && timesOk;
}

/// @brief Serialise a validated inode record and trailing `BLAKE3` digest into `416 B`.
/// @satisfies REQ-ID-004-01
/// @param record Validated source inode record.
/// @param outWire Destination `416 B` wire buffer.
/// @return `InodeStatus::Ok` or `InvalidArgs`.
[[nodiscard]] constexpr InodeStatus encodeInode(const InodeRecord& record, InodeWire& outWire) noexcept
{
    if (!isValidInodeRecord(record)) {
        return InodeStatus::InvalidArgs;
    }
    for (size_t i = 0U; i < kInodeWireBytes; ++i) {
        outWire.bytes[i] = 0U;
    }
    auto writeLe64 = [&](size_t off, uint64_t val) constexpr noexcept {
        for (size_t b = 0U; b < 8U; ++b) {
            outWire.bytes[off + b] = static_cast<uint8_t>((val >> (b * 8U)) & 0xFFULL);
        }
    };
    const uint64_t flags = static_cast<uint64_t>(static_cast<uint32_t>(record.kind))
        | (record.hasInlineData ? 0x100ULL : 0ULL) | (static_cast<uint64_t>(record.inlineLength) << 16U);
    writeLe64(0U, static_cast<uint64_t>(kInodeMagic) | (static_cast<uint64_t>(kInodeVersion) << 32U));
    writeLe64(8U, record.id.value);
    writeLe64(16U, record.subvolumeId);
    writeLe64(24U, record.linkCount);
    writeLe64(32U, record.byteLength);
    writeLe64(40U, record.generation);
    writeLe64(48U, static_cast<uint64_t>(record.mode) | (static_cast<uint64_t>(record.ownerUid) << 32U));
    writeLe64(56U, static_cast<uint64_t>(record.ownerGid) | (flags << 32U));
    writeLe64(64U, static_cast<uint64_t>(record.accessTime.seconds));
    writeLe64(72U, static_cast<uint64_t>(record.accessTime.nanoseconds));
    writeLe64(80U, static_cast<uint64_t>(record.modifyTime.seconds));
    writeLe64(88U, static_cast<uint64_t>(record.modifyTime.nanoseconds));
    writeLe64(96U, static_cast<uint64_t>(record.changeTime.seconds));
    writeLe64(104U, static_cast<uint64_t>(record.changeTime.nanoseconds));
    writeLe64(112U, static_cast<uint64_t>(record.birthTime.seconds));
    writeLe64(120U, static_cast<uint64_t>(record.birthTime.nanoseconds));
    for (size_t i = 0U; i < static_cast<size_t>(record.inlineLength); ++i) {
        outWire.bytes[kInodeHeaderBytes + i] = record.inlineBytes[i];
    }
    const security::Digest256 digest = security::hashBytes(outWire.bytes, kInodeDigestOffset);
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outWire.bytes[kInodeDigestOffset + b] = digest.bytes[b];
    }
    return InodeStatus::Ok;
}

/// @brief Decode and digest-verify a `416 B` `POSIX` inode wire buffer.
/// @satisfies REQ-ID-004-01
/// @param wire Candidate `416 B` inode wire buffer.
/// @param outRecord Output inode record populated on success.
/// @return `InodeStatus::Ok` or `CorruptWire`.
// clean-allow: CC-001
[[nodiscard]] constexpr InodeStatus decodeInode(const InodeWire& wire, InodeRecord& outRecord) noexcept
{
    security::Digest256 stored { };
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        stored.bytes[b] = wire.bytes[kInodeDigestOffset + b];
    }
    if (!security::constantTimeDigestEqual(stored, security::hashBytes(wire.bytes, kInodeDigestOffset))) {
        return InodeStatus::CorruptWire;
    }
    auto readLe64 = [&](size_t off) constexpr noexcept -> uint64_t {
        uint64_t v = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            v = v | (static_cast<uint64_t>(wire.bytes[off + b]) << (b * 8U));
        }
        return v;
    };
    const uint64_t w0 = readLe64(0U);
    if ((static_cast<uint32_t>(w0 & 0xFFFFFFFFULL) != kInodeMagic)
        || (static_cast<uint32_t>(w0 >> 32U) != kInodeVersion)) {
        return InodeStatus::CorruptWire;
    }
    outRecord.id.value    = readLe64(8U);
    outRecord.subvolumeId = readLe64(16U);
    outRecord.linkCount   = readLe64(24U);
    outRecord.byteLength  = readLe64(32U);
    outRecord.generation  = readLe64(40U);
    const uint64_t w6     = readLe64(48U);
    const uint64_t w7     = readLe64(56U);
    outRecord.mode        = static_cast<uint32_t>(w6 & 0xFFFFFFFFULL);
    outRecord.ownerUid    = static_cast<uint32_t>(w6 >> 32U);
    outRecord.ownerGid    = static_cast<uint32_t>(w7 & 0xFFFFFFFFULL);
    const uint32_t flags  = static_cast<uint32_t>(w7 >> 32U);
    if ((flags & 0xFE00U) != 0U) {
        return InodeStatus::CorruptWire;
    }
    outRecord.kind          = static_cast<PosixNodeKind>(flags & 0xFFU);
    outRecord.hasInlineData = (flags & 0x100U) != 0U;
    outRecord.inlineLength  = static_cast<uint16_t>((flags >> 16U) & 0xFFFFU);
    outRecord.accessTime    = { static_cast<int64_t>(readLe64(64U)), static_cast<uint32_t>(readLe64(72U)),
        static_cast<uint32_t>(readLe64(72U) >> 32U) };
    outRecord.modifyTime    = { static_cast<int64_t>(readLe64(80U)), static_cast<uint32_t>(readLe64(88U)),
        static_cast<uint32_t>(readLe64(88U) >> 32U) };
    outRecord.changeTime    = { static_cast<int64_t>(readLe64(96U)), static_cast<uint32_t>(readLe64(104U)),
        static_cast<uint32_t>(readLe64(104U) >> 32U) };
    outRecord.birthTime     = { static_cast<int64_t>(readLe64(112U)), static_cast<uint32_t>(readLe64(120U)),
        static_cast<uint32_t>(readLe64(120U) >> 32U) };
    if (!isValidInodeRecord(outRecord)) {
        return InodeStatus::CorruptWire;
    }
    for (size_t i = static_cast<size_t>(outRecord.inlineLength); i < kInodeInlineCapacity; ++i) {
        if (wire.bytes[kInodeHeaderBytes + i] != 0U) {
            return InodeStatus::CorruptWire;
        }
    }
    for (size_t i = 0U; i < kInodeInlineCapacity; ++i) {
        outRecord.inlineBytes[i] = (i < static_cast<size_t>(outRecord.inlineLength)) ? wire.bytes[kInodeHeaderBytes + i]
                                                                                     : static_cast<uint8_t>(0U);
    }
    return InodeStatus::Ok;
}

} // namespace ironduke::posix
