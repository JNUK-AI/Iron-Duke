#pragma once

#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Content-addressed deduplication, GGUF tensor alignment, immutable pins, and shared windows.
namespace ironduke::cas {

/// @brief Minimum byte size of one content-addressed chunk (`1` block).
inline constexpr size_t kMinCasBytes = 4096U;

/// @brief Maximum byte size of one content-addressed chunk (`16` blocks).
inline constexpr size_t kMaxCasBytes = 65536U;

/// @brief Maximum logical block count inside one content-addressed chunk.
inline constexpr size_t kMaxCasBlocks = 16U;

/// @brief Bit mask reserving `59` bits for commit generations inside `BTreeChildPtr::generation`.
inline constexpr uint64_t kCasGenerationMask = 0x07FFFFFFFFFFFFFFULL;

/// @brief Fixed wire width in bytes of one serialised content-addressed index entry.
inline constexpr size_t kCasEntryWireBytes = 56U;

/// @brief Status codes returned by content-addressed digest index operations.
/// @satisfies REQ-ID-006-01
enum class CasIndexStatus : uint8_t {
    /// @brief Operation completed without error.
    Ok = 0U,
    /// @brief Chunk byte size or physical extent failed alignment or range checks.
    InvalidExtent = 1U,
    /// @brief Requested digest did not exist inside the index tree.
    NotFound = 2U,
    /// @brief Identical digest and extent already resided in the index tree.
    AlreadyIndexed = 3U,
    /// @brief Truncated `128`-bit tree key collided with a different full digest.
    KeyCollision = 4U,
    /// @brief Underlying shadow `B+tree` lookup or insertion failed.
    TreeFailure = 5U,
    /// @brief Serialised entry wire buffer failed structural validation.
    CorruptWire = 6U,
};

/// @brief Content-addressed index entry binding a `256`-bit `BLAKE3` digest to one extent.
/// @satisfies REQ-ID-006-01
struct CasEntry {
    /// @brief Full `256`-bit `BLAKE3` content digest.
    security::Digest256 digest { };
    /// @brief Contiguous physical extent storing the verified chunk blocks.
    cow::ExtentRange extent { };
    /// @brief Exact chunk byte length inside `[4096 B, 65536 B]`.
    size_t byteLength { 0U };
    /// @brief Commit generation recorded when the chunk entered the `CAS` index.
    uint64_t generation { 0ULL };
};

/// @brief Fixed `56 B` little-endian wire encoding of one `CasEntry`.
/// @satisfies REQ-ID-006-01
struct CasEntryWire {
    /// @brief Serialised `32 B` digest followed by `startBlock`, `blockCount`, and `byteLength`.
    uint8_t bytes[kCasEntryWireBytes] { };
};

static_assert(sizeof(CasEntryWire) == 56U, "CasEntryWire must equal 56 B");

/// @brief Copy-on-write `B+tree` root tracking indexed content-addressed chunks.
/// @satisfies REQ-ID-006-01
struct CasDigestIndex {
    /// @brief Current immutable shadow `B+tree` root descriptor.
    cow::ShadowTreeRoot treeRoot { };
    /// @brief Count of distinct indexed content-addressed entries.
    size_t entryCount { 0U };
};

/// @brief Validate chunk size bounds, `4096 B` alignment, and physical extent consistency.
/// @satisfies REQ-ID-006-01
/// @param entry Candidate content-addressed index entry.
/// @return True when byte length and extent satisfy `CAS` index bounds.
[[nodiscard]] constexpr bool isValidCasExtent(const CasEntry& entry) noexcept
{
    const size_t blockBytes = static_cast<size_t>(disk::kBlockBytes);
    if ((entry.byteLength < kMinCasBytes) || (entry.byteLength > kMaxCasBytes)) {
        return false;
    }
    if ((entry.byteLength % blockBytes) != 0U) {
        return false;
    }
    const uint64_t expectedBlocks = static_cast<uint64_t>(entry.byteLength / blockBytes);
    if ((expectedBlocks == 0ULL) || (expectedBlocks > static_cast<uint64_t>(kMaxCasBlocks))) {
        return false;
    }
    if ((entry.extent.startBlock < cow::kFirstAllocatableBlock) || (entry.extent.blockCount != expectedBlocks)) {
        return false;
    }
    return entry.extent.startBlock <= (UINT64_MAX - entry.extent.blockCount);
}

/// @brief Look up a `256`-bit `BLAKE3` digest inside the copy-on-write `CAS` index tree.
/// @satisfies REQ-ID-006-01
/// @param index Index state holding the current shadow `B+tree` root.
/// @param store Backing block store containing committed and shadow nodes.
/// @param digest Target `256`-bit `BLAKE3` content digest.
/// @param outEntry Output entry populated on exact full-digest match.
/// @return `CasIndexStatus::Ok`, `NotFound`, `KeyCollision`, `InvalidExtent`, or `TreeFailure`.
[[nodiscard]] constexpr CasIndexStatus findDigest(const CasDigestIndex& index, const cow::ShadowBlockStore& store,
    const security::Digest256& digest, CasEntry& outEntry) noexcept
{
    cow::BTreeKey key { };
    for (size_t b = 0U; b < 8U; ++b) {
        key.objectId = key.objectId | (static_cast<uint64_t>(digest.bytes[b]) << (b * 8U));
        key.offset   = key.offset | (static_cast<uint64_t>(digest.bytes[8U + b]) << (b * 8U));
    }
    cow::BTreeChildPtr foundPtr { };
    const cow::TreeStatus rc = cow::lookup(store, index.treeRoot, key, foundPtr);
    if (rc == cow::TreeStatus::NotFound) {
        return CasIndexStatus::NotFound;
    }
    if (rc != cow::TreeStatus::Ok) {
        return CasIndexStatus::TreeFailure;
    }
    if (!security::constantTimeDigestEqual(foundPtr.digest, digest)) {
        return CasIndexStatus::KeyCollision;
    }
    const uint64_t blockCount = foundPtr.generation >> 59U;
    const uint64_t generation = foundPtr.generation & kCasGenerationMask;
    if ((blockCount == 0ULL) || (blockCount > static_cast<uint64_t>(kMaxCasBlocks)) || (generation == 0ULL)) {
        return CasIndexStatus::InvalidExtent;
    }
    const size_t byteLen = static_cast<size_t>(blockCount * static_cast<uint64_t>(disk::kBlockBytes));
    CasEntry candidate { digest, { foundPtr.blockIdx, blockCount }, byteLen, generation };
    if (!isValidCasExtent(candidate)) {
        return CasIndexStatus::InvalidExtent;
    }
    outEntry = candidate;
    return CasIndexStatus::Ok;
}

/// @brief Insert a verified digest-to-extent mapping into the copy-on-write `CAS` index tree.
/// @satisfies REQ-ID-006-01
/// @param index Index state updated on successful shadow insertion.
/// @param ctx Shadow mutation context providing store, allocator, and generation guards.
/// @param entry Validated content-addressed entry to index.
/// @return `CasIndexStatus::Ok` or fail-closed insertion error.
[[nodiscard]] inline CasIndexStatus insertDigest(
    CasDigestIndex& index, cow::ShadowMutationContext& ctx, const CasEntry& entry) noexcept
{
    if ((ctx.store == nullptr) || (ctx.allocator == nullptr) || !isValidCasExtent(entry) || (ctx.nextGeneration == 0ULL)
        || (ctx.nextGeneration > kCasGenerationMask)) {
        return CasIndexStatus::InvalidExtent;
    }
    cow::BTreeKey key { };
    for (size_t b = 0U; b < 8U; ++b) {
        key.objectId = key.objectId | (static_cast<uint64_t>(entry.digest.bytes[b]) << (b * 8U));
        key.offset   = key.offset | (static_cast<uint64_t>(entry.digest.bytes[8U + b]) << (b * 8U));
    }
    cow::BTreeChildPtr existingPtr { };
    const cow::TreeStatus findRc = cow::lookup(*ctx.store, index.treeRoot, key, existingPtr);
    if (findRc == cow::TreeStatus::Ok) {
        return security::constantTimeDigestEqual(existingPtr.digest, entry.digest) ? CasIndexStatus::AlreadyIndexed
                                                                                   : CasIndexStatus::KeyCollision;
    }
    if (findRc != cow::TreeStatus::NotFound) {
        return CasIndexStatus::TreeFailure;
    }
    const uint64_t packedMeta = (entry.extent.blockCount << 59U) | (ctx.nextGeneration & kCasGenerationMask);
    cow::BTreeNodeEntry nodeEntry { key, { entry.extent.startBlock, packedMeta, entry.digest } };
    cow::ShadowTreeRoot nextRoot { };
    if (cow::insertShadow(ctx, index.treeRoot, nodeEntry, nextRoot) != cow::TreeStatus::Ok) {
        return CasIndexStatus::TreeFailure;
    }
    index.treeRoot = nextRoot;
    ++index.entryCount;
    return CasIndexStatus::Ok;
}

/// @brief Remove an exact `256`-bit `BLAKE3` digest entry from the `CAS` index tree.
/// @satisfies REQ-ID-006-01
/// @param index Index state updated on successful shadow removal.
/// @param ctx Shadow mutation context providing store, allocator, and generation guards.
/// @param digest Exact `256`-bit `BLAKE3` content digest to remove.
/// @return `CasIndexStatus::Ok`, `InvalidExtent`, `NotFound`, `KeyCollision`, or `TreeFailure`.
[[nodiscard]] inline CasIndexStatus removeDigest(
    CasDigestIndex& index, cow::ShadowMutationContext& ctx, const security::Digest256& digest) noexcept
{
    if ((ctx.store == nullptr) || (ctx.allocator == nullptr)) {
        return CasIndexStatus::InvalidExtent;
    }
    cow::BTreeKey key { };
    for (size_t b = 0U; b < 8U; ++b) {
        key.objectId = key.objectId | (static_cast<uint64_t>(digest.bytes[b]) << (b * 8U));
        key.offset   = key.offset | (static_cast<uint64_t>(digest.bytes[8U + b]) << (b * 8U));
    }
    cow::BTreeChildPtr existingPtr { };
    const cow::TreeStatus findRc = cow::lookup(*ctx.store, index.treeRoot, key, existingPtr);
    if (findRc == cow::TreeStatus::NotFound) {
        return CasIndexStatus::NotFound;
    }
    if (findRc != cow::TreeStatus::Ok) {
        return CasIndexStatus::TreeFailure;
    }
    if (!security::constantTimeDigestEqual(existingPtr.digest, digest)) {
        return CasIndexStatus::KeyCollision;
    }
    cow::ShadowTreeRoot nextRoot { };
    if (cow::removeShadow(ctx, index.treeRoot, key, nextRoot) != cow::TreeStatus::Ok) {
        return CasIndexStatus::TreeFailure;
    }
    index.treeRoot = nextRoot;
    if (index.entryCount > 0U) {
        --index.entryCount;
    }
    return CasIndexStatus::Ok;
}

/// @brief Serialise a `CasEntry` into its fixed `56 B` little-endian wire buffer.
/// @satisfies REQ-ID-006-01
/// @param entry Source content-addressed index entry.
/// @param outWire Destination `56 B` wire buffer.
constexpr void encodeCasEntryWire(const CasEntry& entry, CasEntryWire& outWire) noexcept
{
    for (size_t i = 0U; i < security::kBlake3DigestBytes; ++i) {
        outWire.bytes[i] = entry.digest.bytes[i];
    }
    const uint64_t words[3] = {
        entry.extent.startBlock,
        entry.extent.blockCount,
        static_cast<uint64_t>(entry.byteLength),
    };
    for (size_t w = 0U; w < 3U; ++w) {
        const size_t base = security::kBlake3DigestBytes + (w * 8U);
        for (size_t b = 0U; b < 8U; ++b) {
            outWire.bytes[base + b] = static_cast<uint8_t>((words[w] >> (b * 8U)) & 0xFFULL);
        }
    }
}

/// @brief Decode and validate a fixed `56 B` little-endian `CasEntryWire` buffer.
/// @satisfies REQ-ID-006-01
/// @param wire Input `56 B` wire buffer.
/// @param outEntry Destination validated entry populated on success.
/// @return `CasIndexStatus::Ok` or `CorruptWire`.
[[nodiscard]] constexpr CasIndexStatus decodeCasEntryWire(const CasEntryWire& wire, CasEntry& outEntry) noexcept
{
    auto readLe64 = [&](size_t off) constexpr noexcept -> uint64_t {
        uint64_t value = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            value = value | (static_cast<uint64_t>(wire.bytes[off + b]) << (b * 8U));
        }
        return value;
    };
    CasEntry candidate { };
    for (size_t i = 0U; i < security::kBlake3DigestBytes; ++i) {
        candidate.digest.bytes[i] = wire.bytes[i];
    }
    candidate.extent.startBlock = readLe64(32U);
    candidate.extent.blockCount = readLe64(40U);
    const uint64_t rawByteLen   = readLe64(48U);
    if (rawByteLen > static_cast<uint64_t>(kMaxCasBytes)) {
        return CasIndexStatus::CorruptWire;
    }
    candidate.byteLength = static_cast<size_t>(rawByteLen);
    if (!isValidCasExtent(candidate)) {
        return CasIndexStatus::CorruptWire;
    }
    outEntry = candidate;
    return CasIndexStatus::Ok;
}

} // namespace ironduke::cas
