#pragma once

#include "ironduke/cas/CasDigestIndex.hpp"
#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/security/Blake3Hasher.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Content-addressed deduplication, GGUF tensor alignment, immutable pins, and shared windows.
namespace ironduke::cas {

/// @brief Write policy controlling whether chunk ingestion consults the `CAS` index.
/// @satisfies REQ-ID-006-02
enum class WriteMode : uint8_t {
    /// @brief Standard write bypassing both `BLAKE3` deduplication hashing and `CAS` index lookups.
    Standard = 0U,
    /// @brief Opted-in write deduplicating identical content-addressed extents by reference count.
    CasOptIn = 1U,
};

/// @brief Status codes returned by opt-in `CAS` chunk ingestion and deduplication.
/// @satisfies REQ-ID-006-02
enum class DedupStatus : uint8_t {
    /// @brief Chunk allocated fresh blocks or shared a matching extent cleanly.
    Ok = 0U,
    /// @brief Payload pointer was null, context was incomplete, or chunk size broke bounds.
    InvalidChunk = 1U,
    /// @brief Extent allocator lacked contiguous free space for a new chunk.
    OutOfSpace = 2U,
    /// @brief Shared extent reference counter reached `UINT64_MAX`.
    RefOverflow = 3U,
    /// @brief Underlying `CAS` digest index failed lookup or insertion.
    IndexFailure = 4U,
};

/// @brief Terminal result describing extent placement and index consultation for one write.
/// @satisfies REQ-ID-006-02
struct DedupOutcome {
    /// @brief Outcome status code.
    DedupStatus status { DedupStatus::InvalidChunk };
    /// @brief Assigned physical extent storing the chunk payload.
    cow::ExtentRange extent { };
    /// @brief Computed `256`-bit `BLAKE3` digest populated only on opted-in writes.
    security::Digest256 digest { };
    /// @brief True when an existing extent matched and incremented its reference count.
    bool deduplicated { false };
    /// @brief True exclusively when the `CAS` index received a lookup.
    bool indexConsulted { false };
};

/// @brief Opt-in deduplicator pairing a `CAS` digest index with lookup and savings counters.
/// @satisfies REQ-ID-006-02
struct CasDeduplicator {
    /// @brief Copy-on-write `B+tree` index mapping digests to live extents.
    CasDigestIndex index { };
    /// @brief Total `CAS` index lookups executed for opted-in writes.
    uint64_t lookupCount { 0ULL };
    /// @brief Total opted-in writes that reused an existing indexed extent.
    uint64_t hitCount { 0ULL };
    /// @brief Total standard writes that bypassed the `CAS` index completely.
    uint64_t bypassCount { 0ULL };
    /// @brief Cumulative `4096 B` blocks saved through extent reference sharing.
    uint64_t savedBlocks { 0ULL };
};

/// @brief Check whether a chunk byte length aligns to `4096 B` within `[4096 B, 65536 B]`.
/// @satisfies REQ-ID-006-02
/// @param byteLen Candidate chunk payload length in bytes.
/// @return True when valid for `CAS` deduplication or direct allocation.
[[nodiscard]] constexpr bool isValidDedupChunkSize(size_t byteLen) noexcept
{
    const size_t blockBytes = static_cast<size_t>(disk::kBlockBytes);
    return (byteLen >= kMinCasBytes) && (byteLen <= kMaxCasBytes) && ((byteLen % blockBytes) == 0U);
}

/// @brief Allocate a fresh extent for a standard write while bypassing the `CAS` index.
/// @satisfies REQ-ID-006-02
/// @param dedup Deduplicator state whose `bypassCount` increments on success.
/// @param alloc Extent allocator supplying fresh contiguous blocks.
/// @param byteLen Chunk byte length aligned to `4096 B`.
/// @param outOutcome Output outcome recording `indexConsulted = false`.
/// @return `DedupStatus::Ok`, `InvalidChunk`, or `OutOfSpace`.
[[nodiscard]] constexpr DedupStatus ingestStandardChunk(
    CasDeduplicator& dedup, cow::ExtentAllocator& alloc, size_t byteLen, DedupOutcome& outOutcome) noexcept
{
    outOutcome                = DedupOutcome { };
    outOutcome.indexConsulted = false;
    outOutcome.deduplicated   = false;
    if (!isValidDedupChunkSize(byteLen)) {
        outOutcome.status = DedupStatus::InvalidChunk;
        return outOutcome.status;
    }
    const uint64_t blocks = static_cast<uint64_t>(byteLen / static_cast<size_t>(disk::kBlockBytes));
    cow::ExtentRange range { };
    if (cow::allocateExtent(alloc, blocks, range) != cow::AllocStatus::Ok) {
        outOutcome.status = DedupStatus::OutOfSpace;
        return outOutcome.status;
    }
    outOutcome.extent = range;
    outOutcome.status = DedupStatus::Ok;
    ++dedup.bypassCount;
    return outOutcome.status;
}

/// @brief Deduplicate or insert one pre-hashed opted-in chunk inside the `CAS` index.
/// @satisfies REQ-ID-006-02
/// @param dedup Deduplicator state updated with index hits or new entries.
/// @param ctx Shadow mutation context providing backing store and extent allocator.
/// @param digest Pre-computed `256`-bit `BLAKE3` digest of the chunk bytes.
/// @param byteLen Validated chunk byte length aligned to `4096 B`.
/// @param outOutcome Output outcome detailing extent reuse or fresh insertion.
/// @return `DedupStatus::Ok` or fail-closed error status.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline DedupStatus ingestOptInDigest(CasDeduplicator& dedup, cow::ShadowMutationContext& ctx,
    const security::Digest256& digest, size_t byteLen, DedupOutcome& outOutcome) noexcept
{
    outOutcome = DedupOutcome { };
    if ((ctx.store == nullptr) || (ctx.allocator == nullptr) || !isValidDedupChunkSize(byteLen)) {
        outOutcome.status = DedupStatus::InvalidChunk;
        return outOutcome.status;
    }
    outOutcome.indexConsulted = true;
    outOutcome.digest         = digest;
    ++dedup.lookupCount;

    CasEntry existing { };
    const CasIndexStatus findRc = findDigest(dedup.index, *ctx.store, digest, existing);
    if (findRc == CasIndexStatus::Ok) {
        const cow::AllocStatus refRc = cow::incrementExtentRef(*ctx.allocator, existing.extent);
        if (refRc != cow::AllocStatus::Ok) {
            outOutcome.status
                = (refRc == cow::AllocStatus::RefOverflow) ? DedupStatus::RefOverflow : DedupStatus::IndexFailure;
            return outOutcome.status;
        }
        outOutcome.extent       = existing.extent;
        outOutcome.deduplicated = true;
        outOutcome.status       = DedupStatus::Ok;
        ++dedup.hitCount;
        dedup.savedBlocks += existing.extent.blockCount;
        return outOutcome.status;
    }
    if (findRc != CasIndexStatus::NotFound) {
        outOutcome.status = DedupStatus::IndexFailure;
        return outOutcome.status;
    }
    const uint64_t blocks = static_cast<uint64_t>(byteLen / static_cast<size_t>(disk::kBlockBytes));
    cow::ExtentRange freshRange { };
    const bool allocOk = (ctx.batch != nullptr)
        ? (cow::allocateStaged(*ctx.batch, *ctx.allocator, blocks, freshRange) == cow::BatchStatus::Ok)
        : (cow::allocateExtent(*ctx.allocator, blocks, freshRange) == cow::AllocStatus::Ok);
    if (!allocOk) {
        outOutcome.status = DedupStatus::OutOfSpace;
        return outOutcome.status;
    }
    if (insertDigest(dedup.index, ctx, CasEntry { digest, freshRange, byteLen }) != CasIndexStatus::Ok) {
        if ((ctx.batch == nullptr)
            && (cow::reclaimUncommittedExtent(*ctx.allocator, freshRange) != cow::AllocStatus::Ok)) {
            outOutcome.status = DedupStatus::IndexFailure;
            return outOutcome.status;
        }
        outOutcome.status = DedupStatus::IndexFailure;
        return outOutcome.status;
    }
    outOutcome.extent = freshRange;
    outOutcome.status = DedupStatus::Ok;
    return outOutcome.status;
}

/// @brief Check whether `range` exists as an active allocator entry with reference count `1`.
/// @satisfies REQ-ID-006-02
/// @param alloc Extent allocator holding active extent entries.
/// @param range Target extent range to search.
/// @param outFound Set to `true` when an exact matching active entry exists.
/// @return `true` when the matching entry has `refCount == 1`.
[[nodiscard]] constexpr bool isLastExtentReference(
    const cow::ExtentAllocator& alloc, const cow::ExtentRange& range, bool& outFound) noexcept
{
    outFound = false;
    for (size_t e = 0U; e < alloc.entryCount; ++e) {
        if (!alloc.entries[e].active) {
            continue;
        }
        if ((alloc.entries[e].range.startBlock == range.startBlock)
            && (alloc.entries[e].range.blockCount == range.blockCount)) {
            outFound = true;
            return alloc.entries[e].refCount == 1ULL;
        }
    }
    return false;
}

/// @brief Release one opted-in `CAS` digest reference and remove the index entry on last reference.
/// @satisfies REQ-ID-006-02
/// @param dedup Deduplicator state owning the `CAS` digest index.
/// @param ctx Shadow mutation context providing backing store and extent allocator.
/// @param digest Exact `256`-bit `BLAKE3` content digest to release.
/// @param retireGeneration Checkpoint generation protecting quarantined blocks.
/// @return `DedupStatus::Ok`, `InvalidChunk`, or `IndexFailure`.
[[nodiscard]] inline DedupStatus releaseOptInDigest(CasDeduplicator& dedup, cow::ShadowMutationContext& ctx,
    const security::Digest256& digest, uint64_t retireGeneration) noexcept
{
    if ((ctx.store == nullptr) || (ctx.allocator == nullptr) || (retireGeneration == 0ULL)) {
        return DedupStatus::InvalidChunk;
    }
    CasEntry entry { };
    if (findDigest(dedup.index, *ctx.store, digest, entry) != CasIndexStatus::Ok) {
        return DedupStatus::IndexFailure;
    }
    bool foundExtent      = false;
    const bool wasLastRef = isLastExtentReference(*ctx.allocator, entry.extent, foundExtent);
    if (!foundExtent) {
        return DedupStatus::IndexFailure;
    }
    if (wasLastRef && (removeDigest(dedup.index, ctx, digest) != CasIndexStatus::Ok)) {
        return DedupStatus::IndexFailure;
    }
    if (cow::releaseExtent(*ctx.allocator, entry.extent, retireGeneration) != cow::AllocStatus::Ok) {
        return DedupStatus::IndexFailure;
    }
    return DedupStatus::Ok;
}

/// @brief Ingest one write chunk, bypassing `CAS` lookups unless `WriteMode::CasOptIn` is set.
/// @satisfies REQ-ID-006-02
/// @param dedup Deduplicator state updated according to `mode`.
/// @param ctx Shadow mutation context supplying store and extent allocator.
/// @param mode Explicit write policy selecting standard bypass or opt-in deduplication.
/// @param payload Source chunk payload bytes.
/// @param byteLen Exact chunk payload length in bytes.
/// @return `DedupOutcome` describing placement, digest, and lookup behaviour.
[[nodiscard]] inline DedupOutcome ingestChunk(CasDeduplicator& dedup, cow::ShadowMutationContext& ctx, WriteMode mode,
    const uint8_t* payload, size_t byteLen) noexcept
{
    DedupOutcome outcome { };
    if ((payload == nullptr) || (ctx.allocator == nullptr) || !isValidDedupChunkSize(byteLen)
        || ((mode != WriteMode::Standard) && (mode != WriteMode::CasOptIn))) {
        outcome.status = DedupStatus::InvalidChunk;
        return outcome;
    }
    if (mode == WriteMode::Standard) {
        const DedupStatus src = ingestStandardChunk(dedup, *ctx.allocator, byteLen, outcome);
        if (src != DedupStatus::Ok) {
            outcome.status = src;
        }
        return outcome;
    }
    const security::Digest256 digest = security::hashBytes(payload, byteLen);
    const DedupStatus drc            = ingestOptInDigest(dedup, ctx, digest, byteLen, outcome);
    if (drc != DedupStatus::Ok) {
        outcome.status = drc;
    }
    return outcome;
}

} // namespace ironduke::cas
