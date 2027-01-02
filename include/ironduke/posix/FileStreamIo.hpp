#pragma once

#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/disk/CheckedArithmetic.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/InodeRecord.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief POSIX.1-2024 inodes, B+tree directories, sparse files, streams, paths, portals, and reflinks.
namespace ironduke::posix {

/// @brief Maximum `4096 B` data blocks stored inside one stream backing pool.
inline constexpr size_t kMaxStreamDataBlocks = 128U;

/// @brief Maximum supported logical file length in bytes (`256 TB`).
inline constexpr uint64_t kMaxFileBytes = disk::kMaxVolumeBlocks * static_cast<uint64_t>(disk::kBlockBytes);

/// @brief Status codes emitted by positional `CoW` file stream operations.
/// @satisfies REQ-ID-004-04
enum class StreamStatus : uint8_t {
    /// @brief Stream operation succeeded atomically.
    Ok = 0U,
    /// @brief Caller supplied invalid buffer, timestamp, or context arguments.
    InvalidArgs = 1U,
    /// @brief Operation targeted a non-regular inode kind.
    NotRegularFile = 2U,
    /// @brief Allocator or backing pool lacked capacity for shadow writes.
    OutOfSpace = 3U,
    /// @brief Mapped physical block was missing or already quarantined.
    CorruptExtent = 4U,
};

/// @brief Bounded in-memory backing pool holding `4096 B` blocks and single-writer staging scratch.
/// @note Mutations require exclusive single-writer serialisation (`ipc::LockRank::CommitExclusive`).
/// @satisfies REQ-ID-004-04
struct StreamDataPool {
    /// @brief Stored `4096 B` block payloads.
    disk::BlockBuffer blocks[kMaxStreamDataBlocks] { };
    /// @brief Physical block index bound to each occupied slot.
    uint64_t blockIndices[kMaxStreamDataBlocks] { };
    /// @brief Occupancy flags per pool slot.
    bool occupied[kMaxStreamDataBlocks] { };
    /// @brief Count of currently occupied slots.
    size_t count { 0U };
    /// @brief Non-observable single-writer staging copy of the extent allocator.
    cow::ExtentAllocator stagingAlloc { };
    /// @brief Non-observable single-writer staging copy of the file extent map.
    FileExtentMap stagingMap { };
    /// @brief Non-observable single-writer staging `4096 B` block buffer.
    disk::BlockBuffer stagingBlock { };
};

/// @brief Result summary returned by stream read, write, append, and truncate calls.
/// @satisfies REQ-ID-004-04
struct IoResult {
    /// @brief Terminal stream operation status code.
    StreamStatus status { StreamStatus::InvalidArgs };
    /// @brief Number of bytes transferred across this call.
    size_t bytesTransferred { 0U };
    /// @brief Logical file byte length immediately after the call.
    uint64_t newByteLength { 0ULL };
};

/// @brief Context coupling backing block pool, extent allocator, and commit generation.
/// @note Callers hold `ipc::LockRank::CommitExclusive` during mutating operations on shared allocators.
/// @satisfies REQ-ID-004-04
struct FileStreamContext {
    /// @brief Backing block pool holding committed, shadow, and staging buffers.
    StreamDataPool* pool { nullptr };
    /// @brief Extent allocator issuing fresh non-overlapping shadow blocks.
    cow::ExtentAllocator* allocator { nullptr };
    /// @brief Generation stamped on mutated inodes and retired extents.
    uint64_t nextGeneration { 1ULL };
    /// @brief Optional diagnostic sink recording the raw `cow::AllocStatus` on allocator calls.
    cow::AllocStatus* lastAllocStatus { nullptr };
};

/// @brief Translate an allocator status exhaustively into a stream status code.
/// @satisfies REQ-ID-004-09
/// @param st Raw allocator status returned by allocation or retirement.
/// @param existingExtent True when the call targeted a live mapped extent.
/// @return Mapped `StreamStatus` separating resource exhaustion from corruption.
[[nodiscard]] constexpr StreamStatus translateAllocStatus(cow::AllocStatus st, bool existingExtent) noexcept
{
    switch (st) {
    case cow::AllocStatus::Ok:
        return StreamStatus::Ok;
    case cow::AllocStatus::OutOfSpace:
    case cow::AllocStatus::TableFull:
    case cow::AllocStatus::RefOverflow:
        return StreamStatus::OutOfSpace;
    case cow::AllocStatus::NotFound:
        return existingExtent ? StreamStatus::CorruptExtent : StreamStatus::InvalidArgs;
    case cow::AllocStatus::AlreadyQuarantined:
        return StreamStatus::CorruptExtent;
    case cow::AllocStatus::InvalidArgs:
        return StreamStatus::InvalidArgs;
    default:
        return StreamStatus::InvalidArgs;
    }
}

/// @brief Record a raw allocator status in the optional context diagnostic sink.
/// @satisfies REQ-ID-004-09
/// @param ctx Stream context owning the optional diagnostic sink.
/// @param st Raw status returned by the allocator.
constexpr void recordAllocStatus(FileStreamContext& ctx, cow::AllocStatus st) noexcept
{
    if (ctx.lastAllocStatus != nullptr) {
        *ctx.lastAllocStatus = st;
    }
}

/// @brief Find the pool slot index holding `physicalBlock`, or `kMaxStreamDataBlocks`.
/// @satisfies REQ-ID-004-04
/// @param pool Backing block pool to inspect.
/// @param physicalBlock Target physical `4096 B` block index.
/// @return Matching slot index or `kMaxStreamDataBlocks` when absent.
[[nodiscard]] constexpr size_t findPoolSlot(const StreamDataPool& pool, uint64_t physicalBlock) noexcept
{
    for (size_t i = 0U; i < kMaxStreamDataBlocks; ++i) {
        if (pool.occupied[i] && (pool.blockIndices[i] == physicalBlock)) {
            return i;
        }
    }
    return kMaxStreamDataBlocks;
}

/// @brief Reserve one free pool slot and copy a staged `4096 B` block payload into it.
/// @satisfies REQ-ID-004-09
/// @param pool Backing block pool updated on success.
/// @param physicalBlock Physical block index bound to the slot.
/// @param payload Source `4096 B` block data.
/// @param outSlot Output reserved slot index.
/// @return True when a free slot existed and was claimed.
[[nodiscard]] constexpr bool reservePoolSlot(
    StreamDataPool& pool, uint64_t physicalBlock, const disk::BlockBuffer& payload, size_t& outSlot) noexcept
{
    if (pool.count >= kMaxStreamDataBlocks) {
        outSlot = kMaxStreamDataBlocks;
        return false;
    }
    size_t slot = kMaxStreamDataBlocks;
    for (size_t i = 0U; i < kMaxStreamDataBlocks; ++i) {
        if (!pool.occupied[i]) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxStreamDataBlocks) {
        outSlot = kMaxStreamDataBlocks;
        return false;
    }
    pool.blocks[slot]       = payload;
    pool.blockIndices[slot] = physicalBlock;
    pool.occupied[slot]     = true;
    ++pool.count;
    outSlot = slot;
    return true;
}

/// @brief Release one reserved pool slot back to the free pool exactly once.
/// @satisfies REQ-ID-004-09
/// @param pool Backing block pool owning the slot.
/// @param slot Slot index to clear.
constexpr void releasePoolSlot(StreamDataPool& pool, size_t slot) noexcept
{
    if ((slot < kMaxStreamDataBlocks) && pool.occupied[slot]) {
        pool.occupied[slot]     = false;
        pool.blockIndices[slot] = 0ULL;
        --pool.count;
    }
}

/// @brief Release an ordered list of staged pool reservations in reverse order.
/// @satisfies REQ-ID-004-09
/// @param pool Backing block pool owning the staged slots.
/// @param slots Array of reserved slot indices.
/// @param count Number of active staged entries to release.
constexpr void releaseStagedPoolSlots(StreamDataPool& pool, const uint16_t* slots, size_t count) noexcept
{
    for (size_t r = count; r > 0U; --r) {
        releasePoolSlot(pool, static_cast<size_t>(slots[r - 1U]));
    }
}

/// @brief Check whether `physBlk` remains referenced by an active entry in `allocState`.
/// @satisfies REQ-ID-004-09
/// @param allocState Committed allocator state after publication.
/// @param physBlk Physical `4096 B` block index to test.
/// @param wasShared Fallback flag when the allocator no longer tracks the block.
/// @return True when the block remains active and must stay in the pool.
[[nodiscard]] constexpr bool isPhysBlockActive(
    const cow::ExtentAllocator& allocState, uint64_t physBlk, bool wasShared) noexcept
{
    bool tracked = false;
    for (size_t j = 0U; j < allocState.entryCount; ++j) {
        const cow::ExtentRefEntry& e = allocState.entries[j];
        if ((physBlk >= e.range.startBlock) && (physBlk < (e.range.startBlock + e.range.blockCount))) {
            tracked = true;
            if (e.active) {
                return true;
            }
        }
    }
    return tracked ? false : wasShared;
}

/// @brief Stage inline-to-external promotion of logical block `0` inside `pool->stagingAlloc`.
/// @satisfies REQ-ID-004-09
/// @param ctx Stream context owning pool staging scratch and diagnostic sink.
/// @param stagedSlots Array receiving the reserved pool slot index.
/// @param stagedCount Counter incremented on successful pool reservation.
/// @return `StreamStatus::Ok` or `OutOfSpace` with caller-visible state unchanged.
[[nodiscard]] constexpr StreamStatus stageInlinePromotion(
    FileStreamContext& ctx, uint16_t* stagedSlots, size_t& stagedCount) noexcept
{
    StreamDataPool& pool = *ctx.pool;
    promoteInlineToBlock(pool.stagingMap, pool.stagingBlock);
    cow::ExtentRange zeroRange { };
    const cow::AllocStatus arc = cow::allocateExtent(pool.stagingAlloc, 1ULL, zeroRange);
    recordAllocStatus(ctx, arc);
    if (arc != cow::AllocStatus::Ok) {
        return translateAllocStatus(arc, false);
    }
    size_t promoSlot = kMaxStreamDataBlocks;
    if (!reservePoolSlot(pool, zeroRange.startBlock, pool.stagingBlock, promoSlot)) {
        return StreamStatus::OutOfSpace;
    }
    stagedSlots[stagedCount] = static_cast<uint16_t>(promoSlot);
    ++stagedCount;
    if (bindBlockExtent(pool.stagingMap, 0ULL, zeroRange, false) != ExtentMapStatus::Ok) {
        return StreamStatus::OutOfSpace;
    }
    return StreamStatus::Ok;
}

/// @brief Read bytes at `offset` from inline data, sparse holes, or mapped pool blocks.
/// @satisfies REQ-ID-004-04
/// @param pool Backing block pool holding external file blocks.
/// @param inode Target regular inode updated with `now` access timestamp on read.
/// @param map Extent map describing inline bytes or block extents.
/// @param offset Starting byte offset inside the file.
/// @param outBuf Destination buffer (must be non-null when `len > 0`).
/// @param len Requested read length in bytes.
/// @param now Timestamp stamped on `inode.accessTime` when bytes transfer.
/// @return `IoResult` detailing status, transferred byte count, and file length.
// clean-allow: CC-002, CC-004
[[nodiscard]] constexpr IoResult preadStream(const StreamDataPool& pool, InodeRecord& inode, const FileExtentMap& map,
    uint64_t offset, uint8_t* outBuf, size_t len, const NanoTimestamp& now) noexcept
{
    if (inode.kind != PosixNodeKind::Regular) {
        return { StreamStatus::NotRegularFile, 0U, inode.byteLength };
    }
    if (!isValidNanoTimestamp(now) || ((len > 0U) && (outBuf == nullptr))) {
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    if (offset >= inode.byteLength) {
        return { StreamStatus::Ok, 0U, inode.byteLength };
    }
    const uint64_t avail = inode.byteLength - offset;
    const size_t toRead  = (static_cast<uint64_t>(len) < avail) ? len : static_cast<size_t>(avail);
    if (map.isInline) {
        for (size_t i = 0U; i < toRead; ++i) {
            const uint64_t pos = offset + static_cast<uint64_t>(i);
            outBuf[i]          = (pos < kMaxInlineBytes) ? map.inlineData[pos] : static_cast<uint8_t>(0U);
        }
        if (toRead > 0U) {
            inode.accessTime = now;
        }
        return { StreamStatus::Ok, toRead, inode.byteLength };
    }
    const uint64_t blkSz     = static_cast<uint64_t>(disk::kBlockBytes);
    uint64_t cachedBlk       = UINT64_MAX;
    const uint8_t* cachedPtr = nullptr;
    for (size_t i = 0U; i < toRead; ++i) {
        const uint64_t pos    = offset + static_cast<uint64_t>(i);
        const uint64_t blkIdx = pos / blkSz;
        if (blkIdx != cachedBlk) {
            const BlockLookupResult hit = lookupLogicalBlock(map, blkIdx);
            if (hit.isHole) {
                cachedPtr = nullptr;
            } else {
                const size_t slot = findPoolSlot(pool, hit.physicalBlock);
                if (slot == kMaxStreamDataBlocks) {
                    return { StreamStatus::CorruptExtent, i, inode.byteLength };
                }
                cachedPtr = pool.blocks[slot].bytes;
            }
            cachedBlk = blkIdx;
        }
        outBuf[i] = (cachedPtr == nullptr) ? static_cast<uint8_t>(0U) : cachedPtr[pos % blkSz];
    }
    if (toRead > 0U) {
        inode.accessTime = now;
    }
    return { StreamStatus::Ok, toRead, inode.byteLength };
}

/// @brief Publish staged allocator, map, inode metadata, and timestamps with zero fallible steps.
/// @satisfies REQ-ID-004-09
/// @param ctx Stream context receiving the published allocator state.
/// @param inode Target regular inode updated atomically.
/// @param map Target extent map replaced by the staged map.
/// @param newLen Final logical file byte length.
/// @param now Timestamp stamped on `modifyTime` and `changeTime`.
constexpr void publishStagedStreamState(
    FileStreamContext& ctx, InodeRecord& inode, FileExtentMap& map, uint64_t newLen, const NanoTimestamp& now) noexcept
{
    ctx.pool->stagingMap.byteLength = newLen;
    *ctx.allocator                  = ctx.pool->stagingAlloc;
    map                             = ctx.pool->stagingMap;
    inode.byteLength                = newLen;
    inode.hasInlineData             = false;
    inode.inlineLength              = 0U;
    inode.generation                = ctx.nextGeneration;
    inode.modifyTime                = now;
    inode.changeTime                = now;
}

/// @brief Copy and overwrite one logical block into `pool.stagingBlock`, then bind a shadow extent.
/// @satisfies REQ-ID-004-09
/// @param ctx Stream context holding staging buffers and allocator.
/// @param lBlk Logical block index being written.
/// @param spanInfo Packed `{offset, len}` byte range for the full write request.
/// @param data Source byte pointer.
/// @param outPrev Output descriptor receiving retired physical block metadata.
/// @return `StreamStatus::Ok` or failure code before publication.
[[nodiscard]] constexpr StreamStatus stageOneWriteBlock(const FileStreamContext& ctx, uint64_t lBlk,
    const uint64_t (&spanInfo)[2], const uint8_t* data, BlockLookupResult& outPrev) noexcept
{
    StreamDataPool& pool = *ctx.pool;
    const uint64_t blkSz = static_cast<uint64_t>(disk::kBlockBytes);
    outPrev              = lookupLogicalBlock(pool.stagingMap, lBlk);
    if (outPrev.isInline) {
        promoteInlineToBlock(pool.stagingMap, pool.stagingBlock);
    } else if (!outPrev.isHole) {
        const size_t oldSlot = findPoolSlot(pool, outPrev.physicalBlock);
        if (oldSlot == kMaxStreamDataBlocks) {
            return StreamStatus::CorruptExtent;
        }
        pool.stagingBlock = pool.blocks[oldSlot];
    } else {
        for (size_t z = 0U; z < static_cast<size_t>(disk::kBlockBytes); ++z) {
            pool.stagingBlock.bytes[z] = 0U;
        }
    }
    const uint64_t offset  = spanInfo[0];
    const uint64_t endPos  = offset + spanInfo[1];
    const uint64_t blkBase = lBlk * blkSz;
    const uint64_t relBeg  = (offset > blkBase) ? (offset - blkBase) : 0ULL;
    const uint64_t relEnd  = ((endPos - blkBase) < blkSz) ? (endPos - blkBase) : blkSz;
    for (uint64_t r = relBeg; r < relEnd; ++r) {
        pool.stagingBlock.bytes[r] = data[(blkBase + r) - offset];
    }
    return StreamStatus::Ok;
}

/// @brief Execute a positional copy-on-write write updating size and timestamps atomically.
/// @satisfies REQ-ID-004-04
/// @param ctx Stream context holding backing pool, allocator, and target generation.
/// @param inode Regular inode updated atomically on success.
/// @param map Extent map updated atomically on success.
/// @param offset Starting logical byte offset.
/// @param data Source bytes to write.
/// @param len Number of bytes to write.
/// @param now Timestamp stamped on `modifyTime` and `changeTime`.
/// @return `IoResult` detailing status, written byte count, and updated file length.
// clean-allow: CC-001, CC-002, CC-004
[[nodiscard]] constexpr IoResult pwriteStream(FileStreamContext& ctx, InodeRecord& inode, FileExtentMap& map,
    uint64_t offset, const uint8_t* data, size_t len, const NanoTimestamp& now) noexcept
{
    if (inode.kind != PosixNodeKind::Regular) {
        return { StreamStatus::NotRegularFile, 0U, inode.byteLength };
    }
    if (!isValidNanoTimestamp(now) || ((len > 0U) && (data == nullptr))) {
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    if ((ctx.pool == nullptr) || (ctx.allocator == nullptr) || (ctx.nextGeneration == 0ULL)) {
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    if (!disk::isValidRange(offset, static_cast<uint64_t>(len), kMaxFileBytes)) {
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    if (len == 0U) {
        return { StreamStatus::Ok, 0U, inode.byteLength };
    }
    const uint64_t endPos = offset + static_cast<uint64_t>(len);
    const uint64_t newLen = (endPos > inode.byteLength) ? endPos : inode.byteLength;
    if (map.isInline && (newLen <= kMaxInlineBytes)) {
        for (uint64_t z = inode.byteLength; z < offset; ++z) {
            map.inlineData[z]    = 0U;
            inode.inlineBytes[z] = 0U;
        }
        for (size_t i = 0U; i < len; ++i) {
            const size_t pos       = static_cast<size_t>(offset) + i;
            map.inlineData[pos]    = data[i];
            inode.inlineBytes[pos] = data[i];
        }
        map.byteLength      = newLen;
        inode.byteLength    = newLen;
        inode.hasInlineData = true;
        inode.inlineLength  = static_cast<uint16_t>(newLen);
        inode.generation    = ctx.nextGeneration;
        inode.modifyTime    = now;
        inode.changeTime    = now;
        return { StreamStatus::Ok, len, newLen };
    }
    StreamDataPool& pool        = *ctx.pool;
    const uint64_t blkSz        = static_cast<uint64_t>(disk::kBlockBytes);
    const uint64_t firstBlk     = offset / blkSz;
    const uint64_t lastBlk      = (endPos - 1ULL) / blkSz;
    const bool needsInlinePromo = map.isInline && (map.byteLength > 0ULL) && (firstBlk > 0ULL);
    const uint64_t blkSpan      = (lastBlk - firstBlk) + 1ULL; // clean-allow: MISRA-M23-042
    if (pool.count > kMaxStreamDataBlocks) {
        return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
    }
    const uint64_t freeSlots  = static_cast<uint64_t>(kMaxStreamDataBlocks - pool.count);
    const uint64_t promoSlots = needsInlinePromo ? 1ULL : 0ULL;
    if ((promoSlots > freeSlots) || (blkSpan > (freeSlots - promoSlots))) {
        return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
    }
    pool.stagingAlloc = *ctx.allocator;
    pool.stagingMap   = map;
    uint16_t stagedSlots[kMaxStreamDataBlocks] { };
    size_t stagedCount = 0U;
    uint64_t retirePhys[kMaxStreamDataBlocks] { };
    bool retireShared[kMaxStreamDataBlocks] { };
    size_t retireCount = 0U;
    if (needsInlinePromo) {
        const StreamStatus pr = stageInlinePromotion(ctx, stagedSlots, stagedCount);
        if (pr != StreamStatus::Ok) {
            releaseStagedPoolSlots(pool, stagedSlots, stagedCount);
            return { pr, 0U, inode.byteLength };
        }
    }
    const uint64_t spanInfo[2] = { offset, static_cast<uint64_t>(len) };
    for (uint64_t lBlk = firstBlk; lBlk <= lastBlk; ++lBlk) {
        BlockLookupResult prev { };
        const StreamStatus bs = stageOneWriteBlock(ctx, lBlk, spanInfo, data, prev);
        if (bs != StreamStatus::Ok) {
            releaseStagedPoolSlots(pool, stagedSlots, stagedCount);
            return { bs, 0U, inode.byteLength };
        }
        cow::ExtentRange newRange { };
        const cow::AllocStatus arc = cow::allocateExtent(pool.stagingAlloc, 1ULL, newRange);
        recordAllocStatus(ctx, arc);
        if (arc != cow::AllocStatus::Ok) {
            releaseStagedPoolSlots(pool, stagedSlots, stagedCount);
            return { translateAllocStatus(arc, false), 0U, inode.byteLength };
        }
        size_t dstSlot = kMaxStreamDataBlocks;
        if (!reservePoolSlot(pool, newRange.startBlock, pool.stagingBlock, dstSlot)) {
            releaseStagedPoolSlots(pool, stagedSlots, stagedCount);
            return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
        }
        stagedSlots[stagedCount] = static_cast<uint16_t>(dstSlot);
        ++stagedCount;
        if (bindBlockExtent(pool.stagingMap, lBlk, newRange, false) != ExtentMapStatus::Ok) {
            releaseStagedPoolSlots(pool, stagedSlots, stagedCount);
            return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
        }
        if (!prev.isHole && !prev.isInline) {
            retirePhys[retireCount]   = prev.physicalBlock;
            retireShared[retireCount] = prev.shared;
            ++retireCount;
        }
    }
    if ((retireCount > 0U) && (ctx.nextGeneration <= pool.stagingAlloc.committedGeneration)) {
        releaseStagedPoolSlots(pool, stagedSlots, stagedCount);
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    for (size_t r = 0U; r < retireCount; ++r) {
        const cow::AllocStatus rrc = cow::releaseExtent(pool.stagingAlloc, { retirePhys[r], 1ULL }, ctx.nextGeneration);
        recordAllocStatus(ctx, rrc);
        if (rrc != cow::AllocStatus::Ok) {
            releaseStagedPoolSlots(pool, stagedSlots, stagedCount);
            return { translateAllocStatus(rrc, true), 0U, inode.byteLength };
        }
    }
    publishStagedStreamState(ctx, inode, map, newLen, now);
    for (size_t r = 0U; r < retireCount; ++r) {
        if (!isPhysBlockActive(*ctx.allocator, retirePhys[r], retireShared[r])) {
            releasePoolSlot(pool, findPoolSlot(pool, retirePhys[r]));
        }
    }
    return { StreamStatus::Ok, len, newLen };
}

/// @brief Append `len` bytes to the current end of a regular file atomically.
/// @satisfies REQ-ID-004-04
/// @param ctx Stream context holding backing pool, allocator, and target generation.
/// @param inode Regular inode updated atomically.
/// @param map Extent map updated atomically.
/// @param data Source bytes to append.
/// @param len Byte length to append.
/// @param now Timestamp stamped on `modifyTime` and `changeTime`.
/// @return `IoResult` detailing status, written byte count, and new length.
// clean-allow: CC-002
[[nodiscard]] constexpr IoResult appendStream(FileStreamContext& ctx, InodeRecord& inode, FileExtentMap& map,
    const uint8_t* data, size_t len, const NanoTimestamp& now) noexcept
{
    return pwriteStream(ctx, inode, map, inode.byteLength, data, len, now);
}

/// @brief Resize an inline file inside `256 B`, promote sparsely, or promote inline block `0`.
/// @satisfies REQ-ID-004-09
/// @param ctx Stream context holding pool staging scratch and allocator.
/// @param inode Regular inode updated atomically on success.
/// @param map Inline extent map updated atomically on success.
/// @param newByteLength Target logical file length in bytes.
/// @param now Timestamp stamped on `modifyTime` and `changeTime`.
/// @return `IoResult` recording final status and file length.
[[nodiscard]] constexpr IoResult truncateInlineStream(FileStreamContext& ctx, InodeRecord& inode, FileExtentMap& map,
    uint64_t newByteLength, const NanoTimestamp& now) noexcept
{
    const uint64_t oldLen = inode.byteLength;
    if (newByteLength <= kMaxInlineBytes) {
        const uint64_t zeroFrom = (newByteLength < oldLen) ? newByteLength : oldLen;
        for (size_t i = 0U; i < kMaxInlineBytes; ++i) {
            if (static_cast<uint64_t>(i) >= zeroFrom) {
                map.inlineData[i] = 0U;
            }
            inode.inlineBytes[i] = map.inlineData[i];
        }
        map.byteLength      = newByteLength;
        inode.byteLength    = newByteLength;
        inode.hasInlineData = true;
        inode.inlineLength  = static_cast<uint16_t>(newByteLength);
        inode.generation    = ctx.nextGeneration;
        inode.modifyTime    = now;
        inode.changeTime    = now;
        return { StreamStatus::Ok, 0U, newByteLength };
    }
    if (oldLen == 0ULL) {
        map.isInline        = false;
        map.byteLength      = newByteLength;
        inode.byteLength    = newByteLength;
        inode.hasInlineData = false;
        inode.inlineLength  = 0U;
        inode.generation    = ctx.nextGeneration;
        inode.modifyTime    = now;
        inode.changeTime    = now;
        return { StreamStatus::Ok, 0U, newByteLength };
    }
    StreamDataPool& pool = *ctx.pool;
    pool.stagingAlloc    = *ctx.allocator;
    pool.stagingMap      = map;
    uint16_t stagedSlots[1] { };
    size_t stagedCount    = 0U;
    const StreamStatus pr = stageInlinePromotion(ctx, stagedSlots, stagedCount);
    if (pr != StreamStatus::Ok) {
        releaseStagedPoolSlots(pool, stagedSlots, stagedCount);
        return { pr, 0U, oldLen };
    }
    publishStagedStreamState(ctx, inode, map, newByteLength, now);
    return { StreamStatus::Ok, 0U, newByteLength };
}

/// @brief Resize a regular file with CoW tail zeroing and deferred extent reclamation.
/// @satisfies REQ-ID-004-04
/// @param ctx Stream context holding backing pool, allocator, and target generation.
/// @param inode Regular inode updated atomically.
/// @param map Extent map trimmed or extended sparsely.
/// @param newByteLength Target logical file length in bytes.
/// @param now Timestamp stamped on `modifyTime` and `changeTime`.
/// @return `IoResult` recording final status and file length.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr IoResult truncateStream(FileStreamContext& ctx, InodeRecord& inode, FileExtentMap& map,
    uint64_t newByteLength, const NanoTimestamp& now) noexcept
{
    if (inode.kind != PosixNodeKind::Regular) {
        return { StreamStatus::NotRegularFile, 0U, inode.byteLength };
    }
    if (!isValidNanoTimestamp(now) || (ctx.pool == nullptr) || (ctx.allocator == nullptr)
        || (ctx.nextGeneration == 0ULL) || (newByteLength > kMaxFileBytes)) {
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    if (map.isInline) {
        return truncateInlineStream(ctx, inode, map, newByteLength, now);
    }
    if (newByteLength >= inode.byteLength) {
        map.byteLength      = newByteLength;
        inode.byteLength    = newByteLength;
        inode.hasInlineData = false;
        inode.inlineLength  = 0U;
        inode.generation    = ctx.nextGeneration;
        inode.modifyTime    = now;
        inode.changeTime    = now;
        return { StreamStatus::Ok, 0U, newByteLength };
    }
    StreamDataPool& pool = *ctx.pool;
    const uint64_t blkSz = static_cast<uint64_t>(disk::kBlockBytes);
    uint64_t keepBlks    = 0ULL;
    if (!disk::checkedCeilDiv(newByteLength, blkSz, keepBlks)) {
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    const uint64_t tailOff = newByteLength % blkSz;
    pool.stagingAlloc      = *ctx.allocator;
    pool.stagingMap        = map;
    bool hasTailCow        = false;
    size_t tailNewSlot     = kMaxStreamDataBlocks;
    uint64_t oldTailPhys   = 0ULL;
    bool oldTailShared     = false;
    if (tailOff != 0ULL) {
        const uint64_t tailBlk      = newByteLength / blkSz;
        const BlockLookupResult hit = lookupLogicalBlock(pool.stagingMap, tailBlk);
        if (!hit.isHole && !hit.isInline) {
            const size_t oldSlot = findPoolSlot(pool, hit.physicalBlock);
            if (oldSlot == kMaxStreamDataBlocks) {
                return { StreamStatus::CorruptExtent, 0U, inode.byteLength };
            }
            if (pool.count >= kMaxStreamDataBlocks) {
                return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
            }
            pool.stagingBlock = pool.blocks[oldSlot];
            for (uint64_t p = tailOff; p < blkSz; ++p) {
                pool.stagingBlock.bytes[p] = 0U;
            }
            cow::ExtentRange tailNew { };
            const cow::AllocStatus arc = cow::allocateExtent(pool.stagingAlloc, 1ULL, tailNew);
            recordAllocStatus(ctx, arc);
            if (arc != cow::AllocStatus::Ok) {
                return { translateAllocStatus(arc, false), 0U, inode.byteLength };
            }
            if (!reservePoolSlot(pool, tailNew.startBlock, pool.stagingBlock, tailNewSlot)) {
                return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
            }
            hasTailCow    = true;
            oldTailPhys   = hit.physicalBlock;
            oldTailShared = hit.shared;
            if (bindBlockExtent(pool.stagingMap, tailBlk, tailNew, false) != ExtentMapStatus::Ok) {
                releasePoolSlot(pool, tailNewSlot);
                return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
            }
        }
    }
    cow::ExtentRange dropped[kMaxFileExtents] { };
    bool droppedShared[kMaxFileExtents] { };
    size_t droppedCount = 0U;
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        if (!pool.stagingMap.extents[i].active) {
            continue;
        }
        const uint64_t start = pool.stagingMap.extents[i].logicalBlockOffset;
        const uint64_t end   = start + pool.stagingMap.extents[i].physical.blockCount;
        if (start >= keepBlks) {
            dropped[droppedCount]       = pool.stagingMap.extents[i].physical;
            droppedShared[droppedCount] = pool.stagingMap.extents[i].shared;
            ++droppedCount;
            pool.stagingMap.extents[i].active = false;
            --pool.stagingMap.extentCount;
        } else if (end > keepBlks) {
            const uint64_t keepLen      = keepBlks - start;
            dropped[droppedCount]       = { pool.stagingMap.extents[i].physical.startBlock + keepLen, end - keepBlks };
            droppedShared[droppedCount] = pool.stagingMap.extents[i].shared;
            ++droppedCount;
            pool.stagingMap.extents[i].physical.blockCount = keepLen;
        } else {
            // Extent stays completely inside the truncated file length.
        }
    }
    if ((hasTailCow || (droppedCount > 0U)) && (ctx.nextGeneration <= pool.stagingAlloc.committedGeneration)) {
        releasePoolSlot(pool, tailNewSlot);
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    if (hasTailCow) {
        const cow::AllocStatus trc = cow::releaseExtent(pool.stagingAlloc, { oldTailPhys, 1ULL }, ctx.nextGeneration);
        recordAllocStatus(ctx, trc);
        if (trc != cow::AllocStatus::Ok) {
            releasePoolSlot(pool, tailNewSlot);
            return { translateAllocStatus(trc, true), 0U, inode.byteLength };
        }
    }
    for (size_t d = 0U; d < droppedCount; ++d) {
        const cow::AllocStatus drc = cow::releaseExtent(pool.stagingAlloc, dropped[d], ctx.nextGeneration);
        recordAllocStatus(ctx, drc);
        if (drc != cow::AllocStatus::Ok) {
            releasePoolSlot(pool, tailNewSlot);
            return { translateAllocStatus(drc, true), 0U, inode.byteLength };
        }
    }
    publishStagedStreamState(ctx, inode, map, newByteLength, now);
    if (hasTailCow && !isPhysBlockActive(*ctx.allocator, oldTailPhys, oldTailShared)) {
        releasePoolSlot(pool, findPoolSlot(pool, oldTailPhys));
    }
    for (size_t d = 0U; d < droppedCount; ++d) {
        for (uint64_t p = 0ULL; p < dropped[d].blockCount; ++p) {
            const uint64_t physBlk = dropped[d].startBlock + p;
            if (!isPhysBlockActive(*ctx.allocator, physBlk, droppedShared[d])) {
                releasePoolSlot(pool, findPoolSlot(pool, physBlk));
            }
        }
    }
    return { StreamStatus::Ok, 0U, newByteLength };
}

} // namespace ironduke::posix