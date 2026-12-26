#pragma once

#include "ironduke/cow/ExtentAllocator.hpp"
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
    /// @brief Mapped physical block was missing from the backing pool.
    CorruptExtent = 4U,
};

/// @brief Bounded in-memory backing pool holding `4096 B` file data blocks.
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
/// @satisfies REQ-ID-004-04
struct FileStreamContext {
    /// @brief Backing block pool holding committed and shadow data blocks.
    StreamDataPool* pool { nullptr };
    /// @brief Extent allocator issuing fresh non-overlapping shadow blocks.
    cow::ExtentAllocator* allocator { nullptr };
    /// @brief Generation stamped on mutated inodes and retired extents.
    uint64_t nextGeneration { 1ULL };
};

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
    const uint64_t blkSz = static_cast<uint64_t>(disk::kBlockBytes);
    for (size_t i = 0U; i < toRead; ++i) {
        const uint64_t pos = offset + static_cast<uint64_t>(i);
        if (map.isInline) {
            outBuf[i] = (pos < kMaxInlineBytes) ? map.inlineData[pos] : static_cast<uint8_t>(0U);
            continue;
        }
        const BlockLookupResult hit = lookupLogicalBlock(map, pos / blkSz);
        if (hit.isHole) {
            outBuf[i] = 0U;
            continue;
        }
        const size_t slot = findPoolSlot(pool, hit.physicalBlock);
        if (slot == kMaxStreamDataBlocks) {
            return { StreamStatus::CorruptExtent, i, inode.byteLength };
        }
        outBuf[i] = pool.blocks[slot].bytes[pos % blkSz];
    }
    if (toRead > 0U) {
        inode.accessTime = now;
    }
    return { StreamStatus::Ok, toRead, inode.byteLength };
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
    const uint64_t endPos = offset + static_cast<uint64_t>(len);
    if (endPos < offset) {
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    if (len == 0U) {
        return { StreamStatus::Ok, 0U, inode.byteLength };
    }
    const uint64_t newLen = (endPos > inode.byteLength) ? endPos : inode.byteLength;
    if (map.isInline && (newLen <= kMaxInlineBytes)) {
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
    const uint64_t blkSz         = static_cast<uint64_t>(disk::kBlockBytes);
    const uint64_t firstBlk      = offset / blkSz;
    const uint64_t lastBlk       = (endPos - 1ULL) / blkSz;
    const bool needsInlinePromo  = map.isInline && (map.byteLength > 0ULL) && (firstBlk > 0ULL);
    const uint64_t blkSpan       = (lastBlk - firstBlk) + 1ULL;
    const uint64_t freePoolSlots = static_cast<uint64_t>(kMaxStreamDataBlocks - ctx.pool->count);
    const uint64_t neededSlots
        = (blkSpan < freePoolSlots) ? (blkSpan + (needsInlinePromo ? 1ULL : 0ULL)) : (freePoolSlots + 1ULL);
    if (neededSlots > freePoolSlots) {
        return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
    }
    FileExtentMap stagedMap = map;
    cow::ExtentRange stagedAllocs[kMaxStreamDataBlocks] { };
    size_t stagedPoolSlots[kMaxStreamDataBlocks] { };
    size_t stagedCount = 0U;
    uint64_t retirePhys[kMaxStreamDataBlocks] { };
    size_t retirePoolSlots[kMaxStreamDataBlocks] { };
    bool retireShared[kMaxStreamDataBlocks] { };
    size_t retireCount  = 0U;
    auto rollbackStaged = [&]() noexcept {
        for (size_t r = stagedCount; r > 0U; --r) {
            const size_t idx              = r - 1U;
            const size_t pSlot            = stagedPoolSlots[idx];
            ctx.pool->occupied[pSlot]     = false;
            ctx.pool->blockIndices[pSlot] = 0ULL;
            --ctx.pool->count;
            const cow::ExtentRange rng = stagedAllocs[idx];
            for (size_t j = 0U; j < ctx.allocator->entryCount; ++j) {
                cow::ExtentRefEntry& e = ctx.allocator->entries[j];
                if (e.active && (e.range.startBlock == rng.startBlock) && (e.range.blockCount == rng.blockCount)
                    && (e.refCount == 1ULL)) {
                    if ((rng.startBlock + rng.blockCount) == ctx.allocator->nextFreeBlock) {
                        ctx.allocator->nextFreeBlock = rng.startBlock;
                        --ctx.allocator->entryCount;
                        e = ctx.allocator->entries[ctx.allocator->entryCount];
                        ctx.allocator->entries[ctx.allocator->entryCount] = cow::ExtentRefEntry { };
                    } else {
                        e.active           = false;
                        e.quarantined      = false;
                        e.refCount         = 0ULL;
                        e.retireGeneration = 0ULL;
                    }
                    break;
                }
            }
        }
    };
    auto isPhysBlockActive = [&](uint64_t physBlk, bool wasShared) noexcept -> bool {
        bool tracked = false;
        for (size_t j = 0U; j < ctx.allocator->entryCount; ++j) {
            const cow::ExtentRefEntry& e = ctx.allocator->entries[j];
            if ((physBlk >= e.range.startBlock) && (physBlk < (e.range.startBlock + e.range.blockCount))) {
                tracked = true;
                if (e.active) {
                    return true;
                }
            }
        }
        return tracked ? false : wasShared;
    };
    if (needsInlinePromo) {
        disk::BlockBuffer promoted { };
        promoteInlineToBlock(stagedMap, promoted);
        cow::ExtentRange zeroRange { };
        if (cow::allocateExtent(*ctx.allocator, 1ULL, zeroRange) != cow::AllocStatus::Ok) {
            return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
        }
        size_t promoSlot = 0U;
        while (ctx.pool->occupied[promoSlot]) {
            ++promoSlot;
        }
        ctx.pool->blocks[promoSlot]       = promoted;
        ctx.pool->blockIndices[promoSlot] = zeroRange.startBlock;
        ctx.pool->occupied[promoSlot]     = true;
        ++ctx.pool->count;
        stagedAllocs[stagedCount]    = zeroRange;
        stagedPoolSlots[stagedCount] = promoSlot;
        ++stagedCount;
        if (bindBlockExtent(stagedMap, 0ULL, zeroRange, false) != ExtentMapStatus::Ok) {
            rollbackStaged();
            return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
        }
    }
    for (uint64_t lBlk = firstBlk; lBlk <= lastBlk; ++lBlk) {
        disk::BlockBuffer shadow { };
        size_t oldSlot               = kMaxStreamDataBlocks;
        const BlockLookupResult prev = lookupLogicalBlock(stagedMap, lBlk);
        if (prev.isInline) {
            promoteInlineToBlock(stagedMap, shadow);
        } else if (!prev.isHole) {
            oldSlot = findPoolSlot(*ctx.pool, prev.physicalBlock);
            if (oldSlot == kMaxStreamDataBlocks) {
                rollbackStaged();
                return { StreamStatus::CorruptExtent, 0U, inode.byteLength };
            }
            shadow = ctx.pool->blocks[oldSlot];
        } else {
            // Leave zeroed shadow buffer for a newly written sparse hole.
        }
        const uint64_t blkBase = lBlk * blkSz;
        const uint64_t blkEnd  = blkBase + blkSz;
        const uint64_t copyBeg = (offset > blkBase) ? offset : blkBase;
        const uint64_t copyEnd = (endPos < blkEnd) ? endPos : blkEnd;
        for (uint64_t p = copyBeg; p < copyEnd; ++p) {
            shadow.bytes[p - blkBase] = data[p - offset];
        }
        cow::ExtentRange newRange { };
        if (cow::allocateExtent(*ctx.allocator, 1ULL, newRange) != cow::AllocStatus::Ok) {
            rollbackStaged();
            return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
        }
        size_t dstSlot = 0U;
        while (ctx.pool->occupied[dstSlot]) {
            ++dstSlot;
        }
        ctx.pool->blocks[dstSlot]       = shadow;
        ctx.pool->blockIndices[dstSlot] = newRange.startBlock;
        ctx.pool->occupied[dstSlot]     = true;
        ++ctx.pool->count;
        stagedAllocs[stagedCount]    = newRange;
        stagedPoolSlots[stagedCount] = dstSlot;
        ++stagedCount;
        if (bindBlockExtent(stagedMap, lBlk, newRange, false) != ExtentMapStatus::Ok) {
            rollbackStaged();
            return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
        }
        if (!prev.isHole && !prev.isInline) {
            retirePhys[retireCount]      = prev.physicalBlock;
            retirePoolSlots[retireCount] = oldSlot;
            retireShared[retireCount]    = prev.shared;
            ++retireCount;
        }
    }
    if ((retireCount > 0U) && (ctx.nextGeneration <= ctx.allocator->committedGeneration)) {
        rollbackStaged();
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    stagedMap.byteLength = newLen;
    map                  = stagedMap;
    inode.byteLength     = newLen;
    inode.hasInlineData  = false;
    inode.inlineLength   = 0U;
    inode.generation     = ctx.nextGeneration;
    inode.modifyTime     = now;
    inode.changeTime     = now;
    for (size_t r = 0U; r < retireCount; ++r) {
        (void)cow::releaseExtent(*ctx.allocator, { retirePhys[r], 1ULL }, ctx.nextGeneration);
        if (!isPhysBlockActive(retirePhys[r], retireShared[r]) && (retirePoolSlots[r] < kMaxStreamDataBlocks)) {
            ctx.pool->occupied[retirePoolSlots[r]]     = false;
            ctx.pool->blockIndices[retirePoolSlots[r]] = 0ULL;
            --ctx.pool->count;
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
        || (ctx.nextGeneration == 0ULL)) {
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    const uint64_t oldLen = inode.byteLength;
    if (map.isInline) {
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
        if (ctx.pool->count >= kMaxStreamDataBlocks) {
            return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
        }
        disk::BlockBuffer promoted { };
        promoteInlineToBlock(map, promoted);
        cow::ExtentRange promoRange { };
        if (cow::allocateExtent(*ctx.allocator, 1ULL, promoRange) != cow::AllocStatus::Ok) {
            return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
        }
        size_t promoSlot = 0U;
        while (ctx.pool->occupied[promoSlot]) {
            ++promoSlot;
        }
        ctx.pool->blocks[promoSlot]       = promoted;
        ctx.pool->blockIndices[promoSlot] = promoRange.startBlock;
        ctx.pool->occupied[promoSlot]     = true;
        ++ctx.pool->count;
        FileExtentMap stagedMap = map;
        if (bindBlockExtent(stagedMap, 0ULL, promoRange, false) != ExtentMapStatus::Ok) {
            ctx.pool->occupied[promoSlot]     = false;
            ctx.pool->blockIndices[promoSlot] = 0ULL;
            --ctx.pool->count;
            for (size_t j = 0U; j < ctx.allocator->entryCount; ++j) {
                cow::ExtentRefEntry& e = ctx.allocator->entries[j];
                const bool match       = e.active && (e.range.startBlock == promoRange.startBlock)
                    && (e.range.blockCount == 1ULL) && (e.refCount == 1ULL);
                if (!match) {
                    continue;
                }
                if ((promoRange.startBlock + 1ULL) == ctx.allocator->nextFreeBlock) {
                    ctx.allocator->nextFreeBlock = promoRange.startBlock;
                    --ctx.allocator->entryCount;
                    e = ctx.allocator->entries[ctx.allocator->entryCount];
                    ctx.allocator->entries[ctx.allocator->entryCount] = cow::ExtentRefEntry { };
                } else {
                    e.active   = false;
                    e.refCount = 0ULL;
                }
                break;
            }
            return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
        }
        stagedMap.byteLength = newByteLength;
        map                  = stagedMap;
        inode.byteLength     = newByteLength;
        inode.hasInlineData  = false;
        inode.inlineLength   = 0U;
        inode.generation     = ctx.nextGeneration;
        inode.modifyTime     = now;
        inode.changeTime     = now;
        return { StreamStatus::Ok, 0U, newByteLength };
    }
    if (newByteLength >= oldLen) {
        map.byteLength      = newByteLength;
        inode.byteLength    = newByteLength;
        inode.hasInlineData = false;
        inode.inlineLength  = 0U;
        inode.generation    = ctx.nextGeneration;
        inode.modifyTime    = now;
        inode.changeTime    = now;
        return { StreamStatus::Ok, 0U, newByteLength };
    }
    const uint64_t blkSz    = static_cast<uint64_t>(disk::kBlockBytes);
    const uint64_t keepBlks = (newByteLength == 0ULL) ? 0ULL : ((newByteLength + blkSz - 1ULL) / blkSz);
    const uint64_t tailOff  = newByteLength % blkSz;
    FileExtentMap stagedMap = map;
    bool hasTailCow         = false;
    cow::ExtentRange tailNew { };
    size_t tailNewSlot   = kMaxStreamDataBlocks;
    uint64_t oldTailPhys = 0ULL;
    bool oldTailShared   = false;
    auto rollbackTail    = [&]() noexcept {
        if (!hasTailCow) {
            return;
        }
        ctx.pool->occupied[tailNewSlot]     = false;
        ctx.pool->blockIndices[tailNewSlot] = 0ULL;
        --ctx.pool->count;
        for (size_t j = 0U; j < ctx.allocator->entryCount; ++j) {
            cow::ExtentRefEntry& e = ctx.allocator->entries[j];
            const bool match = e.active && (e.range.startBlock == tailNew.startBlock) && (e.range.blockCount == 1ULL)
                && (e.refCount == 1ULL);
            if (!match) {
                continue;
            }
            if ((tailNew.startBlock + 1ULL) == ctx.allocator->nextFreeBlock) {
                ctx.allocator->nextFreeBlock = tailNew.startBlock;
                --ctx.allocator->entryCount;
                e                                                 = ctx.allocator->entries[ctx.allocator->entryCount];
                ctx.allocator->entries[ctx.allocator->entryCount] = cow::ExtentRefEntry { };
            } else {
                e.active           = false;
                e.quarantined      = false;
                e.refCount         = 0ULL;
                e.retireGeneration = 0ULL;
            }
            break;
        }
    };
    if (tailOff != 0ULL) {
        const uint64_t tailBlk      = newByteLength / blkSz;
        const BlockLookupResult hit = lookupLogicalBlock(stagedMap, tailBlk);
        const bool needsTail        = !hit.isHole && !hit.isInline;
        if (needsTail && (ctx.pool->count >= kMaxStreamDataBlocks)) {
            return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
        }
        const size_t oldSlot = needsTail ? findPoolSlot(*ctx.pool, hit.physicalBlock) : kMaxStreamDataBlocks;
        if (needsTail && (oldSlot == kMaxStreamDataBlocks)) {
            return { StreamStatus::CorruptExtent, 0U, inode.byteLength };
        }
        if (needsTail) {
            disk::BlockBuffer shadow = ctx.pool->blocks[oldSlot];
            for (uint64_t p = tailOff; p < blkSz; ++p) {
                shadow.bytes[p] = 0U;
            }
            if (cow::allocateExtent(*ctx.allocator, 1ULL, tailNew) != cow::AllocStatus::Ok) {
                return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
            }
            tailNewSlot = 0U;
            while (ctx.pool->occupied[tailNewSlot]) {
                ++tailNewSlot;
            }
            ctx.pool->blocks[tailNewSlot]       = shadow;
            ctx.pool->blockIndices[tailNewSlot] = tailNew.startBlock;
            ctx.pool->occupied[tailNewSlot]     = true;
            ++ctx.pool->count;
            hasTailCow    = true;
            oldTailPhys   = hit.physicalBlock;
            oldTailShared = hit.shared;
            if (bindBlockExtent(stagedMap, tailBlk, tailNew, false) != ExtentMapStatus::Ok) {
                rollbackTail();
                return { StreamStatus::OutOfSpace, 0U, inode.byteLength };
            }
        }
    }
    cow::ExtentRange dropped[kMaxFileExtents] { };
    bool droppedShared[kMaxFileExtents] { };
    size_t droppedCount = 0U;
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        if (!stagedMap.extents[i].active) {
            continue;
        }
        const uint64_t start = stagedMap.extents[i].logicalBlockOffset;
        const uint64_t end   = start + stagedMap.extents[i].physical.blockCount;
        if (start >= keepBlks) {
            dropped[droppedCount]       = stagedMap.extents[i].physical;
            droppedShared[droppedCount] = stagedMap.extents[i].shared;
            ++droppedCount;
            stagedMap.extents[i].active = false;
            --stagedMap.extentCount;
        } else if (end > keepBlks) {
            const uint64_t keepLen      = keepBlks - start;
            dropped[droppedCount]       = { stagedMap.extents[i].physical.startBlock + keepLen, end - keepBlks };
            droppedShared[droppedCount] = stagedMap.extents[i].shared;
            ++droppedCount;
            stagedMap.extents[i].physical.blockCount = keepLen;
        } else {
            // Extent stays completely inside the truncated file length.
        }
    }
    if ((hasTailCow || (droppedCount > 0U)) && (ctx.nextGeneration <= ctx.allocator->committedGeneration)) {
        rollbackTail();
        return { StreamStatus::InvalidArgs, 0U, inode.byteLength };
    }
    auto clearIfInactive = [&](uint64_t physBlk, bool wasShared) noexcept {
        bool tracked = false;
        for (size_t j = 0U; j < ctx.allocator->entryCount; ++j) {
            const cow::ExtentRefEntry& e = ctx.allocator->entries[j];
            if ((physBlk >= e.range.startBlock) && (physBlk < (e.range.startBlock + e.range.blockCount))) {
                tracked = true;
                if (e.active) {
                    return;
                }
            }
        }
        if (tracked || !wasShared) {
            const size_t slot = findPoolSlot(*ctx.pool, physBlk);
            if (slot < kMaxStreamDataBlocks) {
                ctx.pool->occupied[slot]     = false;
                ctx.pool->blockIndices[slot] = 0ULL;
                --ctx.pool->count;
            }
        }
    };
    stagedMap.byteLength = newByteLength;
    map                  = stagedMap;
    inode.byteLength     = newByteLength;
    inode.hasInlineData  = false;
    inode.inlineLength   = 0U;
    inode.generation     = ctx.nextGeneration;
    inode.modifyTime     = now;
    inode.changeTime     = now;
    if (hasTailCow) {
        (void)cow::releaseExtent(*ctx.allocator, { oldTailPhys, 1ULL }, ctx.nextGeneration);
        clearIfInactive(oldTailPhys, oldTailShared);
    }
    for (size_t d = 0U; d < droppedCount; ++d) {
        (void)cow::releaseExtent(*ctx.allocator, dropped[d], ctx.nextGeneration);
        for (uint64_t p = 0ULL; p < dropped[d].blockCount; ++p) {
            clearIfInactive(dropped[d].startBlock + p, droppedShared[d]);
        }
    }
    return { StreamStatus::Ok, 0U, newByteLength };
}

} // namespace ironduke::posix
