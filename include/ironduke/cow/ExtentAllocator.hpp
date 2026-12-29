#pragma once

#include "ironduke/disk/DiskGeometry.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Shadow-paged copy-on-write B+tree engine, extent allocator, batches, cache, and subvolume roots.
namespace ironduke::cow {

/// @brief Maximum tracked extent records inside one bounded allocator table.
inline constexpr size_t kMaxTrackedExtents = 256U;

/// @brief First block after reserved boot pad (`0..15`) and primary superblocks (`16..17`).
inline constexpr uint64_t kFirstAllocatableBlock = 18ULL;

/// @brief Trailing mirror superblock count reserved at the end of every volume.
inline constexpr uint64_t kTrailingMirrorBlocks = 2ULL;

/// @brief Status codes returned by extent allocation and quarantine operations.
/// @satisfies REQ-ID-003-03
enum class AllocStatus : uint8_t {
    /// @brief Operation completed without error.
    Ok = 0U,
    /// @brief Arguments violated range, geometry, or generation invariants.
    InvalidArgs = 1U,
    /// @brief Insufficient free non-quarantined blocks remained.
    OutOfSpace = 2U,
    /// @brief Allocator tracking table reached `kMaxTrackedExtents`.
    TableFull = 3U,
    /// @brief Target extent range was not found in the active table.
    NotFound = 4U,
    /// @brief Reference counter reached `UINT64_MAX` and refused wraparound.
    RefOverflow = 5U,
    /// @brief Target extent was already quarantined pending checkpoint commit.
    AlreadyQuarantined = 6U,
};

/// @brief Contiguous half-open logical block extent `[startBlock, startBlock + blockCount)`.
/// @satisfies REQ-ID-003-03
struct ExtentRange {
    /// @brief First logical `4096 B` block index of the extent.
    uint64_t startBlock { 0ULL };
    /// @brief Number of contiguous `4096 B` blocks in the extent.
    uint64_t blockCount { 0ULL };
};

/// @brief Tracking record pairing an extent range with reference count and quarantine state.
/// @satisfies REQ-ID-003-03
struct ExtentRefEntry {
    /// @brief Logical block range described by this slot.
    ExtentRange range { };
    /// @brief Shared reference count (`>= 1` while active, `0` when free or quarantined).
    uint64_t refCount { 0ULL };
    /// @brief Generation whose checkpoint commit permits draining this quarantined extent.
    uint64_t retireGeneration { 0ULL };
    /// @brief True while referenced by live trees or staged shadow mutations.
    bool active { false };
    /// @brief True after reference count reaches zero before checkpoint commit drains it.
    bool quarantined { false };
};

/// @brief Bounded reference-counted extent allocator with generation quarantine.
/// @satisfies REQ-ID-003-03
struct ExtentAllocator {
    /// @brief Inclusive first allocatable block index.
    uint64_t allocStart { kFirstAllocatableBlock };
    /// @brief Exclusive upper bound of allocatable blocks.
    uint64_t allocEnd { kFirstAllocatableBlock };
    /// @brief High-water tail cursor for fresh contiguous allocations.
    uint64_t nextFreeBlock { kFirstAllocatableBlock };
    /// @brief Latest committed checkpoint generation observed by the allocator.
    uint64_t committedGeneration { 0ULL };
    /// @brief Number of slots ever populated inside `entries`.
    size_t entryCount { 0U };
    /// @brief Fixed-capacity tracking table for active, quarantined, and freed extents.
    ExtentRefEntry entries[kMaxTrackedExtents] { };
};

/// @brief Initialise an extent allocator across the non-protected data region of a volume.
/// @satisfies REQ-ID-003-03
/// @param alloc Output allocator state initialised in place.
/// @param totalBlocks Total logical `4096 B` blocks in the volume.
/// @param committedGeneration Initial committed checkpoint generation.
/// @return `AllocStatus::Ok` when geometry leaves allocatable space.
[[nodiscard]] constexpr AllocStatus initExtentAllocator(
    ExtentAllocator& alloc, uint64_t totalBlocks, uint64_t committedGeneration) noexcept
{
    const uint64_t minReserved = kFirstAllocatableBlock + kTrailingMirrorBlocks;
    if ((totalBlocks <= minReserved) || (totalBlocks > disk::kMaxVolumeBlocks)) {
        return AllocStatus::InvalidArgs;
    }
    alloc.allocStart          = kFirstAllocatableBlock;
    alloc.allocEnd            = totalBlocks - kTrailingMirrorBlocks;
    alloc.nextFreeBlock       = kFirstAllocatableBlock;
    alloc.committedGeneration = committedGeneration;
    alloc.entryCount          = 0U;
    for (size_t i = 0U; i < kMaxTrackedExtents; ++i) {
        alloc.entries[i].range.startBlock = 0ULL;
        alloc.entries[i].range.blockCount = 0ULL;
        alloc.entries[i].refCount         = 0ULL;
        alloc.entries[i].retireGeneration = 0ULL;
        alloc.entries[i].active           = false;
        alloc.entries[i].quarantined      = false;
    }
    return AllocStatus::Ok;
}

/// @brief Compute total free blocks excluding active and quarantined extents.
/// @satisfies REQ-ID-003-03
/// @param alloc Allocator state to inspect.
/// @return Count of immediately allocatable `4096 B` blocks.
[[nodiscard]] constexpr uint64_t freeBlockCount(const ExtentAllocator& alloc) noexcept
{
    uint64_t total = (alloc.allocEnd > alloc.nextFreeBlock) ? (alloc.allocEnd - alloc.nextFreeBlock) : 0ULL;
    for (size_t i = 0U; i < alloc.entryCount; ++i) {
        const ExtentRefEntry& e = alloc.entries[i];
        if (!e.active && !e.quarantined) {
            total += e.range.blockCount;
        }
    }
    return total;
}

/// @brief Allocate a contiguous non-quarantined extent with initial reference count `1`.
/// @satisfies REQ-ID-003-03
/// @param alloc Allocator state updated on success.
/// @param blockCount Number of contiguous `4096 B` blocks requested.
/// @param outRange Output descriptor receiving the allocated range.
/// @return `AllocStatus::Ok`, `InvalidArgs`, `OutOfSpace`, or `TableFull`.
// clean-allow: CC-004
[[nodiscard]] constexpr AllocStatus allocateExtent(
    ExtentAllocator& alloc, uint64_t blockCount, ExtentRange& outRange) noexcept
{
    if (blockCount == 0ULL) {
        return AllocStatus::InvalidArgs;
    }
    size_t splitIdx = kMaxTrackedExtents;
    for (size_t i = 0U; i < alloc.entryCount; ++i) {
        const bool isFree = !alloc.entries[i].active && !alloc.entries[i].quarantined;
        if (isFree && (alloc.entries[i].range.blockCount == blockCount)) {
            alloc.entries[i].active           = true;
            alloc.entries[i].refCount         = 1ULL;
            alloc.entries[i].retireGeneration = 0ULL;
            outRange                          = alloc.entries[i].range;
            return AllocStatus::Ok;
        }
        if (isFree && (splitIdx == kMaxTrackedExtents) && (alloc.entries[i].range.blockCount > blockCount)) {
            splitIdx = i;
        }
    }
    const uint64_t tailSpace = (alloc.allocEnd > alloc.nextFreeBlock) ? (alloc.allocEnd - alloc.nextFreeBlock) : 0ULL;
    if ((tailSpace < blockCount) && (splitIdx == kMaxTrackedExtents)) {
        return AllocStatus::OutOfSpace;
    }
    if (alloc.entryCount >= kMaxTrackedExtents) {
        return AllocStatus::TableFull;
    }
    const size_t newIdx = alloc.entryCount;
    ++alloc.entryCount;
    if (tailSpace >= blockCount) {
        alloc.entries[newIdx].range    = { alloc.nextFreeBlock, blockCount };
        alloc.entries[newIdx].refCount = 1ULL;
        alloc.entries[newIdx].active   = true;
        alloc.nextFreeBlock += blockCount;
        outRange = alloc.entries[newIdx].range;
        return AllocStatus::Ok;
    }
    const ExtentRange hole           = alloc.entries[splitIdx].range;
    alloc.entries[newIdx].range      = { hole.startBlock + blockCount, hole.blockCount - blockCount };
    alloc.entries[splitIdx].range    = { hole.startBlock, blockCount };
    alloc.entries[splitIdx].active   = true;
    alloc.entries[splitIdx].refCount = 1ULL;
    outRange                         = alloc.entries[splitIdx].range;
    return AllocStatus::Ok;
}

/// @brief Increment the shared reference count of an active extent without overflow.
/// @satisfies REQ-ID-003-03
/// @param alloc Allocator state containing the tracked extent.
/// @param range Exact active extent range whose count increments.
/// @return `AllocStatus::Ok`, `InvalidArgs`, `NotFound`, `RefOverflow`, or `TableFull`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr AllocStatus incrementExtentRef(ExtentAllocator& alloc, const ExtentRange& range) noexcept
{
    if ((range.blockCount == 0ULL) || (range.startBlock > (UINT64_MAX - range.blockCount))) {
        return AllocStatus::InvalidArgs;
    }
    for (size_t i = 0U; i < alloc.entryCount; ++i) {
        const bool match = (alloc.entries[i].range.startBlock == range.startBlock)
            && (alloc.entries[i].range.blockCount == range.blockCount) && alloc.entries[i].active;
        if (match) {
            if (alloc.entries[i].refCount == UINT64_MAX) {
                return AllocStatus::RefOverflow;
            }
            alloc.entries[i].refCount = alloc.entries[i].refCount + 1ULL;
            return AllocStatus::Ok;
        }
    }
    const uint64_t rStart = range.startBlock;
    const uint64_t rEnd   = rStart + range.blockCount;
    uint64_t covered      = 0ULL;
    size_t extraSlots     = 0U;
    for (size_t i = 0U; i < alloc.entryCount; ++i) {
        const ExtentRefEntry& e = alloc.entries[i];
        if (!e.active) {
            continue;
        }
        const uint64_t eStart = e.range.startBlock;
        const uint64_t eEnd   = eStart + e.range.blockCount;
        if ((eEnd <= rStart) || (eStart >= rEnd)) {
            continue;
        }
        if (e.refCount == UINT64_MAX) {
            return AllocStatus::RefOverflow;
        }
        const uint64_t oStart = (eStart > rStart) ? eStart : rStart;
        const uint64_t oEnd   = (eEnd < rEnd) ? eEnd : rEnd;
        covered += (oEnd - oStart);
        if (eStart < rStart) {
            ++extraSlots;
        }
        if (eEnd > rEnd) {
            ++extraSlots;
        }
    }
    if (covered != range.blockCount) {
        return AllocStatus::NotFound;
    }
    if ((alloc.entryCount + extraSlots) > kMaxTrackedExtents) {
        return AllocStatus::TableFull;
    }
    const size_t origCount = alloc.entryCount;
    for (size_t i = 0U; i < origCount; ++i) {
        const ExtentRefEntry orig = alloc.entries[i];
        if (!orig.active) {
            continue;
        }
        const uint64_t eStart = orig.range.startBlock;
        const uint64_t eEnd   = eStart + orig.range.blockCount;
        if ((eEnd <= rStart) || (eStart >= rEnd)) {
            continue;
        }
        const uint64_t oStart = (eStart > rStart) ? eStart : rStart;
        const uint64_t oEnd   = (eEnd < rEnd) ? eEnd : rEnd;
        if (eStart < rStart) {
            alloc.entries[alloc.entryCount] = ExtentRefEntry {
                { eStart, rStart - eStart },
                orig.refCount,
                0ULL,
                true,
                false,
            };
            ++alloc.entryCount;
        }
        if (eEnd > rEnd) {
            alloc.entries[alloc.entryCount] = ExtentRefEntry {
                { rEnd, eEnd - rEnd },
                orig.refCount,
                0ULL,
                true,
                false,
            };
            ++alloc.entryCount;
        }
        alloc.entries[i].range    = { oStart, oEnd - oStart };
        alloc.entries[i].refCount = orig.refCount + 1ULL;
    }
    return AllocStatus::Ok;
}

/// @brief Decrement an extent reference count and quarantine it at zero references.
/// @satisfies REQ-ID-003-03
/// @param alloc Allocator state updated in place.
/// @param range Exact extent range being released.
/// @param retireGeneration Checkpoint generation protecting the extent until commit.
/// @return `AllocStatus::Ok`, `InvalidArgs`, `AlreadyQuarantined`, `NotFound`, or `TableFull`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr AllocStatus releaseExtent(
    ExtentAllocator& alloc, const ExtentRange& range, uint64_t retireGeneration) noexcept
{
    if ((range.startBlock < alloc.allocStart) || (range.blockCount == 0ULL)
        || (range.startBlock > (UINT64_MAX - range.blockCount)) || (retireGeneration <= alloc.committedGeneration)) {
        return AllocStatus::InvalidArgs;
    }
    for (size_t i = 0U; i < alloc.entryCount; ++i) {
        const bool match = (alloc.entries[i].range.startBlock == range.startBlock)
            && (alloc.entries[i].range.blockCount == range.blockCount);
        if (match) {
            if (alloc.entries[i].quarantined) {
                return AllocStatus::AlreadyQuarantined;
            }
            if (!alloc.entries[i].active) {
                return AllocStatus::NotFound;
            }
            if (alloc.entries[i].refCount > 1ULL) {
                alloc.entries[i].refCount = alloc.entries[i].refCount - 1ULL;
                return AllocStatus::Ok;
            }
            alloc.entries[i].refCount         = 0ULL;
            alloc.entries[i].active           = false;
            alloc.entries[i].quarantined      = true;
            alloc.entries[i].retireGeneration = retireGeneration;
            return AllocStatus::Ok;
        }
    }
    const uint64_t rStart = range.startBlock;
    const uint64_t rEnd   = rStart + range.blockCount;
    uint64_t covered      = 0ULL;
    size_t extraSlots     = 0U;
    for (size_t i = 0U; i < alloc.entryCount; ++i) {
        const ExtentRefEntry& e = alloc.entries[i];
        const uint64_t eStart   = e.range.startBlock;
        const uint64_t eEnd     = eStart + e.range.blockCount;
        if ((eEnd <= rStart) || (eStart >= rEnd)) {
            continue;
        }
        if (e.quarantined) {
            return AllocStatus::AlreadyQuarantined;
        }
        if (!e.active) {
            return AllocStatus::NotFound;
        }
        const uint64_t oStart = (eStart > rStart) ? eStart : rStart;
        const uint64_t oEnd   = (eEnd < rEnd) ? eEnd : rEnd;
        covered += (oEnd - oStart);
        if (eStart < rStart) {
            ++extraSlots;
        }
        if (eEnd > rEnd) {
            ++extraSlots;
        }
    }
    if (covered != range.blockCount) {
        return AllocStatus::NotFound;
    }
    if ((alloc.entryCount + extraSlots) > kMaxTrackedExtents) {
        return AllocStatus::TableFull;
    }
    const size_t origCount = alloc.entryCount;
    for (size_t i = 0U; i < origCount; ++i) {
        const ExtentRefEntry orig = alloc.entries[i];
        const uint64_t eStart     = orig.range.startBlock;
        const uint64_t eEnd       = eStart + orig.range.blockCount;
        if ((eEnd <= rStart) || (eStart >= rEnd)) {
            continue;
        }
        const uint64_t oStart = (eStart > rStart) ? eStart : rStart;
        const uint64_t oEnd   = (eEnd < rEnd) ? eEnd : rEnd;
        if (eStart < rStart) {
            alloc.entries[alloc.entryCount] = ExtentRefEntry {
                { eStart, rStart - eStart },
                orig.refCount,
                0ULL,
                true,
                false,
            };
            ++alloc.entryCount;
        }
        if (eEnd > rEnd) {
            alloc.entries[alloc.entryCount] = ExtentRefEntry {
                { rEnd, eEnd - rEnd },
                orig.refCount,
                0ULL,
                true,
                false,
            };
            ++alloc.entryCount;
        }
        alloc.entries[i].range = { oStart, oEnd - oStart };
        if (orig.refCount > 1ULL) {
            alloc.entries[i].refCount = orig.refCount - 1ULL;
        } else {
            alloc.entries[i].refCount         = 0ULL;
            alloc.entries[i].active           = false;
            alloc.entries[i].quarantined      = true;
            alloc.entries[i].retireGeneration = retireGeneration;
        }
    }
    return AllocStatus::Ok;
}

/// @brief Release quarantined extents, coalesce adjacent free runs, and compact tail slots.
/// @satisfies REQ-ID-003-03
/// @param alloc Allocator state updated in place.
/// @param newCommittedGeneration Newly committed checkpoint generation.
/// @param outFreedBlocks Output count of blocks moved back to free space.
/// @return `AllocStatus::Ok` when generation moves monotonically forward.
// clean-allow: CC-004
[[nodiscard]] constexpr AllocStatus drainQuarantine(
    ExtentAllocator& alloc, uint64_t newCommittedGeneration, uint64_t& outFreedBlocks) noexcept
{
    outFreedBlocks = 0ULL;
    if (newCommittedGeneration < alloc.committedGeneration) {
        return AllocStatus::InvalidArgs;
    }
    alloc.committedGeneration = newCommittedGeneration;
    for (size_t i = 0U; i < alloc.entryCount; ++i) {
        if (alloc.entries[i].quarantined && (alloc.entries[i].retireGeneration <= newCommittedGeneration)) {
            alloc.entries[i].quarantined      = false;
            alloc.entries[i].retireGeneration = 0ULL;
            outFreedBlocks += alloc.entries[i].range.blockCount;
        }
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = 0U; (i < alloc.entryCount) && !changed; ++i) {
            if (alloc.entries[i].active || alloc.entries[i].quarantined) {
                continue;
            }
            const uint64_t iEnd = alloc.entries[i].range.startBlock + alloc.entries[i].range.blockCount;
            if (iEnd == alloc.nextFreeBlock) {
                alloc.nextFreeBlock = alloc.entries[i].range.startBlock;
                --alloc.entryCount;
                alloc.entries[i]                = alloc.entries[alloc.entryCount];
                alloc.entries[alloc.entryCount] = ExtentRefEntry { };
                changed                         = true;
                break;
            }
            for (size_t j = 0U; j < alloc.entryCount; ++j) {
                if ((j != i) && !alloc.entries[j].active && !alloc.entries[j].quarantined
                    && (iEnd == alloc.entries[j].range.startBlock)) {
                    alloc.entries[i].range.blockCount += alloc.entries[j].range.blockCount;
                    --alloc.entryCount;
                    alloc.entries[j]                = alloc.entries[alloc.entryCount];
                    alloc.entries[alloc.entryCount] = ExtentRefEntry { };
                    changed                         = true;
                    break;
                }
            }
        }
    }
    return AllocStatus::Ok;
}

/// @brief Reclaim or decrement one uncommitted extent during transactional rollback.
/// @satisfies REQ-ID-003-07
/// @param alloc Allocator state owning the tentative extent.
/// @param range Exact uncommitted range to return to free space.
/// @return `AllocStatus::Ok` when reclaimed or `AllocStatus::NotFound` when absent.
[[nodiscard]] constexpr AllocStatus reclaimUncommittedExtent(ExtentAllocator& alloc, const ExtentRange& range) noexcept
{
    if (range.blockCount == 0ULL) {
        return AllocStatus::InvalidArgs;
    }
    for (size_t e = 0U; e < alloc.entryCount; ++e) {
        const ExtentRefEntry& cur = alloc.entries[e];
        if (!cur.active || (cur.range.startBlock != range.startBlock) || (cur.range.blockCount != range.blockCount)) {
            continue;
        }
        if (cur.refCount > 1ULL) {
            alloc.entries[e].refCount = cur.refCount - 1ULL;
            return AllocStatus::Ok;
        }
        const bool isTail = ((range.startBlock + range.blockCount) == alloc.nextFreeBlock);
        if (isTail) {
            alloc.nextFreeBlock = range.startBlock;
            --alloc.entryCount;
            alloc.entries[e]                = alloc.entries[alloc.entryCount];
            alloc.entries[alloc.entryCount] = ExtentRefEntry { };
        } else {
            alloc.entries[e].active           = false;
            alloc.entries[e].quarantined      = false;
            alloc.entries[e].refCount         = 0ULL;
            alloc.entries[e].retireGeneration = 0ULL;
        }
        uint64_t coalesced = 0ULL;
        if (drainQuarantine(alloc, alloc.committedGeneration, coalesced) != AllocStatus::Ok) {
            return AllocStatus::InvalidArgs;
        }
        return AllocStatus::Ok;
    }
    return AllocStatus::NotFound;
}

} // namespace ironduke::cow
