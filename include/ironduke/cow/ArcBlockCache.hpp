#pragma once

#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Shadow-paged copy-on-write B+tree engine, extent allocator, batches, cache, and subvolume roots.
namespace ironduke::cow {

/// @brief Maximum cached `4096 B` blocks retained simultaneously (`1024` blocks).
inline constexpr size_t kMaxCacheBlocks = 1024U;

/// @brief Maximum aggregate cached block payload bytes (`4 MB` = `4194304 B`).
inline constexpr size_t kMaxCacheBytes = 4194304U;

/// @brief Fixed capacity of recent and frequent `ARC` ghost history rings.
inline constexpr size_t kArcGhostCapacity = 64U;

static_assert((kMaxCacheBlocks * static_cast<size_t>(disk::kBlockBytes)) == kMaxCacheBytes,
    "ARC block ceiling must equal 4194304 B");

/// @brief Status codes returned by bounded `ARC` block cache operations.
/// @satisfies REQ-ID-003-05
enum class CacheStatus : uint8_t {
    /// @brief Block inserted, pinned, or flushed cleanly.
    Ok = 0U,
    /// @brief Lookup matched an active cached block.
    Hit = 1U,
    /// @brief Lookup missed all active cache entries.
    Miss = 2U,
    /// @brief Caller supplied invalid arguments or tried to overwrite a pinned block.
    InvalidArgs = 3U,
    /// @brief Cache reached capacity and every resident entry is pinned dirty.
    AllPinnedFull = 4U,
};

/// @brief Single resident slot inside the bounded `ARC` block cache.
/// @satisfies REQ-ID-003-05
struct CacheEntry {
    /// @brief Logical `4096 B` block index held in this slot.
    uint64_t blockIdx { 0ULL };
    /// @brief Generation owning this cached block contents.
    uint64_t generation { 0ULL };
    /// @brief Monotonic logical access timestamp for eviction ordering.
    uint64_t lastUseTick { 0ULL };
    /// @brief Cumulative hit count promoting entries into the frequent list.
    uint32_t accessCount { 0U };
    /// @brief True while this slot holds valid block contents.
    bool valid { false };
    /// @brief True while dirty shadow bytes remain pinned awaiting checkpoint flush.
    bool dirtyPinned { false };
    /// @brief True once promoted into the `ARC` frequent tier.
    bool frequent { false };
    /// @brief Cached `4096 B` block payload bytes.
    disk::BlockBuffer data { };
};

/// @brief Bounded adaptive replacement cache capped at `4194304 B` with dirty pinning.
/// @satisfies REQ-ID-003-05
/// @tparam Capacity Number of resident `4096 B` block slots (`1..1024`).
template <size_t Capacity = kMaxCacheBlocks>
    requires((Capacity >= 1U) && (Capacity <= kMaxCacheBlocks))
struct ArcBlockCache {
    /// @brief Fixed array of resident cache slots.
    CacheEntry entries[Capacity] { };
    /// @brief Ghost ring recording recently evicted recency-tier block indices.
    uint64_t ghostRecent[kArcGhostCapacity] { };
    /// @brief Ghost ring recording recently evicted frequent-tier block indices.
    uint64_t ghostFrequent[kArcGhostCapacity] { };
    /// @brief Next write index inside `ghostRecent`.
    size_t ghostRecentHead { 0U };
    /// @brief Next write index inside `ghostFrequent`.
    size_t ghostFrequentHead { 0U };
    /// @brief Adaptive target size of the recency tier.
    size_t targetRecent { Capacity / 2U };
    /// @brief Count of currently valid resident entries.
    size_t validCount { 0U };
    /// @brief Count of currently pinned dirty shadow entries.
    size_t pinnedCount { 0U };
    /// @brief Monotonic logical clock incremented on every cache access.
    uint64_t tick { 0ULL };
};

/// @brief Return total cached payload bytes currently retained inside `cache`.
/// @satisfies REQ-ID-003-05
/// @tparam Capacity Cache slot capacity.
/// @param cache Block cache instance to inspect.
/// @return Retained bytes (`<= kMaxCacheBytes`).
template <size_t Capacity> [[nodiscard]] constexpr size_t cachedBytes(const ArcBlockCache<Capacity>& cache) noexcept
{
    return cache.validCount * static_cast<size_t>(disk::kBlockBytes);
}

/// @brief Locate the active slot index holding `blockIdx`, or `Capacity` on miss.
/// @satisfies REQ-ID-003-05
/// @tparam Capacity Cache slot capacity.
/// @param cache Block cache instance to search.
/// @param blockIdx Target logical block index.
/// @return Matching slot index or `Capacity` when absent.
template <size_t Capacity>
[[nodiscard]] constexpr size_t findCacheSlot(const ArcBlockCache<Capacity>& cache, uint64_t blockIdx) noexcept
{
    for (size_t i = 0U; i < Capacity; ++i) {
        if (cache.entries[i].valid && (cache.entries[i].blockIdx == blockIdx)) {
            return i;
        }
    }
    return Capacity;
}

/// @brief Evict the oldest unpinned clean entry and record it in the `ARC` ghost ring.
/// @satisfies REQ-ID-003-05
/// @tparam Capacity Cache slot capacity.
/// @param cache Block cache updated on eviction.
/// @param outEvictedSlot Output slot index freed for reuse.
/// @return True when a clean slot was evicted, or false when all slots are pinned.
template <size_t Capacity>
[[nodiscard]] constexpr bool evictClean(ArcBlockCache<Capacity>& cache, size_t& outEvictedSlot) noexcept
{
    size_t victim     = Capacity;
    uint64_t bestTick = UINT64_MAX;
    for (size_t i = 0U; i < Capacity; ++i) {
        const CacheEntry& e = cache.entries[i];
        if (e.valid && !e.dirtyPinned && (e.lastUseTick <= bestTick)) {
            bestTick = e.lastUseTick;
            victim   = i;
        }
    }
    if (victim == Capacity) {
        return false;
    }
    CacheEntry& chosen = cache.entries[victim];
    if (chosen.frequent) {
        cache.ghostFrequent[cache.ghostFrequentHead] = chosen.blockIdx;
        cache.ghostFrequentHead                      = (cache.ghostFrequentHead + 1U) % kArcGhostCapacity;
    } else {
        cache.ghostRecent[cache.ghostRecentHead] = chosen.blockIdx;
        cache.ghostRecentHead                    = (cache.ghostRecentHead + 1U) % kArcGhostCapacity;
    }
    chosen.valid       = false;
    chosen.dirtyPinned = false;
    chosen.frequent    = false;
    chosen.accessCount = 0U;
    --cache.validCount;
    outEvictedSlot = victim;
    return true;
}

/// @brief Read one cached block, updating recency and frequency promotion counters.
/// @satisfies REQ-ID-003-05
/// @tparam Capacity Cache slot capacity.
/// @param cache Block cache instance to query.
/// @param blockIdx Target logical block index.
/// @param outBlock Output buffer populated on `CacheStatus::Hit`.
/// @return `CacheStatus::Hit` or `CacheStatus::Miss`.
template <size_t Capacity>
[[nodiscard]] constexpr CacheStatus getCachedBlock(
    ArcBlockCache<Capacity>& cache, uint64_t blockIdx, disk::BlockBuffer& outBlock) noexcept
{
    const size_t slot = findCacheSlot(cache, blockIdx);
    if (slot == Capacity) {
        return CacheStatus::Miss;
    }
    ++cache.tick;
    CacheEntry& e = cache.entries[slot];
    e.lastUseTick = cache.tick;
    if (e.accessCount < UINT32_MAX) {
        ++e.accessCount;
    }
    if (e.accessCount >= 2U) {
        e.frequent = true;
    }
    for (size_t i = 0U; i < static_cast<size_t>(disk::kBlockBytes); ++i) {
        outBlock.bytes[i] = e.data.bytes[i];
    }
    return CacheStatus::Hit;
}

/// @brief Insert or refresh a clean block without exceeding capacity or clobbering dirty pins.
/// @satisfies REQ-ID-003-05
/// @tparam Capacity Cache slot capacity.
/// @param cache Block cache instance updated in place.
/// @param blockIdx Logical block index inside volume limits.
/// @param generation Generation owning the block payload.
/// @param block Source `4096 B` block buffer.
/// @return `CacheStatus::Ok`, `InvalidArgs`, or `AllPinnedFull`.
template <size_t Capacity>
// clean-allow: CC-004
[[nodiscard]] constexpr CacheStatus putCleanBlock(
    ArcBlockCache<Capacity>& cache, uint64_t blockIdx, uint64_t generation, const disk::BlockBuffer& block) noexcept
{
    if ((blockIdx >= disk::kMaxVolumeBlocks) || (generation == 0ULL)) {
        return CacheStatus::InvalidArgs;
    }
    size_t slot = findCacheSlot(cache, blockIdx);
    if ((slot != Capacity) && cache.entries[slot].dirtyPinned) {
        return CacheStatus::InvalidArgs;
    }
    if (slot == Capacity) {
        if (cache.validCount >= Capacity) {
            if (!evictClean(cache, slot)) {
                return CacheStatus::AllPinnedFull;
            }
        } else {
            slot = 0U;
            while (cache.entries[slot].valid) {
                ++slot;
            }
        }
    }
    for (size_t g = 0U; g < kArcGhostCapacity; ++g) {
        const bool inRecent = cache.ghostRecent[g] == blockIdx;
        const bool inFreq   = cache.ghostFrequent[g] == blockIdx;
        if (inRecent && (cache.targetRecent < Capacity)) {
            ++cache.targetRecent;
        } else if (inFreq && (cache.targetRecent > 0U)) {
            --cache.targetRecent;
        } else {
            // Keep target unchanged outside ghost rings.
        }
    }
    ++cache.tick;
    CacheEntry& e = cache.entries[slot];
    cache.validCount += e.valid ? 0U : 1U;
    e.blockIdx    = blockIdx;
    e.generation  = generation;
    e.lastUseTick = cache.tick;
    e.accessCount = 1U;
    e.valid       = true;
    e.dirtyPinned = false;
    e.frequent    = false;
    for (size_t i = 0U; i < static_cast<size_t>(disk::kBlockBytes); ++i) {
        e.data.bytes[i] = block.bytes[i];
    }
    return CacheStatus::Ok;
}

/// @brief Insert or update a dirty shadow block and pin it until checkpoint flush.
/// @satisfies REQ-ID-003-05
/// @tparam Capacity Cache slot capacity.
/// @param cache Block cache instance updated in place.
/// @param blockIdx Logical block index inside volume limits.
/// @param generation Shadow generation owning the dirty block.
/// @param block Source `4096 B` shadow block buffer.
/// @return `CacheStatus::Ok`, `InvalidArgs`, or `AllPinnedFull`.
template <size_t Capacity>
[[nodiscard]] constexpr CacheStatus pinDirty(
    ArcBlockCache<Capacity>& cache, uint64_t blockIdx, uint64_t generation, const disk::BlockBuffer& block) noexcept
{
    if ((blockIdx >= disk::kMaxVolumeBlocks) || (generation == 0ULL)) {
        return CacheStatus::InvalidArgs;
    }
    size_t slot = findCacheSlot(cache, blockIdx);
    if (slot == Capacity) {
        if (cache.validCount >= Capacity) {
            if (!evictClean(cache, slot)) {
                return CacheStatus::AllPinnedFull;
            }
        } else {
            for (size_t i = 0U; i < Capacity; ++i) {
                if (!cache.entries[i].valid) {
                    slot = i;
                    break;
                }
            }
        }
    }
    ++cache.tick;
    CacheEntry& e = cache.entries[slot];
    if (!e.valid) {
        ++cache.validCount;
    }
    if (!e.dirtyPinned) {
        ++cache.pinnedCount;
    }
    e.blockIdx    = blockIdx;
    e.generation  = generation;
    e.lastUseTick = cache.tick;
    e.accessCount = 1U;
    e.valid       = true;
    e.dirtyPinned = true;
    e.frequent    = false;
    for (size_t i = 0U; i < static_cast<size_t>(disk::kBlockBytes); ++i) {
        e.data.bytes[i] = block.bytes[i];
    }
    return CacheStatus::Ok;
}

/// @brief Unpin all dirty shadow entries belonging to generations up to `flushedGeneration`.
/// @satisfies REQ-ID-003-05
/// @tparam Capacity Cache slot capacity.
/// @param cache Block cache updated after checkpoint flush.
/// @param flushedGeneration Highest generation durably flushed to storage.
/// @return Number of dirty entries unpinned.
template <size_t Capacity>
[[nodiscard]] constexpr size_t flushPinnedGeneration(
    ArcBlockCache<Capacity>& cache, uint64_t flushedGeneration) noexcept
{
    size_t unpinned = 0U;
    for (size_t i = 0U; i < Capacity; ++i) {
        CacheEntry& e = cache.entries[i];
        if (e.valid && e.dirtyPinned && (e.generation <= flushedGeneration)) {
            e.dirtyPinned = false;
            --cache.pinnedCount;
            ++unpinned;
        }
    }
    return unpinned;
}

} // namespace ironduke::cow
