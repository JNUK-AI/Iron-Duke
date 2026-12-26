#pragma once

#include "ironduke/disk/DiskGeometry.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Atomic disk geometry, sector transport, superblock ring, commits, and mount recovery.
namespace ironduke::disk {

/// @brief Count of leading `4096 B` blocks reserved for boot padding (`0..15`, `65536 B`).
inline constexpr uint64_t kBootPadBlocks = 16ULL;

/// @brief Block index of primary superblock ring slot `0`.
inline constexpr uint64_t kPrimarySlotBase = 16ULL;

/// @brief Total superblock slots across primary and trailing mirror zones.
inline constexpr uint32_t kRingSlotCount = 4U;

/// @brief Logical block addresses of the four redundant superblock ring slots.
/// @satisfies REQ-ID-001-05
struct SuperblockRingSlots {
    /// @brief Block indices for primary slots `0..1` and mirror slots `2..3`.
    uint64_t slots[kRingSlotCount] { };
};

/// @brief Return true when `index` falls inside the reserved leading boot pad (`0..15`).
/// @satisfies REQ-ID-001-05
/// @param index Candidate logical block index.
/// @return True when `index` lies strictly below `kBootPadBlocks`.
[[nodiscard]] constexpr bool isReservedBootPadBlock(BlockIndex index) noexcept
{
    return index.value < kBootPadBlocks;
}

/// @brief Resolve the physical block index of one superblock ring slot (`0..3`).
/// @satisfies REQ-ID-001-05
/// @param geometry Validated volume capacity descriptor.
/// @param slot Ring slot number (`0` or `1` primary; `2` or `3` mirror).
/// @param outBlock Destination block index updated on success.
/// @return True when `geometry` and `slot` are valid.
[[nodiscard]] constexpr bool slotBlockIndex(
    const VolumeGeometry& geometry, uint32_t slot, BlockIndex& outBlock) noexcept
{
    if (!isValidVolumeBlocks(geometry.totalBlocks) || (slot >= kRingSlotCount)) {
        return false;
    }
    if (slot == 0U) {
        outBlock = BlockIndex { kPrimarySlotBase };
    } else if (slot == 1U) {
        outBlock = BlockIndex { kPrimarySlotBase + 1ULL };
    } else if (slot == 2U) {
        outBlock = BlockIndex { geometry.totalBlocks - 2ULL };
    } else {
        outBlock = BlockIndex { geometry.totalBlocks - 1ULL };
    }
    return true;
}

/// @brief Compute all four dual-zone superblock ring block indices for `geometry`.
/// @satisfies REQ-ID-001-05
/// @param geometry Validated volume capacity descriptor.
/// @param outSlots Destination ring slot table updated on success.
/// @return True when `geometry` is valid and all four slots are disjoint.
[[nodiscard]] constexpr bool computeRingSlots(const VolumeGeometry& geometry, SuperblockRingSlots& outSlots) noexcept
{
    if (!isValidVolumeBlocks(geometry.totalBlocks)) {
        return false;
    }
    for (uint32_t slot = 0U; slot < kRingSlotCount; ++slot) {
        BlockIndex resolved { };
        if (!slotBlockIndex(geometry, slot, resolved)) {
            return false;
        }
        outSlots.slots[slot] = resolved.value;
    }
    return true;
}

/// @brief Return the rotating ring slot assigned to checkpoint `generation`.
/// @satisfies REQ-ID-001-05
/// @param generation Checkpoint generation number.
/// @return Slot index inside `0..3`.
[[nodiscard]] constexpr uint32_t slotForGeneration(uint64_t generation) noexcept
{
    return static_cast<uint32_t>(generation % static_cast<uint64_t>(kRingSlotCount));
}

/// @brief Advance a ring slot index cyclically modulo `kRingSlotCount`.
/// @satisfies REQ-ID-001-05
/// @param currentSlot Current slot index inside `0..3`.
/// @return Next slot index inside `0..3`.
[[nodiscard]] constexpr uint32_t nextSlotIndex(uint32_t currentSlot) noexcept
{
    return (currentSlot + 1U) % kRingSlotCount;
}

/// @brief Return true when `index` overlaps the boot pad or any superblock ring slot.
/// @satisfies REQ-ID-001-05
/// @param geometry Validated volume capacity descriptor.
/// @param index Candidate shadow write block index.
/// @return True when callers must not overwrite `index` as general storage.
[[nodiscard]] constexpr bool isMetadataProtectedBlock(const VolumeGeometry& geometry, BlockIndex index) noexcept
{
    if (isReservedBootPadBlock(index)) {
        return true;
    }
    SuperblockRingSlots table { };
    if (!computeRingSlots(geometry, table)) {
        return true;
    }
    for (uint32_t slot = 0U; slot < kRingSlotCount; ++slot) {
        if (index.value == table.slots[slot]) {
            return true;
        }
    }
    return false;
}

} // namespace ironduke::disk
