#pragma once

#include "ironduke/disk/BlockDeviceContract.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/disk/SuperblockRing.hpp"
#include "ironduke/disk/SuperblockWire.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Atomic disk geometry, sector transport, superblock ring, commits, and mount recovery.
namespace ironduke::disk {

/// @brief Status codes emitted by highest-generation mount recovery.
/// @satisfies REQ-ID-001-07
enum class RecoveryStatus : uint8_t {
    /// @brief Found at least one valid slot and selected the highest generation.
    Ok = 0U,
    /// @brief Backing storage device rejected geometry validation.
    InvalidDevice = 1U,
    /// @brief Zero superblock ring slots passed field, geometry, and digest checks.
    NoValidSuperblock = 2U,
};

/// @brief Selected superblock recovery result across the four-slot ring.
/// @satisfies REQ-ID-001-07
struct RecoveryChoice {
    /// @brief Terminal recovery status code.
    RecoveryStatus status { RecoveryStatus::NoValidSuperblock };
    /// @brief Winning ring slot index (`0..3`) when `status` equals `Ok`.
    uint32_t selectedSlot { 0U };
    /// @brief Logical block address of the winning ring slot.
    BlockIndex selectedBlock { };
    /// @brief Count of ring slots passing validation (`0..4`).
    uint32_t validSlotCount { 0U };
    /// @brief Decoded header of the highest-generation valid slot.
    SuperblockHeader header { };
};

/// @brief Select the valid slot index carrying the highest `64`-bit generation.
/// @satisfies REQ-ID-001-07
/// @param validFlags Validity flag per ring slot (`0..3`).
/// @param generations Generation counter per ring slot (`0..3`).
/// @param outSlot Destination winning slot index updated on success.
/// @param outValidCount Destination count of valid slots (`0..4`).
/// @return True when at least one slot is valid.
[[nodiscard]] constexpr bool selectHighestGenerationSlot(const bool (&validFlags)[kRingSlotCount],
    const uint64_t (&generations)[kRingSlotCount], uint32_t& outSlot, uint32_t& outValidCount) noexcept
{
    bool found          = false;
    uint64_t bestGen    = 0ULL;
    uint32_t bestSlot   = 0U;
    uint32_t validCount = 0U;
    for (uint32_t slot = 0U; slot < kRingSlotCount; ++slot) {
        if (!validFlags[slot]) {
            continue;
        }
        ++validCount;
        if (!found || (generations[slot] > bestGen)) {
            found    = true;
            bestGen  = generations[slot];
            bestSlot = slot;
        }
    }
    outValidCount = validCount;
    if (!found) {
        return false;
    }
    outSlot = bestSlot;
    return true;
}

/// @brief Read all four ring slots and recover the highest-generation valid superblock.
/// @satisfies REQ-ID-001-07
/// @tparam Dev Block device adapter satisfying `BlockDevice`.
/// @param dev Target storage device instance.
/// @return `RecoveryChoice` holding the winning slot or a fail-closed error status.
template <BlockDevice Dev> [[nodiscard]] RecoveryChoice selectLatestValidSuperblock(Dev& dev) noexcept
{
    RecoveryChoice choice { };
    const DeviceGeometry devGeom { dev.sectorCount(), dev.sectorBytes(), dev.isInitialised() };
    VolumeGeometry volGeom { };
    if (deriveVolumeGeometry(devGeom, volGeom) != DeviceStatus::Ok) {
        choice.status = RecoveryStatus::InvalidDevice;
        return choice;
    }
    bool validFlags[kRingSlotCount] { };
    uint64_t generations[kRingSlotCount] { };
    SuperblockHeader decodedSlots[kRingSlotCount] { };
    BlockIndex slotBlocks[kRingSlotCount] { };
    for (uint32_t slot = 0U; slot < kRingSlotCount; ++slot) {
        if (!slotBlockIndex(volGeom, slot, slotBlocks[slot])) {
            continue;
        }
        BlockBuffer raw { };
        if (readBlock(dev, slotBlocks[slot], raw) != TransferStatus::Ok) {
            continue;
        }
        SuperblockHeader candidate { };
        if (!decodeSuperblock(raw, candidate) || (candidate.totalBlocks != volGeom.totalBlocks)) {
            continue;
        }
        validFlags[slot]   = true;
        generations[slot]  = candidate.generation;
        decodedSlots[slot] = candidate;
    }
    uint32_t winningSlot = 0U;
    uint32_t validCount  = 0U;
    if (!selectHighestGenerationSlot(validFlags, generations, winningSlot, validCount)) {
        choice.status         = RecoveryStatus::NoValidSuperblock;
        choice.validSlotCount = validCount;
        return choice;
    }
    choice.status         = RecoveryStatus::Ok;
    choice.selectedSlot   = winningSlot;
    choice.selectedBlock  = slotBlocks[winningSlot];
    choice.validSlotCount = validCount;
    choice.header         = decodedSlots[winningSlot];
    return choice;
}

} // namespace ironduke::disk
