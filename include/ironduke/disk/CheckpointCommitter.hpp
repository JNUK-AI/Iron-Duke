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

/// @brief Maximum shadow blocks committed inside one Phase 001 checkpoint batch.
inline constexpr size_t kMaxShadowBatchBlocks = 64U;

/// @brief Status codes returned by the two-barrier checkpoint committer.
/// @satisfies REQ-ID-001-06
enum class CommitStatus : uint8_t {
    /// @brief Shadow writes, barrier one, superblock write, and barrier two succeeded.
    Ok = 0U,
    /// @brief Backing device rejected geometry validation.
    InvalidDevice = 1U,
    /// @brief Next superblock failed field validation or generation monotonicity.
    InvalidSuperblock = 2U,
    /// @brief Shadow write batch exceeded bounds or targeted a protected block.
    InvalidShadowBatch = 3U,
    /// @brief Shadow block write failed before barrier one.
    ShadowWriteFailed = 4U,
    /// @brief First flush barrier failed before superblock update.
    FirstFlushFailed = 5U,
    /// @brief Superblock ring slot write failed after barrier one.
    SuperblockWriteFailed = 6U,
    /// @brief Second flush barrier failed after superblock write.
    SecondFlushFailed = 7U,
};

/// @brief Descriptor for one staged shadow block write inside a checkpoint commit.
/// @satisfies REQ-ID-001-06
struct ShadowBlockWrite {
    /// @brief Destination non-protected logical block index.
    BlockIndex blockIndex { };
    /// @brief Pointer to the prepared `4096 B` shadow block contents.
    const BlockBuffer* buffer { nullptr };
};

/// @brief Result summary emitted after a checkpoint commit attempt.
/// @satisfies REQ-ID-001-06
struct CommitOutcome {
    /// @brief Terminal commit status code.
    CommitStatus status { CommitStatus::InvalidDevice };
    /// @brief Superblock ring slot targeted by this commit (`0..3`).
    uint32_t targetSlot { 0U };
    /// @brief Physical block index written for the target ring slot.
    BlockIndex targetBlock { };
    /// @brief Number of flush barriers completed during this call (`0..2`).
    uint32_t flushesCompleted { 0U };
};

/// @brief Write all staged shadow blocks after verifying non-protected target addresses.
/// @satisfies REQ-ID-001-06
/// @tparam Dev Block device adapter satisfying `BlockDevice`.
/// @param dev Target storage device instance.
/// @param volGeom Validated volume geometry descriptor.
/// @param writes Pointer to staged shadow writes (nullable when `count == 0`).
/// @param count Number of entries in `writes`.
/// @return `CommitStatus::Ok`, `InvalidShadowBatch`, or `ShadowWriteFailed`.
template <BlockDevice Dev>
[[nodiscard]] CommitStatus writeShadowBatch(
    Dev& dev, const VolumeGeometry& volGeom, const ShadowBlockWrite* const writes, size_t count) noexcept
{
    if ((count > kMaxShadowBatchBlocks) || ((count > 0U) && (writes == nullptr))) {
        return CommitStatus::InvalidShadowBatch;
    }
    for (size_t i = 0U; i < count; ++i) {
        const ShadowBlockWrite& entry = writes[i];
        const bool badTarget          = (entry.buffer == nullptr) || !validateBlockIndex(volGeom, entry.blockIndex);
        if (badTarget || isMetadataProtectedBlock(volGeom, entry.blockIndex)) {
            return CommitStatus::InvalidShadowBatch;
        }
    }
    for (size_t i = 0U; i < count; ++i) {
        if (writeBlock(dev, writes[i].blockIndex, *writes[i].buffer) != TransferStatus::Ok) {
            return CommitStatus::ShadowWriteFailed;
        }
    }
    return CommitStatus::Ok;
}

/// @brief Execute a two-barrier crash-atomic checkpoint commit onto the rotating ring.
/// @satisfies REQ-ID-001-06
/// @tparam Dev Block device adapter satisfying `BlockDevice`.
/// @param dev Target storage device instance.
/// @param previousGeneration Last committed generation number (`0` for initial format).
/// @param nextHeader New superblock header with strictly higher generation.
/// @param writes Pointer to staged shadow block writes.
/// @param writeCount Count of staged shadow block writes.
/// @return Detailed `CommitOutcome` recording slot, block, barriers, and status.
template <BlockDevice Dev>
[[nodiscard]] CommitOutcome commitCheckpoint(Dev& dev, uint64_t previousGeneration, const SuperblockHeader& nextHeader,
    const ShadowBlockWrite* const writes, size_t writeCount) noexcept
{
    CommitOutcome outcome { };
    const DeviceGeometry devGeom { dev.sectorCount(), dev.sectorBytes(), dev.isInitialised() };
    VolumeGeometry volGeom { };
    if (deriveVolumeGeometry(devGeom, volGeom) != DeviceStatus::Ok) {
        return outcome;
    }
    const uint32_t slot = slotForGeneration(nextHeader.generation);
    const bool badSlot  = (previousGeneration > 0ULL) && (slot != nextSlotIndex(slotForGeneration(previousGeneration)));
    const bool badHdr   = !validateSuperblockFields(nextHeader) || (nextHeader.totalBlocks != volGeom.totalBlocks)
        || (nextHeader.generation <= previousGeneration) || badSlot;
    BlockIndex sbBlock { };
    BlockBuffer sbWire { };
    static_cast<void>(slotBlockIndex(volGeom, slot, sbBlock)); // clean-allow: MISRA-M23-039
    if (badHdr || !encodeSuperblock(nextHeader, sbWire)) {
        outcome.status = CommitStatus::InvalidSuperblock;
        return outcome;
    }
    outcome.targetSlot          = slot;
    outcome.targetBlock         = sbBlock;
    const CommitStatus shadowRc = writeShadowBatch(dev, volGeom, writes, writeCount);
    if (shadowRc != CommitStatus::Ok) {
        outcome.status = shadowRc;
        return outcome;
    }
    if (!dev.flush()) {
        outcome.status = CommitStatus::FirstFlushFailed;
        return outcome;
    }
    outcome.flushesCompleted = 1U;
    if (writeBlock(dev, sbBlock, sbWire) != TransferStatus::Ok) {
        outcome.status = CommitStatus::SuperblockWriteFailed;
        return outcome;
    }
    if (!dev.flush()) {
        outcome.status = CommitStatus::SecondFlushFailed;
        return outcome;
    }
    outcome.flushesCompleted = 2U;
    outcome.status           = CommitStatus::Ok;
    return outcome;
}

} // namespace ironduke::disk
