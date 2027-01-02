#pragma once

#include "ironduke/raid/DegradedPoolController.hpp"
#include "ironduke/raid/MirrorStripeRouter.hpp"
#include "ironduke/raid/RaidZParityEngine.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Multi-device pool topology, redundancy policy, mirror routing, `RAID-Z`, quorum, and resilvering.
namespace ironduke::raid {

/// @brief Maximum stripes processed per bounded live resilver batch.
inline constexpr size_t kMaxResilverBatchStripes = 64U;

/// @brief Outcome codes returned by bounded online resilver calls.
/// @satisfies REQ-ID-012-06
enum class ResilverStatus : uint8_t {
    /// @brief Batch completed cleanly with more stripes remaining.
    InProgress = 0U,
    /// @brief Final stripe finished and replacement drive promoted to `Online`.
    Completed = 1U,
    /// @brief Invalid cursor, null pointer, mismatched index, or batch overflow.
    InvalidArguments = 2U,
    /// @brief Surviving members lacked quorum to rebuild safely.
    QuorumLost = 3U,
    /// @brief One or more allocated extents failed Merkle-verified rebuild.
    UnrecoverableExtent = 4U,
};

/// @brief Persistent progress cursor advancing across bounded resilver batches.
/// @satisfies REQ-ID-012-06
struct ResilverCursor {
    /// @brief Canonical member slot occupied by the replacement or hot-spare drive.
    uint8_t targetSlot { 0U };
    /// @brief Next stripe index expected by the subsequent batch call.
    uint64_t nextStripeIndex { 0ULL };
    /// @brief Total stripes spanning the pool (`allocated + free`).
    uint64_t totalPoolStripes { 0ULL };
    /// @brief Count of allocated stripes that failed reconstruction.
    uint32_t unrecoverableCount { 0U };
    /// @brief True after clean completion promoted `targetSlot` to `Online`.
    bool completed { false };
    /// @brief Optional allocator bitmap overriding caller `entry.allocated` flags.
    const uint64_t* allocationBitmap { nullptr };
    /// @brief Count of `64`-bit words stored inside `allocationBitmap`.
    size_t allocationBitmapWords { 0U };
};

/// @brief Summary counters emitted by one bounded `resilverBatch` call.
/// @satisfies REQ-ID-012-06
struct ResilverReport {
    /// @brief Aggregate batch status code.
    ResilverStatus status { ResilverStatus::InProgress };
    /// @brief Total stripe descriptors examined during this batch.
    uint32_t stripesExamined { 0U };
    /// @brief Unallocated free stripes skipped with zero disk writes.
    uint32_t freeStripesSkipped { 0U };
    /// @brief Allocated stripes rebuilt and re-verified on `targetSlot`.
    uint32_t allocatedStripesRebuilt { 0U };
    /// @brief Total `4096 B` blocks rewritten to the replacement drive.
    uint32_t blocksWritten { 0U };
    /// @brief Allocated stripes that failed reconstruction inside this batch.
    uint32_t failedStripes { 0U };
};

/// @brief Descriptor guiding live resilvering for one stripe or mirrored extent.
/// @satisfies REQ-ID-012-06
struct ResilverStripeEntry {
    /// @brief Logical pool stripe index matching `ResilverCursor::nextStripeIndex`.
    uint64_t stripeIndex { 0ULL };
    /// @brief True when live metadata or data occupies this stripe.
    bool allocated { false };
    /// @brief True for `RAID-Z` stripes, false for mirror-stripe extents.
    bool isRaidZ { true };
    /// @brief Backing `RAID-Z` stripe state when `isRaidZ` is true.
    RaidZStripe* raidZStripe { nullptr };
    /// @brief Resolved mirror route when `isRaidZ` is false.
    ExtentRoute mirrorRoute { };
    /// @brief Expected Merkle pointer when `isRaidZ` is false.
    security::ParentPointer mirrorParent { };
    /// @brief Backing mirror frame buffers when `isRaidZ` is false.
    MemberFrameView* mirrorMembers { nullptr };
};

/// @brief Initialise a resilver cursor for a replacement drive when quorum holds.
/// @satisfies REQ-ID-012-06
/// @param poolHealth Pool health state updated to `Resilvering` on success.
/// @param replacementSlot Canonical slot of the replacement or hot-spare drive.
/// @param totalStripes Total pool stripes to traverse (`>= 1`).
/// @param outCursor Destination progress cursor.
/// @return `InProgress` when quorum holds, or a fail-closed error status.
[[nodiscard]] constexpr ResilverStatus initResilverCursor(
    PoolHealthState& poolHealth, uint8_t replacementSlot, uint64_t totalStripes, ResilverCursor& outCursor) noexcept
{
    outCursor = ResilverCursor { };
    if ((poolHealth.memberCount == 0U) || (poolHealth.memberCount > kMaxPoolDevices)
        || (replacementSlot >= poolHealth.memberCount) || (totalStripes == 0ULL)) {
        return ResilverStatus::InvalidArguments;
    }
    const MemberHealth priorState       = poolHealth.members[replacementSlot];
    poolHealth.members[replacementSlot] = MemberHealth::Resilvering;
    if (!canServeOnlineIo(poolHealth)) {
        poolHealth.members[replacementSlot] = priorState;
        return ResilverStatus::QuorumLost;
    }
    outCursor.targetSlot       = replacementSlot;
    outCursor.nextStripeIndex  = 0ULL;
    outCursor.totalPoolStripes = totalStripes;
    return ResilverStatus::InProgress;
}

/// @brief Rebuild one mirrored extent replica onto `targetSlot` from a verified peer.
/// @satisfies REQ-ID-012-06
/// @param targetSlot Replacement canonical member slot.
/// @param entry Allocated mirror resilver entry.
/// @param outBlocksWritten Output count of blocks rewritten (`0` or `1`).
/// @return True when target did not participate or rebuilt cleanly.
[[nodiscard]] inline bool rebuildMirrorEntry(
    uint8_t targetSlot, const ResilverStripeEntry& entry, uint32_t& outBlocksWritten) noexcept
{
    outBlocksWritten = 0U;
    if ((entry.mirrorMembers == nullptr) || (targetSlot >= kMaxPoolDevices) || (entry.mirrorRoute.replicaCount == 0U)
        || (entry.mirrorRoute.replicaCount > kMaxPoolDevices)) {
        return false;
    }
    bool participates = false;
    for (uint8_t r = 0U; r < entry.mirrorRoute.replicaCount; ++r) {
        if (entry.mirrorRoute.members[r] == targetSlot) {
            participates = true;
        }
    }
    if (!participates) {
        return true;
    }
    if (entry.mirrorMembers->memberBlocks[targetSlot] == nullptr) {
        return false;
    }
    entry.mirrorMembers->memberOnline[targetSlot] = false;
    disk::BlockBuffer verified { };
    uint8_t healedPeers = 0U;
    const RouteStatus rSt
        = readWithHeal(entry.mirrorRoute, entry.mirrorParent, *entry.mirrorMembers, verified, healedPeers);
    if ((rSt != RouteStatus::Ok) && (rSt != RouteStatus::Healed)) {
        security::volatileZero(verified.bytes, sizeof(verified.bytes));
        return false;
    }
    *entry.mirrorMembers->memberBlocks[targetSlot] = verified;
    security::volatileZero(verified.bytes, sizeof(verified.bytes));
    entry.mirrorMembers->memberOnline[targetSlot] = true;
    outBlocksWritten                              = 1U;
    return true;
}

/// @brief Rebuild one `RAID-Z` shard onto `targetSlot` from surviving verified shards.
/// @satisfies REQ-ID-012-06
/// @param targetSlot Replacement canonical member slot.
/// @param entry Allocated `RAID-Z` resilver entry.
/// @param outBlocksWritten Output count of blocks rewritten (`0` or `1`).
/// @return True when shard reconstruction and Merkle re-verification pass.
[[nodiscard]] inline bool rebuildRaidZEntry(
    uint8_t targetSlot, const ResilverStripeEntry& entry, uint32_t& outBlocksWritten) noexcept
{
    outBlocksWritten = 0U;
    if ((entry.raidZStripe == nullptr) || (entry.raidZStripe->memberCount == 0U)
        || (entry.raidZStripe->memberCount > kMaxPoolDevices) || (targetSlot >= entry.raidZStripe->memberCount)) {
        return false;
    }
    if (entry.raidZStripe->memberBuffers[targetSlot] == nullptr) {
        return false;
    }
    entry.raidZStripe->memberOnline[targetSlot] = false;
    uint8_t rebuilt                             = 0U;
    const RaidZStatus zSt                       = readReconstructed(*entry.raidZStripe, rebuilt);
    if ((zSt != RaidZStatus::Ok) && (zSt != RaidZStatus::Reconstructed)) {
        return false;
    }
    entry.raidZStripe->memberOnline[targetSlot] = true;
    outBlocksWritten                            = 1U;
    return true;
}

/// @brief Process one stripe entry, skipping free extents and rebuilding allocated ones.
/// @satisfies REQ-ID-012-06
/// @param targetSlot Replacement canonical member slot.
/// @param entry Candidate resilver stripe descriptor.
/// @param ioCursor Active resilver cursor accumulating failure counts.
/// @param ioReport Accumulating batch report counters.
inline void processResilverEntry(
    uint8_t targetSlot, const ResilverStripeEntry& entry, ResilverCursor& ioCursor, ResilverReport& ioReport) noexcept
{
    ++ioReport.stripesExamined;
    bool isAllocated = entry.allocated;
    if (ioCursor.allocationBitmap != nullptr) {
        const size_t wordIdx = static_cast<size_t>(entry.stripeIndex / 64ULL);
        const size_t bitIdx  = static_cast<size_t>(entry.stripeIndex % 64ULL);
        isAllocated          = (wordIdx < ioCursor.allocationBitmapWords)
            && (((ioCursor.allocationBitmap[wordIdx] >> bitIdx) & 1ULL) != 0ULL);
    }
    if (!isAllocated) {
        ++ioReport.freeStripesSkipped;
        return;
    }
    uint32_t written = 0U;
    const bool ok    = entry.isRaidZ ? rebuildRaidZEntry(targetSlot, entry, written)
                                     : rebuildMirrorEntry(targetSlot, entry, written);
    if (ok) {
        ++ioReport.allocatedStripesRebuilt;
        ioReport.blocksWritten += written;
    } else {
        ++ioReport.failedStripes;
        ++ioCursor.unrecoverableCount;
    }
}

/// @brief Validate batch pointers, bounds, cursor state, and remaining pool stripes.
/// @satisfies REQ-ID-012-06
/// @param poolHealth Active pool health descriptor.
/// @param cursor Persistent resilver progress cursor.
/// @param entries Contiguous stripe descriptor slice pointer.
/// @param entryCount Number of entries in `entries`.
/// @return True when batch inputs stay inside valid resilver bounds.
[[nodiscard]] constexpr bool validateResilverBatch(const PoolHealthState& poolHealth, const ResilverCursor& cursor,
    const ResilverStripeEntry* entries, size_t entryCount) noexcept
{
    if ((entries == nullptr) || (entryCount == 0U) || (entryCount > kMaxResilverBatchStripes) || cursor.completed) {
        return false;
    }
    if ((poolHealth.memberCount == 0U) || (poolHealth.memberCount > kMaxPoolDevices)
        || (cursor.targetSlot >= poolHealth.memberCount) || (cursor.nextStripeIndex > cursor.totalPoolStripes)) {
        return false;
    }
    return entryCount <= (cursor.totalPoolStripes - cursor.nextStripeIndex);
}

/// @brief Execute one bounded resilver batch (`1..64` stripes) advancing `ioCursor`.
/// @satisfies REQ-ID-012-06
/// @param poolHealth Pool health state updated to `Online` on clean completion.
/// @param ioCursor Persistent resilver progress cursor.
/// @param entries Contiguous slice of stripe descriptors starting at `ioCursor.nextStripeIndex`.
/// @param entryCount Number of entries in `entries` (`1..64`).
/// @param outReport Output batch statistics and status.
/// @return Batch outcome status code.
[[nodiscard]] inline ResilverStatus resilverBatch(PoolHealthState& poolHealth, ResilverCursor& ioCursor,
    const ResilverStripeEntry* entries, size_t entryCount, ResilverReport& outReport) noexcept
{
    outReport = ResilverReport { };
    if (!validateResilverBatch(poolHealth, ioCursor, entries, entryCount)) {
        outReport.status = ResilverStatus::InvalidArguments;
        return outReport.status;
    }
    if (!canServeOnlineIo(poolHealth)) {
        outReport.status = ResilverStatus::QuorumLost;
        return outReport.status;
    }
    for (size_t i = 0U; i < entryCount; ++i) {
        if (entries[i].stripeIndex != ioCursor.nextStripeIndex) {
            outReport.status = ResilverStatus::InvalidArguments;
            return outReport.status;
        }
        processResilverEntry(ioCursor.targetSlot, entries[i], ioCursor, outReport);
        ++ioCursor.nextStripeIndex;
    }
    if (ioCursor.nextStripeIndex == ioCursor.totalPoolStripes) {
        if (ioCursor.unrecoverableCount == 0U) {
            poolHealth.members[ioCursor.targetSlot] = MemberHealth::Online;
            ioCursor.completed                      = true;
            outReport.status                        = ResilverStatus::Completed;
        } else {
            outReport.status = ResilverStatus::UnrecoverableExtent;
        }
    } else {
        outReport.status
            = (ioCursor.unrecoverableCount > 0U) ? ResilverStatus::UnrecoverableExtent : ResilverStatus::InProgress;
    }
    return outReport.status;
}

} // namespace ironduke::raid
