#pragma once

#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"
#include "ironduke/workspace/SnapshotEngine.hpp"
#include "ironduke/workspace/SubvolumeManager.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Subvolume lifecycles, snapshots, rollback, Merkle diffs, agent sandboxes, commits, and streams.
namespace ironduke::workspace {

/// @brief Status codes returned by atomic ancestor subvolume rollback operations.
/// @satisfies REQ-ID-007-03
enum class RollbackStatus : uint8_t {
    /// @brief Subvolume root restored atomically to the ancestor snapshot.
    Ok = 0U,
    /// @brief Caller supplied zero identifiers.
    InvalidArgs = 1U,
    /// @brief Target subvolume was missing or not live.
    TargetNotFound = 2U,
    /// @brief Target subvolume was read-only and refused rollback.
    TargetReadOnly = 3U,
    /// @brief Requested ancestor snapshot was missing.
    SnapshotNotFound = 4U,
    /// @brief Snapshot did not descend along the lineage of the target subvolume.
    NotAncestor = 5U,
    /// @brief Extent reference sharing or release failed.
    ExtentError = 6U,
};

/// @brief Outcome descriptor emitted after an atomic subvolume rollback.
/// @satisfies REQ-ID-007-03
struct RollbackResult {
    /// @brief Terminal rollback status code.
    RollbackStatus status { RollbackStatus::InvalidArgs };
    /// @brief New monotonic generation assigned to the restored root.
    uint64_t restoredGeneration { 0ULL };
    /// @brief Count of newer extents absent from the ancestor snapshot that released.
    uint64_t newerExtentsReleased { 0ULL };
    /// @brief Unshared blocks moved into quarantine for the next checkpoint commit.
    uint64_t blocksQuarantined { 0ULL };
};

/// @brief Check whether `snap` represents a valid ancestor snapshot for `target`.
/// @satisfies REQ-ID-007-03
/// @param snap Candidate snapshot metadata record.
/// @param target Live target subvolume descriptor.
/// @return True when `snap` matches target lineage and precedes or matches its generation.
[[nodiscard]] constexpr bool isValidAncestorSnapshot(
    const SnapshotMeta& snap, const SubvolumeDescriptor& target) noexcept
{
    if (!snap.active) {
        return false;
    }
    if (target.originSnapshotId.value == snap.snapshotId.value) {
        return snap.capturedGeneration <= target.generation;
    }
    if (snap.parentSubvolumeId.value != target.id.value) {
        return false;
    }
    if (snap.lineageEpoch == target.lineageEpoch) {
        return snap.capturedGeneration <= target.generation;
    }
    for (size_t i = 0U; i < target.ancestorHistoryCount; ++i) {
        if (target.ancestorHistoryEpoch[i] == snap.lineageEpoch) {
            return snap.capturedGeneration <= target.ancestorHistoryMaxGen[i];
        }
    }
    return false;
}

/// @brief Release extents referenced by `oldTarget` and tally newer unshared blocks.
/// @satisfies REQ-ID-007-03
/// @param alloc Extent allocator updated in place.
/// @param oldTarget Previous target descriptor before root swap.
/// @param snapDesc Ancestor snapshot descriptor restoring tracked extents.
/// @param retireGen Retirement generation passed to `cow::releaseExtent`.
/// @param ioRes Rollback outcome updated with released and quarantined counters.
/// @return True when every old extent released cleanly.
// clean-allow: CC-004
[[nodiscard]] constexpr bool releaseReplacedExtents(cow::ExtentAllocator& alloc, const SubvolumeDescriptor& oldTarget,
    const SubvolumeDescriptor& snapDesc, uint64_t retireGen, RollbackResult& ioRes) noexcept
{
    for (size_t i = 0U; i < oldTarget.extentCount; ++i) {
        const cow::ExtentRange ext = oldTarget.trackedExtents[i];
        bool keptInSnap            = false;
        for (size_t j = 0U; j < snapDesc.extentCount; ++j) {
            if ((snapDesc.trackedExtents[j].startBlock == ext.startBlock)
                && (snapDesc.trackedExtents[j].blockCount == ext.blockCount)) {
                keptInSnap = true;
                break;
            }
        }
        bool willQuarantine = false;
        for (size_t e = 0U; e < alloc.entryCount; ++e) {
            if (alloc.entries[e].active && (alloc.entries[e].range.startBlock == ext.startBlock)
                && (alloc.entries[e].range.blockCount == ext.blockCount) && (alloc.entries[e].refCount == 1ULL)) {
                willQuarantine = true;
                break;
            }
        }
        if (cow::releaseExtent(alloc, ext, retireGen) != cow::AllocStatus::Ok) {
            return false;
        }
        if (!keptInSnap) {
            ++ioRes.newerExtentsReleased;
            if (willQuarantine) {
                ioRes.blocksQuarantined += ext.blockCount;
            }
        }
    }
    return true;
}

/// @brief Atomically restore a writable subvolume root to a chosen ancestor snapshot.
/// @satisfies REQ-ID-007-03
/// @param mgr Subvolume manager owning both target and snapshot descriptors.
/// @param engine Snapshot registry authenticating ancestor lineage.
/// @param alloc Extent allocator retaining ancestor extents and releasing newer ones.
/// @param targetId Writable target subvolume identifier.
/// @param ancestorSnapshotId Chosen ancestor snapshot identifier.
/// @return `RollbackResult` reporting status, generation, and reclaimed blocks.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr RollbackResult rollbackToAncestor(SubvolumeManager& mgr, const SnapshotEngine& engine,
    cow::ExtentAllocator& alloc, cow::SubvolumeId targetId, cow::SubvolumeId ancestorSnapshotId) noexcept
{
    RollbackResult result { };
    if ((targetId.value == 0ULL) || (ancestorSnapshotId.value == 0ULL)) {
        return result;
    }
    size_t targetSlot = 0U;
    if (!findSubvolumeSlot(mgr, targetId, targetSlot) || (mgr.slots[targetSlot].state != SubvolLifecycleState::Live)) {
        result.status = RollbackStatus::TargetNotFound;
        return result;
    }
    if (mgr.slots[targetSlot].readOnly) {
        result.status = RollbackStatus::TargetReadOnly;
        return result;
    }
    size_t snapSlot    = 0U;
    size_t mgrSnapSlot = 0U;
    if (!findSnapshotSlot(engine, ancestorSnapshotId, snapSlot)
        || !findSubvolumeSlot(mgr, ancestorSnapshotId, mgrSnapSlot)) {
        result.status = RollbackStatus::SnapshotNotFound;
        return result;
    }
    if (!isValidAncestorSnapshot(engine.snapshots[snapSlot], mgr.slots[targetSlot])) {
        result.status = RollbackStatus::NotAncestor;
        return result;
    }
    const SubvolumeDescriptor oldTarget = mgr.slots[targetSlot];
    const SubvolumeDescriptor snapDesc  = mgr.slots[mgrSnapSlot];
    const uint64_t baseGen
        = (oldTarget.generation > alloc.committedGeneration) ? oldTarget.generation : alloc.committedGeneration;
    if (baseGen == UINT64_MAX) {
        result.status = RollbackStatus::ExtentError;
        return result;
    }
    const uint64_t newGen = baseGen + 1ULL;
    if (!shareTrackedExtents(alloc, snapDesc, newGen)) {
        result.status = RollbackStatus::ExtentError;
        return result;
    }
    const cow::SubvolumeRootEntry restored { targetId, snapDesc.rootBlockIdx, newGen, snapDesc.rootDigest, false,
        true };
    if (cow::upsertRoot(mgr.rootTree, restored) != cow::SubvolumeStatus::Ok) {
        for (size_t i = 0U; i < snapDesc.extentCount; ++i) {
            if (cow::releaseExtent(alloc, snapDesc.trackedExtents[i], newGen) != cow::AllocStatus::Ok) {
                break;
            }
        }
        result.status = RollbackStatus::ExtentError;
        return result;
    }
    if (!releaseReplacedExtents(alloc, oldTarget, snapDesc, newGen, result)) {
        const cow::SubvolumeRootEntry revertRoot { targetId, oldTarget.rootBlockIdx, oldTarget.generation,
            oldTarget.rootDigest, false, true };
        if (cow::upsertRoot(mgr.rootTree, revertRoot) != cow::SubvolumeStatus::Ok) {
            result.status = RollbackStatus::ExtentError;
            return result;
        }
        for (size_t i = 0U; i < snapDesc.extentCount; ++i) {
            if (cow::releaseExtent(alloc, snapDesc.trackedExtents[i], newGen) != cow::AllocStatus::Ok) {
                break;
            }
        }
        result.status = RollbackStatus::ExtentError;
        return result;
    }
    mgr.slots[targetSlot].rootBlockIdx = snapDesc.rootBlockIdx;
    mgr.slots[targetSlot].rootLevel    = snapDesc.rootLevel;
    mgr.slots[targetSlot].generation   = newGen;
    mgr.slots[targetSlot].rootDigest   = snapDesc.rootDigest;
    mgr.slots[targetSlot].extentCount  = snapDesc.extentCount;
    for (size_t i = 0U; i < snapDesc.extentCount; ++i) {
        mgr.slots[targetSlot].trackedExtents[i] = snapDesc.trackedExtents[i];
    }
    const uint64_t snapEpoch = engine.snapshots[snapSlot].lineageEpoch;
    const uint64_t snapGen   = engine.snapshots[snapSlot].capturedGeneration;
    if (snapEpoch == mgr.slots[targetSlot].lineageEpoch) {
        if (mgr.slots[targetSlot].ancestorHistoryCount < kMaxLineageHistory) {
            const size_t hIdx                                 = mgr.slots[targetSlot].ancestorHistoryCount;
            mgr.slots[targetSlot].ancestorHistoryEpoch[hIdx]  = snapEpoch;
            mgr.slots[targetSlot].ancestorHistoryMaxGen[hIdx] = snapGen;
            mgr.slots[targetSlot].ancestorHistoryCount        = hIdx + 1U;
        }
    } else {
        for (size_t k = 0U; k < mgr.slots[targetSlot].ancestorHistoryCount; ++k) {
            if (mgr.slots[targetSlot].ancestorHistoryEpoch[k] == snapEpoch) {
                mgr.slots[targetSlot].ancestorHistoryMaxGen[k] = snapGen;
                mgr.slots[targetSlot].ancestorHistoryCount     = k + 1U;
                break;
            }
        }
    }
    mgr.slots[targetSlot].lineageEpoch = mgr.slots[targetSlot].nextLineageEpoch;
    ++mgr.slots[targetSlot].nextLineageEpoch;
    result.restoredGeneration = newGen;
    result.status             = RollbackStatus::Ok;
    return result;
}

} // namespace ironduke::workspace
