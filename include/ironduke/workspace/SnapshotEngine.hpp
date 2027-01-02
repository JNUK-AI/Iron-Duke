#pragma once

#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"
#include "ironduke/workspace/SubvolumeManager.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Subvolume lifecycles, snapshots, rollback, Merkle diffs, agent sandboxes, commits, and streams.
namespace ironduke::workspace {

/// @brief Maximum immutable snapshot metadata entries retained in one engine table.
inline constexpr size_t kMaxSnapshots = 32U;

/// @brief Status codes returned by snapshot capture, cloning, pinning, and deletion.
/// @satisfies REQ-ID-007-02
enum class SnapshotStatus : uint8_t {
    /// @brief Operation completed without error.
    Ok = 0U,
    /// @brief Caller passed zero identifiers or invalid state.
    InvalidArgs = 1U,
    /// @brief Source subvolume or snapshot identifier was absent.
    SourceNotFound = 2U,
    /// @brief Target snapshot or clone identifier already existed.
    AlreadyExists = 3U,
    /// @brief Snapshot table or subvolume manager reached capacity.
    TableFull = 4U,
    /// @brief Clone request targeted a writable subvolume instead of a read-only snapshot.
    NotReadOnlySnapshot = 5U,
    /// @brief Snapshot deletion refused because dependent clones or boot pins existed.
    DependentClonesExist = 6U,
    /// @brief Sharing or releasing extent references failed.
    ExtentRefError = 7U,
};

/// @brief Metadata record tracking one read-only snapshot and its dependency guards.
/// @satisfies REQ-ID-007-02
struct SnapshotMeta {
    /// @brief Unique non-zero snapshot subvolume identifier.
    cow::SubvolumeId snapshotId { };
    /// @brief Parent subvolume identifier from which the snapshot was captured.
    cow::SubvolumeId parentSubvolumeId { };
    /// @brief Frozen `4096 B` root block index of the snapshot tree.
    uint64_t rootBlockIdx { 0ULL };
    /// @brief Generation captured when the snapshot was frozen.
    uint64_t capturedGeneration { 0ULL };
    /// @brief Expected `256`-bit `BLAKE3` digest of the frozen root node.
    security::Digest256 rootDigest { };
    /// @brief Count of active dependent clones preventing deletion.
    uint32_t dependentClones { 0U };
    /// @brief True when a Boot Environment pins this snapshot against deletion.
    bool bootPinned { false };
    /// @brief True while this snapshot slot remains active.
    bool active { false };
    /// @brief Lineage epoch active on the parent subvolume when this snapshot froze.
    uint64_t lineageEpoch { 1ULL };
};

/// @brief Fixed-capacity registry of immutable snapshots and dependency counters.
/// @satisfies REQ-ID-007-02
struct SnapshotEngine {
    /// @brief Count of active snapshots held inside `snapshots`.
    size_t snapshotCount { 0U };
    /// @brief Fixed-capacity snapshot metadata table.
    SnapshotMeta snapshots[kMaxSnapshots] { };
};

/// @brief Locate an active snapshot metadata slot matching `snapshotId`.
/// @satisfies REQ-ID-007-02
/// @param engine Snapshot registry to search.
/// @param snapshotId Target non-zero snapshot identifier.
/// @param outSlot Output slot index when found.
/// @return True when an active slot matches `snapshotId`.
[[nodiscard]] constexpr bool findSnapshotSlot(
    const SnapshotEngine& engine, cow::SubvolumeId snapshotId, size_t& outSlot) noexcept
{
    if (snapshotId.value == 0ULL) {
        return false;
    }
    for (size_t i = 0U; i < kMaxSnapshots; ++i) {
        if (engine.snapshots[i].active && (engine.snapshots[i].snapshotId.value == snapshotId.value)) {
            outSlot = i;
            return true;
        }
    }
    return false;
}

/// @brief Increment shared reference counts for all extents tracked on `src` with rollback.
/// @satisfies REQ-ID-007-02
/// @param alloc Extent allocator tracking reference counts.
/// @param src Source subvolume descriptor supplying tracked extents.
/// @param rollbackGen Retirement generation used when unwinding partial increments.
/// @return `true` when every tracked extent incremented cleanly.
[[nodiscard]] constexpr bool shareTrackedExtents(
    cow::ExtentAllocator& alloc, const SubvolumeDescriptor& src, uint64_t rollbackGen) noexcept
{
    size_t shared = 0U;
    for (size_t i = 0U; i < src.extentCount; ++i) {
        if (cow::incrementExtentRef(alloc, src.trackedExtents[i]) != cow::AllocStatus::Ok) {
            for (size_t r = 0U; r < shared; ++r) {
                if (cow::releaseExtent(alloc, src.trackedExtents[r], rollbackGen) != cow::AllocStatus::Ok) {
                    return false;
                }
            }
            return false;
        }
        ++shared;
    }
    return true;
}

/// @brief Capture an atomic read-only `O(1)` snapshot sharing extents with `sourceId`.
/// @satisfies REQ-ID-007-02
/// @param engine Snapshot registry updated with the new snapshot record.
/// @param mgr Subvolume manager registering the read-only snapshot root.
/// @param alloc Extent allocator incrementing shared extent references.
/// @param sourceId Live source subvolume identifier.
/// @param snapshotId Unique non-zero identifier assigned to the snapshot.
/// @return `SnapshotStatus::Ok` or fail-closed rejection code.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr SnapshotStatus takeSnapshot(SnapshotEngine& engine, SubvolumeManager& mgr,
    cow::ExtentAllocator& alloc, cow::SubvolumeId sourceId, cow::SubvolumeId snapshotId) noexcept
{
    if ((sourceId.value == 0ULL) || (snapshotId.value == 0ULL) || (sourceId.value == snapshotId.value)) {
        return SnapshotStatus::InvalidArgs;
    }
    size_t srcSlot = 0U;
    if (!findSubvolumeSlot(mgr, sourceId, srcSlot) || (mgr.slots[srcSlot].state != SubvolLifecycleState::Live)) {
        return SnapshotStatus::SourceNotFound;
    }
    size_t existing = 0U;
    if (findSubvolumeSlot(mgr, snapshotId, existing) || findSnapshotSlot(engine, snapshotId, existing)) {
        return SnapshotStatus::AlreadyExists;
    }
    size_t snapSlot = kMaxSnapshots;
    for (size_t i = 0U; i < kMaxSnapshots; ++i) {
        if (!engine.snapshots[i].active) {
            snapSlot = i;
            break;
        }
    }
    size_t mgrSlot = kMaxManagedSubvolumes;
    for (size_t i = 0U; i < kMaxManagedSubvolumes; ++i) {
        if (mgr.slots[i].state == SubvolLifecycleState::Unused) {
            mgrSlot = i;
            break;
        }
    }
    if ((snapSlot == kMaxSnapshots) || (mgrSlot == kMaxManagedSubvolumes)) {
        return SnapshotStatus::TableFull;
    }
    const SubvolumeDescriptor src = mgr.slots[srcSlot];
    if (src.generation == UINT64_MAX) {
        return SnapshotStatus::InvalidArgs;
    }
    if (!shareTrackedExtents(alloc, src, src.generation + 1ULL)) {
        return SnapshotStatus::ExtentRefError;
    }
    const cow::SubvolumeRootEntry roRoot { snapshotId, src.rootBlockIdx, src.generation, src.rootDigest, true, true };
    if (cow::upsertRoot(mgr.rootTree, roRoot) != cow::SubvolumeStatus::Ok) {
        for (size_t i = 0U; i < src.extentCount; ++i) {
            if (cow::releaseExtent(alloc, src.trackedExtents[i], src.generation + 1ULL) != cow::AllocStatus::Ok) {
                return SnapshotStatus::ExtentRefError;
            }
        }
        return SnapshotStatus::InvalidArgs;
    }
    mgr.slots[mgrSlot]                  = src;
    mgr.slots[mgrSlot].id               = snapshotId;
    mgr.slots[mgrSlot].originSnapshotId = cow::SubvolumeId { 0ULL };
    mgr.slots[mgrSlot].dependentCount   = 0U;
    mgr.slots[mgrSlot].readOnly         = true;
    mgr.slots[mgrSlot].state            = SubvolLifecycleState::Live;
    mgr.slots[mgrSlot].reclaimCursor    = 0U;
    ++mgr.activeCount;
    engine.snapshots[snapSlot]
        = { snapshotId, sourceId, src.rootBlockIdx, src.generation, src.rootDigest, 0U, false, true, src.lineageEpoch };
    mgr.slots[mgrSlot].dependentMirror = &engine.snapshots[snapSlot].dependentClones;
    ++engine.snapshotCount;
    return SnapshotStatus::Ok;
}

/// @brief Create a writable clone referencing a frozen read-only snapshot.
/// @satisfies REQ-ID-007-02
/// @param engine Snapshot registry recording dependent clone counts.
/// @param mgr Subvolume manager registering the writable clone slot.
/// @param alloc Extent allocator sharing referenced extents with zero copies.
/// @param snapshotId Existing read-only snapshot identifier.
/// @param cloneId Unique non-zero identifier for the new writable clone.
/// @return `SnapshotStatus::Ok` or fail-closed rejection code.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr SnapshotStatus cloneSnapshot(SnapshotEngine& engine, SubvolumeManager& mgr,
    cow::ExtentAllocator& alloc, cow::SubvolumeId snapshotId, cow::SubvolumeId cloneId) noexcept
{
    if ((snapshotId.value == 0ULL) || (cloneId.value == 0ULL) || (snapshotId.value == cloneId.value)) {
        return SnapshotStatus::InvalidArgs;
    }
    size_t snapSlot    = 0U;
    size_t mgrSnapSlot = 0U;
    if (!findSnapshotSlot(engine, snapshotId, snapSlot) || !findSubvolumeSlot(mgr, snapshotId, mgrSnapSlot)) {
        return SnapshotStatus::SourceNotFound;
    }
    if (!mgr.slots[mgrSnapSlot].readOnly) {
        return SnapshotStatus::NotReadOnlySnapshot;
    }
    size_t existing = 0U;
    if (findSubvolumeSlot(mgr, cloneId, existing)) {
        return SnapshotStatus::AlreadyExists;
    }
    size_t freeSlot = kMaxManagedSubvolumes;
    for (size_t i = 0U; i < kMaxManagedSubvolumes; ++i) {
        if (mgr.slots[i].state == SubvolLifecycleState::Unused) {
            freeSlot = i;
            break;
        }
    }
    if (freeSlot == kMaxManagedSubvolumes) {
        return SnapshotStatus::TableFull;
    }
    const SubvolumeDescriptor snapDesc = mgr.slots[mgrSnapSlot];
    const uint64_t baseGen
        = (snapDesc.generation > alloc.committedGeneration) ? snapDesc.generation : alloc.committedGeneration;
    if (baseGen == UINT64_MAX) {
        return SnapshotStatus::InvalidArgs;
    }
    const uint64_t nextGen = baseGen + 1ULL;
    if (!shareTrackedExtents(alloc, snapDesc, nextGen)) {
        return SnapshotStatus::ExtentRefError;
    }
    const cow::SubvolumeRootEntry cloneRoot { cloneId, snapDesc.rootBlockIdx, snapDesc.generation, snapDesc.rootDigest,
        false, true };
    if (cow::upsertRoot(mgr.rootTree, cloneRoot) != cow::SubvolumeStatus::Ok) {
        for (size_t i = 0U; i < snapDesc.extentCount; ++i) {
            if (cow::releaseExtent(alloc, snapDesc.trackedExtents[i], nextGen) != cow::AllocStatus::Ok) {
                return SnapshotStatus::ExtentRefError;
            }
        }
        return SnapshotStatus::InvalidArgs;
    }
    mgr.slots[freeSlot]                  = snapDesc;
    mgr.slots[freeSlot].id               = cloneId;
    mgr.slots[freeSlot].originSnapshotId = snapshotId;
    mgr.slots[freeSlot].generation       = snapDesc.generation;
    mgr.slots[freeSlot].dependentCount   = 0U;
    mgr.slots[freeSlot].dependentMirror  = nullptr;
    mgr.slots[freeSlot].readOnly         = false;
    mgr.slots[freeSlot].state            = SubvolLifecycleState::Live;
    mgr.slots[freeSlot].reclaimCursor    = 0U;
    ++mgr.activeCount;
    ++mgr.slots[mgrSnapSlot].dependentCount;
    engine.snapshots[snapSlot].dependentClones = mgr.slots[mgrSnapSlot].dependentCount;
    return SnapshotStatus::Ok;
}

/// @brief Pin or unpin an active snapshot on behalf of a Boot Environment.
/// @satisfies REQ-ID-007-02
/// @param engine Snapshot registry containing the target snapshot.
/// @param snapshotId Target snapshot identifier.
/// @param pinned True to block snapshot deletion for boot safety.
/// @return `SnapshotStatus::Ok` or `SourceNotFound`.
[[nodiscard]] constexpr SnapshotStatus setSnapshotBootPin(
    SnapshotEngine& engine, cow::SubvolumeId snapshotId, bool pinned) noexcept
{
    size_t snapSlot = 0U;
    if (!findSnapshotSlot(engine, snapshotId, snapSlot)) {
        return SnapshotStatus::SourceNotFound;
    }
    engine.snapshots[snapSlot].bootPinned = pinned;
    return SnapshotStatus::Ok;
}

/// @brief Synchronise snapshot dependent-clone counts from the subvolume manager.
/// @satisfies REQ-ID-007-02
/// @param engine Snapshot registry updated in place.
/// @param mgr Subvolume manager supplying authoritative dependency counts.
constexpr void syncSnapshotDependents(SnapshotEngine& engine, const SubvolumeManager& mgr) noexcept
{
    for (size_t i = 0U; i < kMaxSnapshots; ++i) {
        if (!engine.snapshots[i].active) {
            continue;
        }
        size_t mgrSlot = 0U;
        if (findSubvolumeSlot(mgr, engine.snapshots[i].snapshotId, mgrSlot)) {
            engine.snapshots[i].dependentClones = mgr.slots[mgrSlot].dependentCount;
        }
    }
}

/// @brief Delete an unpinned snapshot bearing zero dependent clones and release its references.
/// @satisfies REQ-ID-007-02
/// @param engine Snapshot registry updated on deletion.
/// @param mgr Subvolume manager holding the read-only snapshot slot.
/// @param alloc Extent allocator releasing snapshot extent references.
/// @param snapshotId Target snapshot identifier to remove.
/// @param retireGeneration Checkpoint generation protecting quarantined blocks.
/// @return `SnapshotStatus::Ok`, `SourceNotFound`, `DependentClonesExist`, or `ExtentRefError`.
// clean-allow: CC-004
[[nodiscard]] constexpr SnapshotStatus deleteSnapshot(SnapshotEngine& engine, SubvolumeManager& mgr,
    cow::ExtentAllocator& alloc, cow::SubvolumeId snapshotId, uint64_t retireGeneration) noexcept
{
    if ((snapshotId.value == 0ULL) || (retireGeneration == 0ULL)) {
        return SnapshotStatus::InvalidArgs;
    }
    syncSnapshotDependents(engine, mgr);
    size_t snapSlot    = 0U;
    size_t mgrSnapSlot = 0U;
    if (!findSnapshotSlot(engine, snapshotId, snapSlot) || !findSubvolumeSlot(mgr, snapshotId, mgrSnapSlot)) {
        return SnapshotStatus::SourceNotFound;
    }
    if ((engine.snapshots[snapSlot].dependentClones > 0U) || engine.snapshots[snapSlot].bootPinned
        || (mgr.slots[mgrSnapSlot].dependentCount > 0U)) {
        return SnapshotStatus::DependentClonesExist;
    }
    const cow::SubvolumeStatus rmRc = cow::removeSnapshotRoot(mgr.rootTree, snapshotId);
    if ((rmRc != cow::SubvolumeStatus::Ok) && (rmRc != cow::SubvolumeStatus::NotFound)) {
        return SnapshotStatus::ExtentRefError;
    }
    for (size_t i = 0U; i < mgr.slots[mgrSnapSlot].extentCount; ++i) {
        if (cow::releaseExtent(alloc, mgr.slots[mgrSnapSlot].trackedExtents[i], retireGeneration)
            != cow::AllocStatus::Ok) {
            return SnapshotStatus::ExtentRefError;
        }
    }
    mgr.slots[mgrSnapSlot].dependentMirror = nullptr;
    mgr.slots[mgrSnapSlot]                 = SubvolumeDescriptor { };
    --mgr.activeCount;
    engine.snapshots[snapSlot] = SnapshotMeta { };
    --engine.snapshotCount;
    return SnapshotStatus::Ok;
}

} // namespace ironduke::workspace
