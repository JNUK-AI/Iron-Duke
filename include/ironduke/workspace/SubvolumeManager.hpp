#pragma once

#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/security/Blake3Hasher.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Subvolume lifecycles, snapshots, rollback, Merkle diffs, agent sandboxes, commits, and streams.
namespace ironduke::workspace {

/// @brief Maximum managed subvolumes and snapshots tracked inside one pool table.
inline constexpr size_t kMaxManagedSubvolumes = 32U;

/// @brief Maximum owned extent descriptors tracked directly on one subvolume slot.
inline constexpr size_t kMaxSubvolOwnedExtents = 32U;

/// @brief Maximum extents reclaimed during one bounded deletion batch.
inline constexpr size_t kMaxDeleteReclaimBatch = 8U;

/// @brief Maximum ancestor lineage epochs retained across consecutive subvolume rollbacks.
inline constexpr size_t kMaxLineageHistory = 16U;

/// @brief Status codes returned by subvolume lifecycle and clone promotion operations.
/// @satisfies REQ-ID-007-01
enum class SubvolMgrStatus : uint8_t {
    /// @brief Operation completed without error.
    Ok = 0U,
    /// @brief Caller supplied zero identifiers or out-of-range block parameters.
    InvalidArgs = 1U,
    /// @brief Subvolume identifier already existed in the managed table.
    AlreadyExists = 2U,
    /// @brief Requested subvolume identifier was absent.
    NotFound = 3U,
    /// @brief Managed subvolume table reached `kMaxManagedSubvolumes`.
    TableFull = 4U,
    /// @brief Promotion targeted a subvolume with no origin snapshot link.
    NotAClone = 5U,
    /// @brief Deletion targeted a snapshot holding dependent clones.
    HasDependents = 6U,
    /// @brief Mutation or deletion targeted a read-only protected snapshot.
    ReadOnlyProtected = 7U,
    /// @brief Extent tracking table reached capacity or allocator rejected release.
    AllocFailure = 8U,
};

/// @brief Lifecycle states transitioned by one managed subvolume slot.
/// @satisfies REQ-ID-007-01
enum class SubvolLifecycleState : uint8_t {
    /// @brief Slot is empty and ready for allocation.
    Unused = 0U,
    /// @brief Subvolume or snapshot is live and addressable.
    Live = 1U,
    /// @brief Subvolume was unlinked and awaits remaining batch extent reclamation.
    Deleting = 2U,
};

/// @brief Lifecycle metadata descriptor for one independent subvolume or snapshot.
/// @satisfies REQ-ID-007-01
struct SubvolumeDescriptor {
    /// @brief Unique non-zero subvolume identifier.
    cow::SubvolumeId id { };
    /// @brief Origin snapshot identifier for writable clones (`0` when independent).
    cow::SubvolumeId originSnapshotId { };
    /// @brief Logical `4096 B` root block address for the subvolume `B+tree`.
    uint64_t rootBlockIdx { 0ULL };
    /// @brief Monotonic commit generation associated with the root.
    uint64_t generation { 0ULL };
    /// @brief Tree level stored on the root node (`0..7`).
    uint32_t rootLevel { 0U };
    /// @brief Expected `256`-bit `BLAKE3` digest of the root block.
    security::Digest256 rootDigest { };
    /// @brief Active dependent clone count preventing snapshot deletion.
    uint32_t dependentCount { 0U };
    /// @brief True for immutable read-only snapshots.
    bool readOnly { false };
    /// @brief Current lifecycle state of this slot.
    SubvolLifecycleState state { SubvolLifecycleState::Unused };
    /// @brief Number of populated extent entries inside `trackedExtents`.
    size_t extentCount { 0U };
    /// @brief Next extent index awaiting bounded batch release during deletion.
    size_t reclaimCursor { 0U };
    /// @brief Tracked contiguous physical extents referenced by this subvolume.
    cow::ExtentRange trackedExtents[kMaxSubvolOwnedExtents] { };
    /// @brief Active lineage epoch incremented on every rollback to invalidate discarded futures.
    uint64_t lineageEpoch { 1ULL };
    /// @brief Monotonic next lineage epoch issued during subsequent rollbacks.
    uint64_t nextLineageEpoch { 2ULL };
    /// @brief Number of valid ancestor epoch records stored in `ancestorHistoryEpoch`.
    size_t ancestorHistoryCount { 0U };
    /// @brief Historical lineage epochs remaining valid ancestors of this subvolume.
    uint64_t ancestorHistoryEpoch[kMaxLineageHistory] { };
    /// @brief Highest generation still reachable inside each recorded historical lineage epoch.
    uint64_t ancestorHistoryMaxGen[kMaxLineageHistory] { };
    /// @brief Optional mirror pointer synchronising `dependentCount` into `SnapshotMeta::dependentClones`.
    uint32_t* dependentMirror { nullptr };
};

/// @brief Outcome descriptor emitted by one bounded subvolume deletion batch.
/// @satisfies REQ-ID-007-01
struct DeleteBatchResult {
    /// @brief Terminal status of the deletion batch.
    SubvolMgrStatus status { SubvolMgrStatus::InvalidArgs };
    /// @brief Number of tracked extents processed in this batch.
    size_t extentsProcessed { 0U };
    /// @brief Unshared `4096 B` blocks moved into quarantine during this batch.
    uint64_t blocksQuarantined { 0ULL };
    /// @brief True when all tracked extents finished release and the slot cleared.
    bool completed { false };
};

/// @brief Fixed-capacity manager uniting subvolume root trees and lifecycle records.
/// @satisfies REQ-ID-007-01
struct SubvolumeManager {
    /// @brief Backing `CoW` subvolume root directory.
    cow::SubvolumeRootTree rootTree { };
    /// @brief Count of currently occupied (`Live` or `Deleting`) slots.
    size_t activeCount { 0U };
    /// @brief Fixed-capacity descriptor slots for managed subvolumes and snapshots.
    SubvolumeDescriptor slots[kMaxManagedSubvolumes] { };
};

/// @brief Locate the slot index matching non-zero `id` inside `mgr`.
/// @satisfies REQ-ID-007-01
/// @param mgr Manager state to search.
/// @param id Target non-zero subvolume identifier.
/// @param outSlot Output slot index when found.
/// @return True when an active (`Live` or `Deleting`) slot matches `id`.
[[nodiscard]] constexpr bool findSubvolumeSlot(
    const SubvolumeManager& mgr, cow::SubvolumeId id, size_t& outSlot) noexcept
{
    if (id.value == 0ULL) {
        return false;
    }
    for (size_t i = 0U; i < kMaxManagedSubvolumes; ++i) {
        if ((mgr.slots[i].state != SubvolLifecycleState::Unused) && (mgr.slots[i].id.value == id.value)) {
            outSlot = i;
            return true;
        }
    }
    return false;
}

/// @brief Create a new independent writable subvolume and register its root pointer.
/// @satisfies REQ-ID-007-01
/// @param mgr Subvolume manager updated on success.
/// @param id Unique non-zero subvolume identifier.
/// @param rootBlockIdx Initial root `4096 B` block index (`0` denotes an empty tree).
/// @param generation Positive initial generation within `kSubvolumeGenerationMask`.
/// @param rootDigest Expected `256`-bit `BLAKE3` root digest.
/// @return `SubvolMgrStatus::Ok` or fail-closed rejection code.
[[nodiscard]] constexpr SubvolMgrStatus createSubvolume(SubvolumeManager& mgr, cow::SubvolumeId id,
    uint64_t rootBlockIdx, uint64_t generation, const security::Digest256& rootDigest) noexcept
{
    if ((id.value == 0ULL) || (rootBlockIdx >= disk::kMaxVolumeBlocks) || (generation == 0ULL)
        || (generation > cow::kSubvolumeGenerationMask)) {
        return SubvolMgrStatus::InvalidArgs;
    }
    size_t existing = 0U;
    if (findSubvolumeSlot(mgr, id, existing)) {
        return SubvolMgrStatus::AlreadyExists;
    }
    size_t freeSlot = kMaxManagedSubvolumes;
    for (size_t i = 0U; i < kMaxManagedSubvolumes; ++i) {
        if (mgr.slots[i].state == SubvolLifecycleState::Unused) {
            freeSlot = i;
            break;
        }
    }
    if (freeSlot == kMaxManagedSubvolumes) {
        return SubvolMgrStatus::TableFull;
    }
    const cow::SubvolumeRootEntry rootEntry { id, rootBlockIdx, generation, rootDigest, false, true };
    if (cow::upsertRoot(mgr.rootTree, rootEntry) != cow::SubvolumeStatus::Ok) {
        return SubvolMgrStatus::InvalidArgs;
    }
    mgr.slots[freeSlot]              = SubvolumeDescriptor { };
    mgr.slots[freeSlot].id           = id;
    mgr.slots[freeSlot].rootBlockIdx = rootBlockIdx;
    mgr.slots[freeSlot].generation   = generation;
    mgr.slots[freeSlot].rootDigest   = rootDigest;
    mgr.slots[freeSlot].state        = SubvolLifecycleState::Live;
    ++mgr.activeCount;
    return SubvolMgrStatus::Ok;
}

/// @brief Attach one validated physical extent descriptor to a live writable subvolume.
/// @satisfies REQ-ID-007-01
/// @param mgr Subvolume manager owning the target slot.
/// @param id Target writable subvolume identifier.
/// @param range Valid contiguous physical extent range.
/// @return `SubvolMgrStatus::Ok`, `InvalidArgs`, `NotFound`, `ReadOnlyProtected`, or `AllocFailure`.
[[nodiscard]] constexpr SubvolMgrStatus attachSubvolumeExtent(
    SubvolumeManager& mgr, cow::SubvolumeId id, const cow::ExtentRange& range) noexcept
{
    if ((range.startBlock < cow::kFirstAllocatableBlock) || (range.blockCount == 0ULL)) {
        return SubvolMgrStatus::InvalidArgs;
    }
    size_t slot = 0U;
    if (!findSubvolumeSlot(mgr, id, slot) || (mgr.slots[slot].state != SubvolLifecycleState::Live)) {
        return SubvolMgrStatus::NotFound;
    }
    if (mgr.slots[slot].readOnly) {
        return SubvolMgrStatus::ReadOnlyProtected;
    }
    if (mgr.slots[slot].extentCount >= kMaxSubvolOwnedExtents) {
        return SubvolMgrStatus::AllocFailure;
    }
    const size_t idx                    = mgr.slots[slot].extentCount;
    mgr.slots[slot].trackedExtents[idx] = range;
    mgr.slots[slot].extentCount         = idx + 1U;
    return SubvolMgrStatus::Ok;
}

/// @brief Promote a writable clone to an independent subvolume by detaching its origin link.
/// @satisfies REQ-ID-007-01
/// @param mgr Subvolume manager tracking both clone and origin snapshot slots.
/// @param cloneId Target clone subvolume identifier.
/// @return `SubvolMgrStatus::Ok`, `NotFound`, or `NotAClone`.
[[nodiscard]] constexpr SubvolMgrStatus promoteClone(SubvolumeManager& mgr, cow::SubvolumeId cloneId) noexcept
{
    size_t slot = 0U;
    if (!findSubvolumeSlot(mgr, cloneId, slot) || (mgr.slots[slot].state != SubvolLifecycleState::Live)) {
        return SubvolMgrStatus::NotFound;
    }
    const cow::SubvolumeId origin = mgr.slots[slot].originSnapshotId;
    if (origin.value == 0ULL) {
        return SubvolMgrStatus::NotAClone;
    }
    size_t originSlot = 0U;
    if (findSubvolumeSlot(mgr, origin, originSlot) && (mgr.slots[originSlot].dependentCount > 0U)) {
        --mgr.slots[originSlot].dependentCount;
        if (mgr.slots[originSlot].dependentMirror != nullptr) {
            *mgr.slots[originSlot].dependentMirror = mgr.slots[originSlot].dependentCount;
        }
    }
    mgr.slots[slot].originSnapshotId = cow::SubvolumeId { 0ULL };
    return SubvolMgrStatus::Ok;
}

/// @brief Reclaim unshared extents for a deleted subvolume in one bounded batch.
/// @satisfies REQ-ID-007-01
/// @param mgr Subvolume manager owning the deleting slot.
/// @param alloc Extent allocator tracking shared reference counts and quarantine.
/// @param id Target writable subvolume identifier to delete.
/// @param maxBatchExtents Maximum extents released in this call (capped at `kMaxDeleteReclaimBatch`).
/// @param retireGeneration Checkpoint generation protecting quarantined blocks until commit.
/// @return `DeleteBatchResult` reporting progress, quarantined blocks, and completion.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr DeleteBatchResult deleteSubvolumeBatch(SubvolumeManager& mgr, cow::ExtentAllocator& alloc,
    cow::SubvolumeId id, size_t maxBatchExtents, uint64_t retireGeneration) noexcept
{
    DeleteBatchResult result { };
    if ((id.value == 0ULL) || (maxBatchExtents == 0U) || (retireGeneration == 0ULL)) {
        return result;
    }
    size_t slot = 0U;
    if (!findSubvolumeSlot(mgr, id, slot)) {
        result.status = SubvolMgrStatus::NotFound;
        return result;
    }
    if (mgr.slots[slot].readOnly) {
        result.status = SubvolMgrStatus::ReadOnlyProtected;
        return result;
    }
    if (mgr.slots[slot].dependentCount > 0U) {
        result.status = SubvolMgrStatus::HasDependents;
        return result;
    }
    if (mgr.slots[slot].state == SubvolLifecycleState::Live) {
        const cow::SubvolumeStatus rmRc = cow::removeRoot(mgr.rootTree, id);
        if ((rmRc != cow::SubvolumeStatus::Ok) && (rmRc != cow::SubvolumeStatus::NotFound)) {
            result.status = SubvolMgrStatus::AllocFailure;
            return result;
        }
        const cow::SubvolumeId origin = mgr.slots[slot].originSnapshotId;
        size_t originSlot             = 0U;
        if ((origin.value != 0ULL) && findSubvolumeSlot(mgr, origin, originSlot)
            && (mgr.slots[originSlot].dependentCount > 0U)) {
            --mgr.slots[originSlot].dependentCount;
            if (mgr.slots[originSlot].dependentMirror != nullptr) {
                *mgr.slots[originSlot].dependentMirror = mgr.slots[originSlot].dependentCount;
            }
        }
        mgr.slots[slot].originSnapshotId = cow::SubvolumeId { 0ULL };
        mgr.slots[slot].state            = SubvolLifecycleState::Deleting;
    }
    const size_t limit = (maxBatchExtents > kMaxDeleteReclaimBatch) ? kMaxDeleteReclaimBatch : maxBatchExtents;
    while ((result.extentsProcessed < limit) && (mgr.slots[slot].reclaimCursor < mgr.slots[slot].extentCount)) {
        const cow::ExtentRange ext = mgr.slots[slot].trackedExtents[mgr.slots[slot].reclaimCursor];
        bool willQuarantine        = false;
        for (size_t e = 0U; e < alloc.entryCount; ++e) {
            if (alloc.entries[e].active && (alloc.entries[e].range.startBlock == ext.startBlock)
                && (alloc.entries[e].range.blockCount == ext.blockCount) && (alloc.entries[e].refCount == 1ULL)) {
                willQuarantine = true;
                break;
            }
        }
        if (cow::releaseExtent(alloc, ext, retireGeneration) != cow::AllocStatus::Ok) {
            result.status = SubvolMgrStatus::AllocFailure;
            return result;
        }
        if (willQuarantine) {
            result.blocksQuarantined += ext.blockCount;
        }
        ++mgr.slots[slot].reclaimCursor;
        ++result.extentsProcessed;
    }
    if (mgr.slots[slot].reclaimCursor == mgr.slots[slot].extentCount) {
        mgr.slots[slot] = SubvolumeDescriptor { };
        --mgr.activeCount;
        result.completed = true;
    }
    result.status = SubvolMgrStatus::Ok;
    return result;
}

} // namespace ironduke::workspace
