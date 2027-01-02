#pragma once

#include "ironduke/access/CapabilityBadge.hpp"
#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/workspace/SnapshotEngine.hpp"
#include "ironduke/workspace/SubvolumeManager.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Subvolume lifecycles, snapshots, rollback, Merkle diffs, agent sandboxes, commits, and streams.
namespace ironduke::workspace {

/// @brief Maximum concurrent isolated agent branches tracked inside one sandbox table.
inline constexpr size_t kMaxAgentBranches = 16U;

/// @brief Maximum staged path edits recorded inside one agent branch handle.
inline constexpr size_t kMaxBranchEdits = 32U;

/// @brief Status codes returned by agent workspace branch provisioning and cleanup.
/// @satisfies REQ-ID-007-05
enum class SandboxStatus : uint8_t {
    /// @brief Operation completed without error.
    Ok = 0U,
    /// @brief Caller provided zero identifiers or invalid branch parameters.
    InvalidArgs = 1U,
    /// @brief Capability badge failed verification or lacked write rights for the branch.
    BadgeDenied = 2U,
    /// @brief Base snapshot did not exist or refused cloning.
    SnapshotNotFound = 3U,
    /// @brief Branch identifier already existed inside the sandbox table.
    BranchExists = 4U,
    /// @brief Target branch identifier was absent.
    BranchNotFound = 5U,
    /// @brief Sandbox branch table reached `kMaxAgentBranches`.
    TableFull = 6U,
    /// @brief Requested operation targeted a non-active branch.
    BranchNotActive = 7U,
    /// @brief Branch reached `kMaxBranchEdits` staged edits.
    EditLimitExceeded = 8U,
};

/// @brief Lifecycle states transitioned by one isolated agent branch handle.
/// @satisfies REQ-ID-007-05
enum class BranchState : uint8_t {
    /// @brief Slot is empty and available.
    Unused = 0U,
    /// @brief Writable branch is active and isolated over its base snapshot.
    Active = 1U,
    /// @brief Branch deltas committed atomically to the base subvolume.
    Committed = 2U,
    /// @brief Branch was aborted and reclaimed leaving base subvolume intact.
    Discarded = 3U,
};

/// @brief One staged path modification recorded against the branch base generation digest.
/// @satisfies REQ-ID-007-05
struct BranchPathEdit {
    /// @brief Ordered `16 B` target path key inside the subvolume `B+tree`.
    cow::BTreeKey pathKey { };
    /// @brief Expected `256`-bit `BLAKE3` digest observed at branch spawn when `existedInBase` holds.
    security::Digest256 expectedBaseDigest { };
    /// @brief True when the path existed in the base snapshot when the edit staged.
    bool existedInBase { false };
    /// @brief True when the agent branch deleted the target path.
    bool deletedInBranch { false };
    /// @brief New child pointer published when `deletedInBranch` is false.
    cow::BTreeChildPtr newTargetPtr { };
};

/// @brief Handle describing one capability-scoped writable `AI` agent workspace branch.
/// @satisfies REQ-ID-007-05
struct AgentBranchHandle {
    /// @brief Unique non-zero branch identifier.
    uint64_t branchId { 0ULL };
    /// @brief Parent live subvolume receiving conflict-checked commits.
    cow::SubvolumeId baseSubvolumeId { };
    /// @brief Frozen base snapshot pinning the branch starting state.
    cow::SubvolumeId baseSnapshotId { };
    /// @brief Isolated writable clone subvolume assigned exclusively to this branch.
    cow::SubvolumeId branchSubvolumeId { };
    /// @brief Generation recorded on the frozen base snapshot.
    uint64_t baseGeneration { 0ULL };
    /// @brief Root `256`-bit `BLAKE3` digest of the frozen base snapshot.
    security::Digest256 baseRootDigest { };
    /// @brief Root `4096 B` block index of the frozen base snapshot.
    uint64_t baseRootBlockIdx { 0ULL };
    /// @brief Root `B+tree` level of the frozen base snapshot.
    uint32_t baseRootLevel { 0U };
    /// @brief Server `32 B` key verifying the presented agent badge on stage and commit.
    security::Digest256 badgeVerifyKey { };
    /// @brief Minimum badge revocation epoch accepted for this branch.
    uint64_t minBadgeEpoch { 1ULL };
    /// @brief Authenticated capability badge confining agent writes to `branchSubvolumeId`.
    access::CapabilityBadge agentBadge { };
    /// @brief Current lifecycle state of this branch handle.
    BranchState state { BranchState::Unused };
    /// @brief Count of staged path edits held inside `edits`.
    size_t editCount { 0U };
    /// @brief Fixed-capacity array of staged agent path edits.
    BranchPathEdit edits[kMaxBranchEdits] { };
};

/// @brief Specification bundling parameters to spawn a capability-scoped agent branch.
/// @satisfies REQ-ID-007-05
struct BranchSpawnSpec {
    /// @brief Unique non-zero branch identifier.
    uint64_t branchId { 0ULL };
    /// @brief Frozen read-only snapshot anchoring the branch.
    cow::SubvolumeId baseSnapshotId { };
    /// @brief New writable subvolume identifier assigned to the agent branch.
    cow::SubvolumeId branchSubvolumeId { };
    /// @brief Minimum valid badge revocation epoch accepted by the sandbox.
    uint64_t minBadgeEpoch { 1ULL };
    /// @brief Server `32 B` key verifying the presented agent badge.
    security::Digest256 badgeVerifyKey { };
    /// @brief Capability badge granting write access solely to `branchSubvolumeId`.
    access::CapabilityBadge agentBadge { };
};

/// @brief Fixed-capacity table tracking isolated `AI` agent workspace branches.
/// @satisfies REQ-ID-007-05
struct AgentWorkspaceSandbox {
    /// @brief Count of currently `Active` branches.
    size_t activeBranches { 0U };
    /// @brief Fixed-capacity array of agent branch handles.
    AgentBranchHandle branches[kMaxAgentBranches] { };
    /// @brief Bound subvolume manager updated when staging directly into branch trees.
    SubvolumeManager* manager { nullptr };
    /// @brief Optional shadow mutation context verifying base digests and writing branch edits.
    cow::ShadowMutationContext* shadowCtx { nullptr };
    /// @brief Live revocation epoch floor rejecting badges older than this epoch.
    uint64_t revokedBeforeEpoch { 0ULL };
};

/// @brief Locate a branch handle slot matching `branchId`.
/// @satisfies REQ-ID-007-05
/// @param sandbox Sandbox table to inspect.
/// @param branchId Target non-zero branch identifier.
/// @param outSlot Output slot index when found.
/// @return True when a non-`Unused` branch slot matches `branchId`.
[[nodiscard]] constexpr bool findBranchSlot(
    const AgentWorkspaceSandbox& sandbox, uint64_t branchId, size_t& outSlot) noexcept
{
    if (branchId == 0ULL) {
        return false;
    }
    size_t fallback = kMaxAgentBranches;
    for (size_t i = 0U; i < kMaxAgentBranches; ++i) {
        if ((sandbox.branches[i].state == BranchState::Unused) || (sandbox.branches[i].branchId != branchId)) {
            continue;
        }
        if (sandbox.branches[i].state == BranchState::Active) {
            outSlot = i;
            return true;
        }
        if (fallback == kMaxAgentBranches) {
            fallback = i;
        }
    }
    if (fallback < kMaxAgentBranches) {
        outSlot = fallback;
        return true;
    }
    return false;
}

/// @brief Provision a capability-scoped writable agent branch over a frozen snapshot.
/// @satisfies REQ-ID-007-05
/// @param sandbox Sandbox table updated with the new active branch handle.
/// @param snapEngine Snapshot registry anchoring the base snapshot.
/// @param mgr Subvolume manager registering the writable clone subvolume.
/// @param alloc Extent allocator sharing base snapshot extents.
/// @param spec Spawn specification carrying badge, snapshot, and branch identifiers.
/// @return `SandboxStatus::Ok` or fail-closed rejection code.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr SandboxStatus spawnAgentBranch(AgentWorkspaceSandbox& sandbox, SnapshotEngine& snapEngine,
    SubvolumeManager& mgr, cow::ExtentAllocator& alloc, const BranchSpawnSpec& spec) noexcept
{
    if ((spec.branchId == 0ULL) || (spec.baseSnapshotId.value == 0ULL) || (spec.branchSubvolumeId.value == 0ULL)) {
        return SandboxStatus::InvalidArgs;
    }
    const uint64_t effectiveMinEpoch
        = (sandbox.revokedBeforeEpoch > spec.minBadgeEpoch) ? sandbox.revokedBeforeEpoch : spec.minBadgeEpoch;
    if (access::verifyBadge(
            spec.badgeVerifyKey, spec.agentBadge, spec.branchSubvolumeId.value, effectiveMinEpoch, access::kRightWrite)
        != access::BadgeStatus::Ok) {
        return SandboxStatus::BadgeDenied;
    }
    size_t existing = 0U;
    size_t freeSlot = kMaxAgentBranches;
    if (findBranchSlot(sandbox, spec.branchId, existing)) {
        if (sandbox.branches[existing].state == BranchState::Active) {
            return SandboxStatus::BranchExists;
        }
        freeSlot = existing;
    }
    for (size_t i = 0U; (freeSlot == kMaxAgentBranches) && (i < kMaxAgentBranches); ++i) {
        if (sandbox.branches[i].state == BranchState::Unused) {
            freeSlot = i;
            break;
        }
    }
    if (freeSlot == kMaxAgentBranches) {
        for (size_t i = 0U; i < kMaxAgentBranches; ++i) {
            if ((sandbox.branches[i].state == BranchState::Discarded)
                || (sandbox.branches[i].state == BranchState::Committed)) {
                freeSlot = i;
                break;
            }
        }
    }
    if (freeSlot == kMaxAgentBranches) {
        return SandboxStatus::TableFull;
    }
    size_t snapSlot    = 0U;
    size_t mgrSnapSlot = 0U;
    if (!findSnapshotSlot(snapEngine, spec.baseSnapshotId, snapSlot)
        || !findSubvolumeSlot(mgr, spec.baseSnapshotId, mgrSnapSlot)) {
        return SandboxStatus::SnapshotNotFound;
    }
    if (cloneSnapshot(snapEngine, mgr, alloc, spec.baseSnapshotId, spec.branchSubvolumeId) != SnapshotStatus::Ok) {
        return SandboxStatus::SnapshotNotFound;
    }
    sandbox.branches[freeSlot]                   = AgentBranchHandle { };
    sandbox.branches[freeSlot].branchId          = spec.branchId;
    sandbox.branches[freeSlot].baseSubvolumeId   = snapEngine.snapshots[snapSlot].parentSubvolumeId;
    sandbox.branches[freeSlot].baseSnapshotId    = spec.baseSnapshotId;
    sandbox.branches[freeSlot].branchSubvolumeId = spec.branchSubvolumeId;
    sandbox.branches[freeSlot].baseGeneration    = snapEngine.snapshots[snapSlot].capturedGeneration;
    sandbox.branches[freeSlot].baseRootDigest    = snapEngine.snapshots[snapSlot].rootDigest;
    sandbox.branches[freeSlot].baseRootBlockIdx  = snapEngine.snapshots[snapSlot].rootBlockIdx;
    sandbox.branches[freeSlot].baseRootLevel     = mgr.slots[mgrSnapSlot].rootLevel;
    sandbox.branches[freeSlot].badgeVerifyKey    = spec.badgeVerifyKey;
    sandbox.branches[freeSlot].minBadgeEpoch     = spec.minBadgeEpoch;
    sandbox.branches[freeSlot].agentBadge        = spec.agentBadge;
    sandbox.branches[freeSlot].state             = BranchState::Active;
    sandbox.manager                              = &mgr;
    ++sandbox.activeBranches;
    return SandboxStatus::Ok;
}

/// @brief Stage one path edit inside an active capability-scoped agent branch.
/// @satisfies REQ-ID-007-05
/// @satisfies REQ-ID-007-08
/// @param sandbox Sandbox table owning the active branch.
/// @param branchId Target active branch identifier.
/// @param badgeKey Server `32 B` key verifying `callerBadge`.
/// @param callerBadge Capability badge presented by the agent.
/// @param edit Staged path creation, update, or deletion descriptor.
/// @return `SandboxStatus::Ok` or fail-closed rejection code.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline SandboxStatus stageBranchEdit(AgentWorkspaceSandbox& sandbox, uint64_t branchId,
    const security::Digest256& badgeKey, const access::CapabilityBadge& callerBadge,
    const BranchPathEdit& edit) noexcept
{
    size_t slot = 0U;
    if (!findBranchSlot(sandbox, branchId, slot)) {
        return SandboxStatus::BranchNotFound;
    }
    if (sandbox.branches[slot].state != BranchState::Active) {
        return SandboxStatus::BranchNotActive;
    }
    if (!security::constantTimeDigestEqual(badgeKey, sandbox.branches[slot].badgeVerifyKey)) {
        return SandboxStatus::BadgeDenied;
    }
    const uint64_t targetSubvol = sandbox.branches[slot].branchSubvolumeId.value;
    const uint64_t minEpoch     = sandbox.branches[slot].agentBadge.epoch;
    const uint64_t effectiveMin = (sandbox.revokedBeforeEpoch > minEpoch) ? sandbox.revokedBeforeEpoch : minEpoch;
    if (access::verifyBadge(badgeKey, callerBadge, targetSubvol, effectiveMin, access::kRightWrite)
        != access::BadgeStatus::Ok) {
        return SandboxStatus::BadgeDenied;
    }
    if ((callerBadge.rightsMask & (~sandbox.branches[slot].agentBadge.rightsMask)) != 0U) {
        return SandboxStatus::BadgeDenied;
    }
    if ((sandbox.shadowCtx != nullptr) && (sandbox.shadowCtx->store != nullptr)) {
        const cow::ShadowTreeRoot baseRoot {
            sandbox.branches[slot].baseSnapshotId.value,
            sandbox.branches[slot].baseRootBlockIdx,
            sandbox.branches[slot].baseGeneration,
            sandbox.branches[slot].baseRootLevel,
            sandbox.branches[slot].baseRootDigest,
        };
        cow::BTreeChildPtr basePtr { };
        const cow::TreeStatus baseRc = cow::lookup(*sandbox.shadowCtx->store, baseRoot, edit.pathKey, basePtr);
        if (edit.existedInBase) {
            if ((baseRc != cow::TreeStatus::Ok)
                || !security::constantTimeDigestEqual(basePtr.digest, edit.expectedBaseDigest)) {
                return SandboxStatus::InvalidArgs;
            }
        } else if (baseRc != cow::TreeStatus::NotFound) {
            return SandboxStatus::InvalidArgs;
        } else {
            // Newly created path verified absent in the frozen base snapshot.
        }
        if ((sandbox.manager != nullptr) && (sandbox.shadowCtx->allocator != nullptr)) {
            size_t bSlot = 0U;
            if (!findSubvolumeSlot(*sandbox.manager, sandbox.branches[slot].branchSubvolumeId, bSlot)) {
                return SandboxStatus::InvalidArgs;
            }
            const cow::ShadowTreeRoot branchRoot {
                targetSubvol,
                sandbox.manager->slots[bSlot].rootBlockIdx,
                sandbox.manager->slots[bSlot].generation,
                sandbox.manager->slots[bSlot].rootLevel,
                sandbox.manager->slots[bSlot].rootDigest,
            };
            cow::ShadowTreeRoot nextRoot { };
            const cow::TreeStatus mutRc = edit.deletedInBranch
                ? cow::removeShadow(*sandbox.shadowCtx, branchRoot, edit.pathKey, nextRoot)
                : cow::insertShadow(*sandbox.shadowCtx, branchRoot, { edit.pathKey, edit.newTargetPtr }, nextRoot);
            if (mutRc != cow::TreeStatus::Ok) {
                return SandboxStatus::InvalidArgs;
            }
            const cow::SubvolumeRootEntry updated {
                sandbox.branches[slot].branchSubvolumeId,
                nextRoot.blockIdx,
                nextRoot.generation,
                nextRoot.rootDigest,
                false,
                true,
            };
            if (cow::upsertRoot(sandbox.manager->rootTree, updated) != cow::SubvolumeStatus::Ok) {
                return SandboxStatus::InvalidArgs;
            }
            sandbox.manager->slots[bSlot].rootBlockIdx = nextRoot.blockIdx;
            sandbox.manager->slots[bSlot].rootLevel    = nextRoot.level;
            sandbox.manager->slots[bSlot].generation   = nextRoot.generation;
            sandbox.manager->slots[bSlot].rootDigest   = nextRoot.rootDigest;
        }
    }
    for (size_t i = 0U; i < sandbox.branches[slot].editCount; ++i) {
        if (cow::compareKeys(sandbox.branches[slot].edits[i].pathKey, edit.pathKey) == 0) {
            sandbox.branches[slot].edits[i] = edit;
            return SandboxStatus::Ok;
        }
    }
    if (sandbox.branches[slot].editCount >= kMaxBranchEdits) {
        return SandboxStatus::EditLimitExceeded;
    }
    const size_t idx                  = sandbox.branches[slot].editCount;
    sandbox.branches[slot].edits[idx] = edit;
    sandbox.branches[slot].editCount  = idx + 1U;
    return SandboxStatus::Ok;
}

/// @brief Abort and discard an active agent branch while leaving the base subvolume unchanged.
/// @satisfies REQ-ID-007-05
/// @param sandbox Sandbox table owning the active branch.
/// @param mgr Subvolume manager reclaiming the isolated branch subvolume.
/// @param alloc Extent allocator releasing branch-exclusive extents.
/// @param branchId Target active branch identifier.
/// @param retireGeneration Checkpoint generation protecting quarantined blocks.
/// @return `SandboxStatus::Ok`, `BranchNotFound`, or `BranchNotActive`.
[[nodiscard]] constexpr SandboxStatus discardAgentBranch(AgentWorkspaceSandbox& sandbox, SubvolumeManager& mgr,
    cow::ExtentAllocator& alloc, uint64_t branchId, uint64_t retireGeneration) noexcept
{
    if (retireGeneration == 0ULL) {
        return SandboxStatus::InvalidArgs;
    }
    size_t slot = 0U;
    if (!findBranchSlot(sandbox, branchId, slot)) {
        return SandboxStatus::BranchNotFound;
    }
    if (sandbox.branches[slot].state != BranchState::Active) {
        return SandboxStatus::BranchNotActive;
    }
    const cow::SubvolumeId branchSubvol = sandbox.branches[slot].branchSubvolumeId;
    for (size_t pass = 0U; pass < kMaxSubvolOwnedExtents + 1U; ++pass) {
        const DeleteBatchResult del
            = deleteSubvolumeBatch(mgr, alloc, branchSubvol, kMaxDeleteReclaimBatch, retireGeneration);
        if ((del.status != SubvolMgrStatus::Ok) || del.completed) {
            break;
        }
    }
    sandbox.branches[slot].state     = BranchState::Discarded;
    sandbox.branches[slot].editCount = 0U;
    --sandbox.activeBranches;
    return SandboxStatus::Ok;
}

} // namespace ironduke::workspace
