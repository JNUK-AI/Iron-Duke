#pragma once

#include "ironduke/access/CapabilityBadge.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/workspace/AgentWorkspaceSandbox.hpp"
#include "ironduke/workspace/SubvolumeManager.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Subvolume lifecycles, snapshots, rollback, Merkle diffs, agent sandboxes, commits, and streams.
namespace ironduke::workspace {

/// @brief Maximum conflict descriptors returned when a branch commit fails closed.
inline constexpr size_t kMaxMergeConflicts = 16U;

/// @brief Status codes returned by conflict-checked agent workspace commits.
/// @satisfies REQ-ID-007-06
enum class CommitStatus : uint8_t {
    /// @brief All staged deltas committed atomically to the base subvolume.
    Ok = 0U,
    /// @brief Caller supplied zero identifiers or incomplete shadow context.
    InvalidArgs = 1U,
    /// @brief Requested branch did not exist or was not active.
    BranchNotActive = 2U,
    /// @brief Base target subvolume was absent from the manager.
    TargetNotFound = 3U,
    /// @brief Base target subvolume was read-only and refused writes.
    TargetReadOnly = 4U,
    /// @brief One or more target paths changed since branch base generation.
    ConflictDetected = 5U,
    /// @brief Shadow `B+tree` insertion or removal failed during commit.
    TreeFailure = 6U,
    /// @brief Branch capability badge failed verification or was revoked before commit.
    BadgeDenied = 7U,
};

/// @brief Conflict category reported for a diverged target path during commit.
/// @satisfies REQ-ID-007-06
enum class ConflictReason : uint8_t {
    /// @brief Path matched base snapshot state with zero conflict.
    None = 0U,
    /// @brief Existing base path changed digest inside the live target.
    ModifiedInTarget = 1U,
    /// @brief Newly added branch path already existed inside the live target.
    CreatedInTarget = 2U,
    /// @brief Previously existing base path vanished from the live target.
    DeletedInTarget = 3U,
    /// @brief Live target tree lookup failed integrity verification during conflict scan.
    CorruptTarget = 4U,
};

/// @brief Conflict report record pairing expected base digest with observed live digest.
/// @satisfies REQ-ID-007-06
struct MergeConflict {
    /// @brief Conflicting `16 B` path key inside the subvolume `B+tree`.
    cow::BTreeKey pathKey { };
    /// @brief Detected conflict classification.
    ConflictReason reason { ConflictReason::None };
    /// @brief Expected `256`-bit digest captured at branch base generation.
    security::Digest256 expectedBaseDigest { };
    /// @brief Observed `256`-bit digest currently present inside the target root.
    security::Digest256 observedTargetDigest { };
};

/// @brief Outcome descriptor emitted after attempting an atomic branch commit.
/// @satisfies REQ-ID-007-06
struct CommitOutcome {
    /// @brief Terminal commit status code.
    CommitStatus status { CommitStatus::InvalidArgs };
    /// @brief New target generation assigned on `CommitStatus::Ok`.
    uint64_t committedGeneration { 0ULL };
    /// @brief Number of staged edits applied atomically on success.
    size_t appliedEdits { 0U };
    /// @brief Number of conflict records stored in `conflicts`.
    size_t conflictCount { 0U };
    /// @brief Fixed-capacity list of detected path conflicts.
    MergeConflict conflicts[kMaxMergeConflicts] { };
};

/// @brief Check whether one staged edit conflicts with the current live target `B+tree`.
/// @satisfies REQ-ID-007-06
/// @param store Backing block store containing live target nodes.
/// @param liveRoot Current live root descriptor of the base subvolume.
/// @param edit Staged agent branch path edit to check.
/// @param outConflict Output conflict descriptor when a conflict exists.
/// @return True when target path state diverged from the branch base snapshot.
[[nodiscard]] constexpr bool inspectPathConflict(const cow::ShadowBlockStore& store,
    const cow::ShadowTreeRoot& liveRoot, const BranchPathEdit& edit, MergeConflict& outConflict) noexcept
{
    outConflict = MergeConflict { };
    cow::BTreeChildPtr livePtr { };
    const cow::TreeStatus rc = cow::lookup(store, liveRoot, edit.pathKey, livePtr);
    if ((rc != cow::TreeStatus::Ok) && (rc != cow::TreeStatus::NotFound)) {
        outConflict = { edit.pathKey, ConflictReason::CorruptTarget, edit.expectedBaseDigest, security::Digest256 { } };
        return true;
    }
    if (!edit.existedInBase) {
        if (rc == cow::TreeStatus::Ok) {
            outConflict = { edit.pathKey, ConflictReason::CreatedInTarget, edit.expectedBaseDigest, livePtr.digest };
            return true;
        }
        return false;
    }
    if (rc == cow::TreeStatus::NotFound) {
        outConflict
            = { edit.pathKey, ConflictReason::DeletedInTarget, edit.expectedBaseDigest, security::Digest256 { } };
        return true;
    }
    if (!security::constantTimeDigestEqual(livePtr.digest, edit.expectedBaseDigest)) {
        outConflict = { edit.pathKey, ConflictReason::ModifiedInTarget, edit.expectedBaseDigest, livePtr.digest };
        return true;
    }
    return false;
}

/// @brief Scan every staged edit in `branch` and record all target path conflicts.
/// @satisfies REQ-ID-007-06
/// @param store Backing block store containing live target nodes.
/// @param liveRoot Current live root descriptor of the base subvolume.
/// @param branch Active agent workspace branch handle.
/// @param outOutcome Output outcome populated with conflict descriptors.
/// @return Count of detected conflicts (`0` when clean to commit).
[[nodiscard]] constexpr size_t detectBranchConflicts(const cow::ShadowBlockStore& store,
    const cow::ShadowTreeRoot& liveRoot, const AgentBranchHandle& branch, CommitOutcome& outOutcome) noexcept
{
    size_t total = 0U;
    for (size_t i = 0U; i < branch.editCount; ++i) {
        MergeConflict conflict { };
        if (inspectPathConflict(store, liveRoot, branch.edits[i], conflict)) {
            if (outOutcome.conflictCount < kMaxMergeConflicts) {
                outOutcome.conflicts[outOutcome.conflictCount] = conflict;
                ++outOutcome.conflictCount;
            }
            ++total;
        }
    }
    return total;
}

/// @brief Apply all staged branch edits onto a fresh shadow `B+tree` root.
/// @satisfies REQ-ID-007-06
/// @param ctx Shadow mutation context issuing new generation blocks.
/// @param startRoot Current committed base root descriptor.
/// @param branch Active branch supplying staged edits.
/// @param outNewRoot Output root descriptor after applying all staged edits.
/// @return `CommitStatus::Ok` or `TreeFailure`.
[[nodiscard]] inline CommitStatus applyStagedEdits(cow::ShadowMutationContext& ctx,
    const cow::ShadowTreeRoot& startRoot, const AgentBranchHandle& branch, cow::ShadowTreeRoot& outNewRoot) noexcept
{
    cow::ShadowTreeRoot curRoot = startRoot;
    for (size_t i = 0U; i < branch.editCount; ++i) {
        cow::ShadowTreeRoot nextRoot { };
        const cow::TreeStatus rc = branch.edits[i].deletedInBranch
            ? cow::removeShadow(ctx, curRoot, branch.edits[i].pathKey, nextRoot)
            : cow::insertShadow(ctx, curRoot, { branch.edits[i].pathKey, branch.edits[i].newTargetPtr }, nextRoot);
        if (rc != cow::TreeStatus::Ok) {
            return CommitStatus::TreeFailure;
        }
        curRoot = nextRoot;
    }
    outNewRoot = curRoot;
    return CommitStatus::Ok;
}

/// @brief Atomically commit non-conflicting agent branch deltas onto the base subvolume.
/// @satisfies REQ-ID-007-06
/// @param sandbox Sandbox table holding the active branch.
/// @param mgr Subvolume manager owning the live base subvolume.
/// @param ctx Shadow mutation context publishing the committed root.
/// @param branchId Target active branch identifier.
/// @param outOutcome Output outcome detailing committed generation or conflicts.
/// @return `CommitStatus::Ok` or fail-closed rejection leaving base state intact.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline CommitStatus commitAgentBranch(AgentWorkspaceSandbox& sandbox, SubvolumeManager& mgr,
    cow::ShadowMutationContext& ctx, uint64_t branchId, CommitOutcome& outOutcome) noexcept
{
    outOutcome = CommitOutcome { };
    if ((ctx.store == nullptr) || (ctx.allocator == nullptr) || (branchId == 0ULL)) {
        return outOutcome.status;
    }
    size_t branchSlot = 0U;
    if (!findBranchSlot(sandbox, branchId, branchSlot) || (sandbox.branches[branchSlot].state != BranchState::Active)) {
        outOutcome.status = CommitStatus::BranchNotActive;
        return outOutcome.status;
    }
    const uint64_t branchMinEpoch = sandbox.branches[branchSlot].minBadgeEpoch;
    const uint64_t effectiveMin
        = (sandbox.revokedBeforeEpoch > branchMinEpoch) ? sandbox.revokedBeforeEpoch : branchMinEpoch;
    if (access::verifyBadge(sandbox.branches[branchSlot].badgeVerifyKey, sandbox.branches[branchSlot].agentBadge,
            sandbox.branches[branchSlot].branchSubvolumeId.value, effectiveMin, access::kRightWrite)
        != access::BadgeStatus::Ok) {
        outOutcome.status = CommitStatus::BadgeDenied;
        return outOutcome.status;
    }
    const cow::SubvolumeId baseId = sandbox.branches[branchSlot].baseSubvolumeId;
    size_t baseSlot               = 0U;
    if (!findSubvolumeSlot(mgr, baseId, baseSlot) || (mgr.slots[baseSlot].state != SubvolLifecycleState::Live)) {
        outOutcome.status = CommitStatus::TargetNotFound;
        return outOutcome.status;
    }
    if (mgr.slots[baseSlot].readOnly) {
        outOutcome.status = CommitStatus::TargetReadOnly;
        return outOutcome.status;
    }
    const cow::ShadowTreeRoot liveRoot {
        baseId.value,
        mgr.slots[baseSlot].rootBlockIdx,
        mgr.slots[baseSlot].generation,
        mgr.slots[baseSlot].rootLevel,
        mgr.slots[baseSlot].rootDigest,
    };
    if (detectBranchConflicts(*ctx.store, liveRoot, sandbox.branches[branchSlot], outOutcome) > 0U) {
        for (size_t c = 0U; c < outOutcome.conflictCount; ++c) {
            if (outOutcome.conflicts[c].reason == ConflictReason::CorruptTarget) {
                outOutcome.status = CommitStatus::TreeFailure;
                return outOutcome.status;
            }
        }
        outOutcome.status = CommitStatus::ConflictDetected;
        return outOutcome.status;
    }
    cow::TransactionBatch batch { };
    const uint64_t batchPriorGen = (ctx.nextGeneration > 0ULL) ? (ctx.nextGeneration - 1ULL) : 0ULL;
    if (cow::beginBatch(batch, batchPriorGen, liveRoot.blockIdx) != cow::BatchStatus::Ok) {
        outOutcome.status = CommitStatus::TreeFailure;
        return outOutcome.status;
    }
    cow::ShadowMutationContext stagedCtx = ctx;
    stagedCtx.batch                      = &batch;
    stagedCtx.retireReplacedNodes        = true;
    cow::ShadowTreeRoot newRoot { };
    if (applyStagedEdits(stagedCtx, liveRoot, sandbox.branches[branchSlot], newRoot) != CommitStatus::Ok) {
        if (batch.state == cow::BatchState::Active) {
            if (cow::abortBatch(batch, *ctx.allocator) != cow::BatchStatus::Ok) {
                outOutcome.status = CommitStatus::TreeFailure;
                return outOutcome.status;
            }
        }
        outOutcome.status = CommitStatus::TreeFailure;
        return outOutcome.status;
    }
    const cow::SubvolumeRootEntry updatedEntry {
        baseId,
        newRoot.blockIdx,
        newRoot.generation,
        newRoot.rootDigest,
        false,
        true,
    };
    if (cow::upsertRoot(mgr.rootTree, updatedEntry) != cow::SubvolumeStatus::Ok) {
        if (batch.state == cow::BatchState::Active) {
            if (cow::abortBatch(batch, *ctx.allocator) != cow::BatchStatus::Ok) {
                outOutcome.status = CommitStatus::TreeFailure;
                return outOutcome.status;
            }
        }
        outOutcome.status = CommitStatus::TreeFailure;
        return outOutcome.status;
    }
    for (size_t i = 0U; i < batch.retireCount; ++i) {
        const cow::ExtentRange r = batch.stagedRetires[i];
        bool isTemp              = false;
        for (size_t k = 0U; k < batch.allocCount; ++k) {
            if ((batch.stagedAllocs[k].range.startBlock == r.startBlock)
                && (batch.stagedAllocs[k].range.blockCount == r.blockCount)) {
                isTemp = true;
                break;
            }
        }
        if (isTemp) {
            for (uint64_t off = 0ULL; off < r.blockCount; ++off) {
                cow::releaseAbortedShadowBlock(ctx.store, r.startBlock + off);
            }
            if (cow::reclaimUncommittedExtent(*ctx.allocator, r) != cow::AllocStatus::Ok) {
                outOutcome.status = CommitStatus::TreeFailure;
                return outOutcome.status;
            }
        } else if (ctx.retireReplacedNodes) {
            if (cow::releaseExtent(*ctx.allocator, r, newRoot.generation) != cow::AllocStatus::Ok) {
                // Keep committed root even if an external reference already retired r.
            }
        } else {
            // Retain replaced nodes when automatic retirement is disabled.
        }
    }
    batch.state                         = cow::BatchState::Committed;
    mgr.slots[baseSlot].rootBlockIdx    = newRoot.blockIdx;
    mgr.slots[baseSlot].rootLevel       = newRoot.level;
    mgr.slots[baseSlot].generation      = newRoot.generation;
    mgr.slots[baseSlot].rootDigest      = newRoot.rootDigest;
    const cow::SubvolumeId branchSubvol = sandbox.branches[branchSlot].branchSubvolumeId;
    const uint64_t baseRetireGen        = (newRoot.generation > ctx.allocator->committedGeneration)
        ? newRoot.generation
        : ctx.allocator->committedGeneration;
    const uint64_t branchRetireGen      = (baseRetireGen == UINT64_MAX) ? UINT64_MAX : (baseRetireGen + 1ULL);
    for (size_t pass = 0U; pass < kMaxSubvolOwnedExtents + 1U; ++pass) {
        const DeleteBatchResult del
            = deleteSubvolumeBatch(mgr, *ctx.allocator, branchSubvol, kMaxDeleteReclaimBatch, branchRetireGen);
        if ((del.status != SubvolMgrStatus::Ok) || del.completed) {
            break;
        }
    }
    outOutcome.committedGeneration         = newRoot.generation;
    outOutcome.appliedEdits                = sandbox.branches[branchSlot].editCount;
    sandbox.branches[branchSlot].state     = BranchState::Committed;
    sandbox.branches[branchSlot].editCount = 0U;
    --sandbox.activeBranches;
    outOutcome.status = CommitStatus::Ok;
    return outOutcome.status;
}

} // namespace ironduke::workspace
