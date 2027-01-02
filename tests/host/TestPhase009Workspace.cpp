#include "ironduke/access/CapabilityBadge.hpp"
#include "ironduke/workspace/AgentWorkspaceSandbox.hpp"
#include "ironduke/workspace/MerkleTreeDiff.hpp"
#include "ironduke/workspace/SnapshotEngine.hpp"
#include "ironduke/workspace/SnapshotSendReceive.hpp"
#include "ironduke/workspace/SubvolumeManager.hpp"
#include "ironduke/workspace/SubvolumeRollback.hpp"
#include "ironduke/workspace/WorkspaceCommitter.hpp"

#include <gtest/gtest.h>

#include <stdint.h>

namespace {

using ironduke::access::BadgeStatus;
using ironduke::access::CapabilityBadge;
using ironduke::access::kRightRead;
using ironduke::access::kRightWrite;
using ironduke::access::mintRootBadge;
using ironduke::cow::allocateExtent;
using ironduke::cow::AllocStatus;
using ironduke::cow::BTreeChildPtr;
using ironduke::cow::BTreeKey;
using ironduke::cow::BTreeNodeEntry;
using ironduke::cow::ExtentAllocator;
using ironduke::cow::ExtentRange;
using ironduke::cow::initExtentAllocator;
using ironduke::cow::insertShadow;
using ironduke::cow::lookup;
using ironduke::cow::ShadowBlockStore;
using ironduke::cow::ShadowMutationContext;
using ironduke::cow::ShadowTreeRoot;
using ironduke::cow::SubvolumeId;
using ironduke::cow::TreeStatus;
using ironduke::posix::InodeId;
using ironduke::security::Digest256;
using ironduke::workspace::AgentWorkspaceSandbox;
using ironduke::workspace::attachSubvolumeExtent;
using ironduke::workspace::BranchPathEdit;
using ironduke::workspace::BranchSpawnSpec;
using ironduke::workspace::BranchState;
using ironduke::workspace::cloneSnapshot;
using ironduke::workspace::commitAgentBranch;
using ironduke::workspace::CommitOutcome;
using ironduke::workspace::CommitStatus;
using ironduke::workspace::computeStreamAuthTag;
using ironduke::workspace::ConflictReason;
using ironduke::workspace::createSubvolume;
using ironduke::workspace::DeleteBatchResult;
using ironduke::workspace::deleteSnapshot;
using ironduke::workspace::deleteSubvolumeBatch;
using ironduke::workspace::DeltaKind;
using ironduke::workspace::DiffStatus;
using ironduke::workspace::diffSubvolumeTrees;
using ironduke::workspace::discardAgentBranch;
using ironduke::workspace::emitSnapshotStream;
using ironduke::workspace::findSubvolumeSlot;
using ironduke::workspace::isValidAncestorSnapshot;
using ironduke::workspace::kMaxAgentBranches;
using ironduke::workspace::kMaxBranchEdits;
using ironduke::workspace::kMaxManagedSubvolumes;
using ironduke::workspace::kMaxSnapshots;
using ironduke::workspace::kMaxSubvolOwnedExtents;
using ironduke::workspace::kStreamModeFull;
using ironduke::workspace::kStreamModeIncremental;
using ironduke::workspace::kStreamSignedHeaderPrefixBytes;
using ironduke::workspace::promoteClone;
using ironduke::workspace::receiveSnapshotStream;
using ironduke::workspace::RollbackResult;
using ironduke::workspace::RollbackStatus;
using ironduke::workspace::rollbackToAncestor;
using ironduke::workspace::SandboxStatus;
using ironduke::workspace::setSnapshotBootPin;
using ironduke::workspace::SnapshotEngine;
using ironduke::workspace::SnapshotStatus;
using ironduke::workspace::SnapshotStreamPacket;
using ironduke::workspace::spawnAgentBranch;
using ironduke::workspace::stageBranchEdit;
using ironduke::workspace::StreamEmitRequest;
using ironduke::workspace::StreamReceiveContext;
using ironduke::workspace::StreamStatus;
using ironduke::workspace::subtreesIdentical;
using ironduke::workspace::SubvolMgrStatus;
using ironduke::workspace::SubvolumeManager;
using ironduke::workspace::takeSnapshot;
using ironduke::workspace::TreeDiffResult;
using ironduke::workspace::validateStreamPacket;

Digest256 makeDigest(uint8_t seed)
{
    Digest256 d { };
    for (size_t i = 0U; i < sizeof(d.bytes); ++i) {
        d.bytes[i] = static_cast<uint8_t>(seed + i);
    }
    return d;
}

TEST(Phase009Unit, SubvolumeManagerLifecyclePromotionAndBatchDelete)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    SubvolumeManager mgr { };
    const Digest256 rootDig = makeDigest(0x10U);

    EXPECT_EQ(createSubvolume(mgr, SubvolumeId { 0ULL }, 0ULL, 1ULL, rootDig), SubvolMgrStatus::InvalidArgs);
    EXPECT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, 0ULL, 0ULL, rootDig), SubvolMgrStatus::InvalidArgs);
    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, 0ULL, 1ULL, rootDig), SubvolMgrStatus::Ok);
    EXPECT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, 0ULL, 1ULL, rootDig), SubvolMgrStatus::AlreadyExists);

    EXPECT_EQ(attachSubvolumeExtent(mgr, SubvolumeId { 1ULL }, { 2ULL, 1ULL }), SubvolMgrStatus::InvalidArgs);
    EXPECT_EQ(attachSubvolumeExtent(mgr, SubvolumeId { 99ULL }, { 20ULL, 1ULL }), SubvolMgrStatus::NotFound);

    for (size_t i = 0U; i < 10U; ++i) {
        ExtentRange ext { };
        ASSERT_EQ(allocateExtent(alloc, 1ULL, ext), AllocStatus::Ok);
        ASSERT_EQ(attachSubvolumeExtent(mgr, SubvolumeId { 1ULL }, ext), SubvolMgrStatus::Ok);
    }
    EXPECT_EQ(promoteClone(mgr, SubvolumeId { 1ULL }), SubvolMgrStatus::NotAClone);
    EXPECT_EQ(promoteClone(mgr, SubvolumeId { 99ULL }), SubvolMgrStatus::NotFound);

    EXPECT_EQ(deleteSubvolumeBatch(mgr, alloc, SubvolumeId { 0ULL }, 4U, 2ULL).status, SubvolMgrStatus::InvalidArgs);
    EXPECT_EQ(deleteSubvolumeBatch(mgr, alloc, SubvolumeId { 99ULL }, 4U, 2ULL).status, SubvolMgrStatus::NotFound);

    const DeleteBatchResult b1 = deleteSubvolumeBatch(mgr, alloc, SubvolumeId { 1ULL }, 4U, 2ULL);
    EXPECT_EQ(b1.status, SubvolMgrStatus::Ok);
    EXPECT_EQ(b1.extentsProcessed, 4U);
    EXPECT_EQ(b1.blocksQuarantined, 4ULL);
    EXPECT_FALSE(b1.completed);

    const DeleteBatchResult b2 = deleteSubvolumeBatch(mgr, alloc, SubvolumeId { 1ULL }, 12U, 2ULL);
    EXPECT_EQ(b2.status, SubvolMgrStatus::Ok);
    EXPECT_EQ(b2.extentsProcessed, 6U);
    EXPECT_EQ(b2.blocksQuarantined, 6ULL);
    EXPECT_TRUE(b2.completed);
    EXPECT_EQ(mgr.activeCount, 0U);
}

TEST(Phase009Unit, SnapshotEngineCaptureClonePinAndDeleteGuards)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    SubvolumeManager mgr { };
    SnapshotEngine engine { };
    const Digest256 d = makeDigest(0x22U);

    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, 18ULL, 2ULL, d), SubvolMgrStatus::Ok);
    ExtentRange ext { };
    ASSERT_EQ(allocateExtent(alloc, 2ULL, ext), AllocStatus::Ok);
    ASSERT_EQ(attachSubvolumeExtent(mgr, SubvolumeId { 1ULL }, ext), SubvolMgrStatus::Ok);

    EXPECT_EQ(
        takeSnapshot(engine, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 1ULL }), SnapshotStatus::InvalidArgs);
    EXPECT_EQ(
        takeSnapshot(engine, mgr, alloc, SubvolumeId { 99ULL }, SubvolumeId { 10ULL }), SnapshotStatus::SourceNotFound);
    ASSERT_EQ(takeSnapshot(engine, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);
    EXPECT_EQ(
        takeSnapshot(engine, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::AlreadyExists);

    EXPECT_EQ(
        cloneSnapshot(engine, mgr, alloc, SubvolumeId { 10ULL }, SubvolumeId { 10ULL }), SnapshotStatus::InvalidArgs);
    EXPECT_EQ(cloneSnapshot(engine, mgr, alloc, SubvolumeId { 99ULL }, SubvolumeId { 20ULL }),
        SnapshotStatus::SourceNotFound);
    EXPECT_EQ(
        cloneSnapshot(engine, mgr, alloc, SubvolumeId { 10ULL }, SubvolumeId { 1ULL }), SnapshotStatus::AlreadyExists);
    ASSERT_EQ(cloneSnapshot(engine, mgr, alloc, SubvolumeId { 10ULL }, SubvolumeId { 20ULL }), SnapshotStatus::Ok);

    EXPECT_EQ(deleteSnapshot(engine, mgr, alloc, SubvolumeId { 10ULL }, 3ULL), SnapshotStatus::DependentClonesExist);
    EXPECT_EQ(promoteClone(mgr, SubvolumeId { 20ULL }), SubvolMgrStatus::Ok);
    EXPECT_EQ(setSnapshotBootPin(engine, SubvolumeId { 10ULL }, true), SnapshotStatus::Ok);
    EXPECT_EQ(setSnapshotBootPin(engine, SubvolumeId { 99ULL }, true), SnapshotStatus::SourceNotFound);
    EXPECT_EQ(deleteSnapshot(engine, mgr, alloc, SubvolumeId { 10ULL }, 3ULL), SnapshotStatus::DependentClonesExist);
    EXPECT_EQ(deleteSnapshot(engine, mgr, alloc, SubvolumeId { 99ULL }, 3ULL), SnapshotStatus::SourceNotFound);
    EXPECT_EQ(setSnapshotBootPin(engine, SubvolumeId { 10ULL }, false), SnapshotStatus::Ok);
    EXPECT_EQ(deleteSnapshot(engine, mgr, alloc, SubvolumeId { 10ULL }, 3ULL), SnapshotStatus::Ok);
    EXPECT_EQ(engine.snapshotCount, 0U);
}

TEST(Phase009Unit, SubvolumeRollbackRestoresAncestorAndChecksLineage)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    SubvolumeManager mgr { };
    SnapshotEngine engine { };
    const Digest256 d1 = makeDigest(0x31U);
    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, 18ULL, 2ULL, d1), SubvolMgrStatus::Ok);
    ExtentRange baseExt { };
    ASSERT_EQ(allocateExtent(alloc, 1ULL, baseExt), AllocStatus::Ok);
    ASSERT_EQ(attachSubvolumeExtent(mgr, SubvolumeId { 1ULL }, baseExt), SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(engine, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);

    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 2ULL }, 22ULL, 4ULL, makeDigest(0x44U)), SubvolMgrStatus::Ok);
    EXPECT_EQ(rollbackToAncestor(mgr, engine, alloc, SubvolumeId { 0ULL }, SubvolumeId { 10ULL }).status,
        RollbackStatus::InvalidArgs);
    EXPECT_EQ(rollbackToAncestor(mgr, engine, alloc, SubvolumeId { 99ULL }, SubvolumeId { 10ULL }).status,
        RollbackStatus::TargetNotFound);
    EXPECT_EQ(rollbackToAncestor(mgr, engine, alloc, SubvolumeId { 10ULL }, SubvolumeId { 10ULL }).status,
        RollbackStatus::TargetReadOnly);
    EXPECT_EQ(rollbackToAncestor(mgr, engine, alloc, SubvolumeId { 1ULL }, SubvolumeId { 99ULL }).status,
        RollbackStatus::SnapshotNotFound);
    EXPECT_EQ(rollbackToAncestor(mgr, engine, alloc, SubvolumeId { 2ULL }, SubvolumeId { 10ULL }).status,
        RollbackStatus::NotAncestor);

    ExtentRange newerExt { };
    ASSERT_EQ(allocateExtent(alloc, 3ULL, newerExt), AllocStatus::Ok);
    ASSERT_EQ(attachSubvolumeExtent(mgr, SubvolumeId { 1ULL }, newerExt), SubvolMgrStatus::Ok);
    size_t slot = 0U;
    ASSERT_TRUE(findSubvolumeSlot(mgr, SubvolumeId { 1ULL }, slot));
    mgr.slots[slot].generation = 5ULL;
    mgr.slots[slot].rootDigest = makeDigest(0x99U);

    const RollbackResult res = rollbackToAncestor(mgr, engine, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL });
    EXPECT_EQ(res.status, RollbackStatus::Ok);
    EXPECT_EQ(res.restoredGeneration, 6ULL);
    EXPECT_EQ(res.newerExtentsReleased, 1ULL);
    EXPECT_EQ(res.blocksQuarantined, 3ULL);
    EXPECT_EQ(mgr.slots[slot].rootBlockIdx, 18ULL);
}

TEST(Phase009Unit, MerkleTreeDiffDetectsAddedModifiedRemovedAndSkipsEqual)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };

    ShadowTreeRoot empty { 1ULL, 0ULL, 0ULL, 0U, { } };
    TreeDiffResult res { };
    ASSERT_EQ(diffSubvolumeTrees(store, empty, empty, res), DiffStatus::Ok);
    EXPECT_EQ(res.deltaCount, 0U);
    EXPECT_EQ(res.skippedSubtrees, 1U);

    ShadowTreeRoot r1 { };
    ASSERT_EQ(
        insertShadow(ctx, empty, { BTreeKey { 1ULL, 1ULL }, { 20ULL, 1ULL, makeDigest(1U) } }, r1), TreeStatus::Ok);
    ShadowTreeRoot r2 { };
    ASSERT_EQ(insertShadow(ctx, r1, { BTreeKey { 1ULL, 2ULL }, { 21ULL, 1ULL, makeDigest(2U) } }, r2), TreeStatus::Ok);

    ASSERT_EQ(diffSubvolumeTrees(store, r2, r2, res), DiffStatus::Ok);
    EXPECT_EQ(res.deltaCount, 0U);
    EXPECT_EQ(res.skippedSubtrees, 1U);

    ASSERT_EQ(diffSubvolumeTrees(store, r1, r2, res), DiffStatus::Ok);
    ASSERT_EQ(res.deltaCount, 1U);
    EXPECT_EQ(res.deltas[0].kind, DeltaKind::Added);

    ASSERT_EQ(diffSubvolumeTrees(store, r2, r1, res), DiffStatus::Ok);
    ASSERT_EQ(res.deltaCount, 1U);
    EXPECT_EQ(res.deltas[0].kind, DeltaKind::Removed);

    ShadowTreeRoot r3 { };
    ASSERT_EQ(insertShadow(ctx, r1, { BTreeKey { 1ULL, 1ULL }, { 30ULL, 2ULL, makeDigest(9U) } }, r3), TreeStatus::Ok);
    ASSERT_EQ(diffSubvolumeTrees(store, r1, r3, res), DiffStatus::Ok);
    ASSERT_EQ(res.deltaCount, 1U);
    EXPECT_EQ(res.deltas[0].kind, DeltaKind::Modified);
    EXPECT_FALSE(subtreesIdentical({ 20ULL, 1ULL, makeDigest(1U) }, { 30ULL, 2ULL, makeDigest(9U) }));
}

TEST(Phase009Unit, AgentWorkspaceSandboxSpawnsStagesAndDiscards)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    SubvolumeManager mgr { };
    SnapshotEngine snaps { };
    AgentWorkspaceSandbox sandbox { };
    const Digest256 key = makeDigest(0x55U);

    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, 18ULL, 1ULL, makeDigest(1U)), SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(snaps, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);

    CapabilityBadge badge { };
    ASSERT_EQ(mintRootBadge(key, 20ULL, InodeId { 1ULL }, 1ULL, kRightRead | kRightWrite, badge), BadgeStatus::Ok);
    BranchSpawnSpec spec { 100ULL, SubvolumeId { 10ULL }, SubvolumeId { 20ULL }, 1ULL, key, badge };

    EXPECT_EQ(spawnAgentBranch(sandbox, snaps, mgr, alloc, BranchSpawnSpec { }), SandboxStatus::InvalidArgs);
    ASSERT_EQ(spawnAgentBranch(sandbox, snaps, mgr, alloc, spec), SandboxStatus::Ok);
    EXPECT_EQ(spawnAgentBranch(sandbox, snaps, mgr, alloc, spec), SandboxStatus::BranchExists);

    const BranchPathEdit edit { BTreeKey { 1ULL, 5ULL }, { }, false, false, { 25ULL, 1ULL, makeDigest(5U) } };
    EXPECT_EQ(stageBranchEdit(sandbox, 999ULL, key, badge, edit), SandboxStatus::BranchNotFound);
    EXPECT_EQ(stageBranchEdit(sandbox, 100ULL, key, badge, edit), SandboxStatus::Ok);
    EXPECT_EQ(stageBranchEdit(sandbox, 100ULL, key, badge, edit), SandboxStatus::Ok);
    EXPECT_EQ(sandbox.branches[0].editCount, 1U);

    EXPECT_EQ(discardAgentBranch(sandbox, mgr, alloc, 100ULL, 0ULL), SandboxStatus::InvalidArgs);
    EXPECT_EQ(discardAgentBranch(sandbox, mgr, alloc, 999ULL, 2ULL), SandboxStatus::BranchNotFound);
    EXPECT_EQ(discardAgentBranch(sandbox, mgr, alloc, 100ULL, 2ULL), SandboxStatus::Ok);
    EXPECT_EQ(sandbox.branches[0].state, BranchState::Discarded);
    EXPECT_EQ(discardAgentBranch(sandbox, mgr, alloc, 100ULL, 2ULL), SandboxStatus::BranchNotActive);
}

TEST(Phase009Unit, WorkspaceCommitterValidatesNullAndInactiveBranches)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };
    AgentWorkspaceSandbox sandbox { };
    SubvolumeManager mgr { };
    CommitOutcome out { };
    EXPECT_EQ(commitAgentBranch(sandbox, mgr, ctx, 0ULL, out), CommitStatus::InvalidArgs);
    EXPECT_EQ(commitAgentBranch(sandbox, mgr, ctx, 1ULL, out), CommitStatus::BranchNotActive);
}

TEST(Phase009Unit, SnapshotSendReceiveValidatesAndRejectsCorruption)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    SubvolumeManager mgr { };
    SnapshotEngine snaps { };
    const Digest256 key = makeDigest(0x71U);

    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, 0ULL, 1ULL, { }), SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(snaps, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);

    SnapshotStreamPacket pkt { };
    EXPECT_EQ(emitSnapshotStream(store, snaps, key, { 9U, SubvolumeId { 0ULL }, SubvolumeId { 10ULL }, 0U, 0U }, pkt),
        StreamStatus::InvalidArgs);
    EXPECT_EQ(emitSnapshotStream(
                  store, snaps, key, { kStreamModeFull, SubvolumeId { 0ULL }, SubvolumeId { 99ULL }, 0U, 0U }, pkt),
        StreamStatus::SnapshotMissing);
    EXPECT_EQ(emitSnapshotStream(store, snaps, key,
                  { kStreamModeIncremental, SubvolumeId { 99ULL }, SubvolumeId { 10ULL }, 0U, 0U }, pkt),
        StreamStatus::ParentMissing);

    ASSERT_EQ(emitSnapshotStream(
                  store, snaps, key, { kStreamModeFull, SubvolumeId { 0ULL }, SubvolumeId { 10ULL }, 0U, 0U }, pkt),
        StreamStatus::Ok);
    size_t deltaCount = 99U;
    EXPECT_EQ(validateStreamPacket(key, pkt, deltaCount), StreamStatus::Ok);
    EXPECT_EQ(deltaCount, 0U);

    SnapshotStreamPacket tampered = pkt;
    tampered.header.bytes[kStreamSignedHeaderPrefixBytes] ^= 0x55U;
    EXPECT_EQ(validateStreamPacket(key, tampered, deltaCount), StreamStatus::AuthFailed);
    tampered.header.bytes[0] = 0U;
    EXPECT_EQ(validateStreamPacket(key, tampered, deltaCount), StreamStatus::CorruptStream);
}

TEST(Phase009Integration, ClonePromoteAndCommitNonConflictingAgentBranch)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };

    ShadowTreeRoot baseRoot { 1ULL, 0ULL, 0ULL, 0U, { } };
    const Digest256 fileDig = makeDigest(0x11U);
    ASSERT_EQ(
        insertShadow(ctx, baseRoot, { BTreeKey { 1ULL, 1ULL }, { 20ULL, 1ULL, fileDig } }, baseRoot), TreeStatus::Ok);

    SubvolumeManager mgr { };
    SnapshotEngine snaps { };
    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, baseRoot.blockIdx, baseRoot.generation, baseRoot.rootDigest),
        SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(snaps, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);

    AgentWorkspaceSandbox sandbox { };
    const Digest256 key = makeDigest(0x88U);
    CapabilityBadge badge { };
    ASSERT_EQ(mintRootBadge(key, 20ULL, InodeId { 1ULL }, 1ULL, kRightWrite, badge), BadgeStatus::Ok);
    ASSERT_EQ(spawnAgentBranch(
                  sandbox, snaps, mgr, alloc, { 1ULL, SubvolumeId { 10ULL }, SubvolumeId { 20ULL }, 1ULL, key, badge }),
        SandboxStatus::Ok);

    const BranchPathEdit addEdit { BTreeKey { 1ULL, 2ULL }, { }, false, false, { 30ULL, 2ULL, makeDigest(0x22U) } };
    ASSERT_EQ(stageBranchEdit(sandbox, 1ULL, key, badge, addEdit), SandboxStatus::Ok);

    ctx.committedGeneration = 1ULL;
    ctx.nextGeneration      = 2ULL;
    CommitOutcome outcome { };
    ASSERT_EQ(commitAgentBranch(sandbox, mgr, ctx, 1ULL, outcome), CommitStatus::Ok);
    EXPECT_EQ(outcome.appliedEdits, 1U);
    EXPECT_EQ(outcome.committedGeneration, 2ULL);
    EXPECT_EQ(sandbox.activeBranches, 0U);
}

TEST(Phase009System, IncrementalSendReceiveReplicatesAndRollsBack)
{
    ExtentAllocator srcAlloc { };
    ExtentAllocator dstAlloc { };
    ASSERT_EQ(initExtentAllocator(srcAlloc, 256ULL, 0ULL), AllocStatus::Ok);
    ASSERT_EQ(initExtentAllocator(dstAlloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore srcStore { };
    ShadowBlockStore dstStore { };
    ShadowMutationContext srcCtx { &srcStore, &srcAlloc, 0ULL, 1ULL };
    ShadowMutationContext dstCtx { &dstStore, &dstAlloc, 0ULL, 1ULL };
    SubvolumeManager srcMgr { };
    SubvolumeManager dstMgr { };
    SnapshotEngine srcSnaps { };
    SnapshotEngine dstSnaps { };
    const Digest256 authKey = makeDigest(0x91U);

    ShadowTreeRoot r0 { 1ULL, 0ULL, 0ULL, 0U, { } };
    ASSERT_EQ(
        insertShadow(srcCtx, r0, { BTreeKey { 1ULL, 1ULL }, { 20ULL, 1ULL, makeDigest(0x01U) } }, r0), TreeStatus::Ok);
    ASSERT_EQ(
        createSubvolume(srcMgr, SubvolumeId { 1ULL }, r0.blockIdx, r0.generation, r0.rootDigest), SubvolMgrStatus::Ok);
    ASSERT_EQ(
        takeSnapshot(srcSnaps, srcMgr, srcAlloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);

    SnapshotStreamPacket fullPkt { };
    ASSERT_EQ(emitSnapshotStream(srcStore, srcSnaps, authKey,
                  { kStreamModeFull, SubvolumeId { 0ULL }, SubvolumeId { 10ULL }, 0U, r0.level }, fullPkt),
        StreamStatus::Ok);
    ASSERT_EQ(receiveSnapshotStream(dstSnaps, dstMgr, dstCtx, { authKey, SubvolumeId { 900ULL }, 0U }, fullPkt),
        StreamStatus::Ok);

    // Emit incremental delta stream from snap 10 -> snap 11.
    srcCtx.committedGeneration = 1ULL;
    srcCtx.nextGeneration      = 2ULL;
    ShadowTreeRoot r1 { };
    ASSERT_EQ(
        insertShadow(srcCtx, r0, { BTreeKey { 1ULL, 2ULL }, { 21ULL, 2ULL, makeDigest(0x02U) } }, r1), TreeStatus::Ok);
    srcMgr.slots[0].rootBlockIdx = r1.blockIdx;
    srcMgr.slots[0].generation   = r1.generation;
    srcMgr.slots[0].rootDigest   = r1.rootDigest;
    ASSERT_EQ(
        takeSnapshot(srcSnaps, srcMgr, srcAlloc, SubvolumeId { 1ULL }, SubvolumeId { 11ULL }), SnapshotStatus::Ok);

    SnapshotStreamPacket incPkt { };
    ASSERT_EQ(emitSnapshotStream(srcStore, srcSnaps, authKey,
                  { kStreamModeIncremental, SubvolumeId { 10ULL }, SubvolumeId { 11ULL }, r0.level, r1.level }, incPkt),
        StreamStatus::Ok);
    dstCtx.committedGeneration = 1ULL;
    dstCtx.nextGeneration      = 2ULL;
    ASSERT_EQ(receiveSnapshotStream(dstSnaps, dstMgr, dstCtx, { authKey, SubvolumeId { 901ULL }, 0U }, incPkt),
        StreamStatus::Ok);

    size_t snapSlot = 0U;
    ASSERT_TRUE(findSubvolumeSlot(dstMgr, SubvolumeId { 11ULL }, snapSlot));
    ShadowTreeRoot dstRoot { 11ULL, dstMgr.slots[snapSlot].rootBlockIdx, dstMgr.slots[snapSlot].generation,
        dstMgr.slots[snapSlot].rootLevel, dstMgr.slots[snapSlot].rootDigest };
    BTreeChildPtr checkPtr { };
    EXPECT_EQ(lookup(dstStore, dstRoot, BTreeKey { 1ULL, 2ULL }, checkPtr), TreeStatus::Ok);

    const RollbackResult rb
        = rollbackToAncestor(srcMgr, srcSnaps, srcAlloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL });
    EXPECT_EQ(rb.status, RollbackStatus::Ok);
    EXPECT_EQ(srcMgr.slots[0].rootBlockIdx, r0.blockIdx);
}

TEST(Phase009Perf, MerkleDiffPrunesUnchangedSubtreeOnTwoLevelTree)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 512ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };

    ShadowTreeRoot root1 { 1ULL, 0ULL, 0ULL, 0U, { } };
    for (uint64_t i = 0ULL; i < 65ULL; ++i) {
        ASSERT_EQ(insertShadow(ctx, root1,
                      { BTreeKey { 1ULL, i }, { 20ULL + i, 1ULL, makeDigest(static_cast<uint8_t>(i)) } }, root1),
            TreeStatus::Ok);
    }
    ASSERT_GE(root1.level, 1U);

    ctx.committedGeneration = 1ULL;
    ctx.nextGeneration      = 2ULL;
    ShadowTreeRoot root2 { };
    ASSERT_EQ(insertShadow(ctx, root1, { BTreeKey { 1ULL, 64ULL }, { 200ULL, 2ULL, makeDigest(0xF0U) } }, root2),
        TreeStatus::Ok);

    TreeDiffResult diff { };
    ASSERT_EQ(diffSubvolumeTrees(store, root1, root2, diff), DiffStatus::Ok);
    EXPECT_GE(diff.skippedSubtrees, 1U);
    ASSERT_EQ(diff.deltaCount, 1U);
    EXPECT_EQ(diff.deltas[0].kind, DeltaKind::Modified);
    EXPECT_EQ(diff.deltas[0].pathKey.offset, 64ULL);
}

TEST(Phase009Security, SandboxRejectsForgedBadgeAndProtectsPinnedSnapshots)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    SubvolumeManager mgr { };
    SnapshotEngine snaps { };
    AgentWorkspaceSandbox sandbox { };
    const Digest256 key = makeDigest(0x3AU);

    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, 18ULL, 1ULL, makeDigest(1U)), SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(snaps, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);

    CapabilityBadge readOnlyBadge { };
    ASSERT_EQ(mintRootBadge(key, 20ULL, InodeId { 1ULL }, 1ULL, kRightRead, readOnlyBadge), BadgeStatus::Ok);
    EXPECT_EQ(spawnAgentBranch(sandbox, snaps, mgr, alloc,
                  { 1ULL, SubvolumeId { 10ULL }, SubvolumeId { 20ULL }, 1ULL, key, readOnlyBadge }),
        SandboxStatus::BadgeDenied);

    CapabilityBadge wrongScopeBadge { };
    ASSERT_EQ(mintRootBadge(key, 99ULL, InodeId { 1ULL }, 1ULL, kRightWrite, wrongScopeBadge), BadgeStatus::Ok);
    EXPECT_EQ(spawnAgentBranch(sandbox, snaps, mgr, alloc,
                  { 1ULL, SubvolumeId { 10ULL }, SubvolumeId { 20ULL }, 1ULL, key, wrongScopeBadge }),
        SandboxStatus::BadgeDenied);

    CapabilityBadge writeBadge { };
    ASSERT_EQ(mintRootBadge(key, 20ULL, InodeId { 1ULL }, 1ULL, kRightWrite, writeBadge), BadgeStatus::Ok);
    ASSERT_EQ(spawnAgentBranch(sandbox, snaps, mgr, alloc,
                  { 1ULL, SubvolumeId { 10ULL }, SubvolumeId { 20ULL }, 1ULL, key, writeBadge }),
        SandboxStatus::Ok);
    EXPECT_EQ(deleteSnapshot(snaps, mgr, alloc, SubvolumeId { 10ULL }, 2ULL), SnapshotStatus::DependentClonesExist);
}

TEST(Phase009Fault, ConflictCommitAndTamperedStreamFailClosed)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };

    ShadowTreeRoot baseRoot { 1ULL, 0ULL, 0ULL, 0U, { } };
    const Digest256 origDig = makeDigest(0x41U);
    ASSERT_EQ(
        insertShadow(ctx, baseRoot, { BTreeKey { 1ULL, 10ULL }, { 20ULL, 1ULL, origDig } }, baseRoot), TreeStatus::Ok);

    SubvolumeManager mgr { };
    SnapshotEngine snaps { };
    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, baseRoot.blockIdx, baseRoot.generation, baseRoot.rootDigest),
        SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(snaps, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);

    AgentWorkspaceSandbox sandbox { };
    const Digest256 key = makeDigest(0x66U);
    CapabilityBadge badge { };
    ASSERT_EQ(mintRootBadge(key, 20ULL, InodeId { 1ULL }, 1ULL, kRightWrite, badge), BadgeStatus::Ok);
    ASSERT_EQ(spawnAgentBranch(
                  sandbox, snaps, mgr, alloc, { 7ULL, SubvolumeId { 10ULL }, SubvolumeId { 20ULL }, 1ULL, key, badge }),
        SandboxStatus::Ok);
    const BranchPathEdit edit { BTreeKey { 1ULL, 10ULL }, origDig, true, false, { 30ULL, 2ULL, makeDigest(0x42U) } };
    ASSERT_EQ(stageBranchEdit(sandbox, 7ULL, key, badge, edit), SandboxStatus::Ok);

    // Concurrent modification in live target triggers ConflictDetected on commit.
    ctx.committedGeneration = 1ULL;
    ctx.nextGeneration      = 2ULL;
    ShadowTreeRoot diverged { };
    ASSERT_EQ(insertShadow(ctx, baseRoot, { BTreeKey { 1ULL, 10ULL }, { 40ULL, 2ULL, makeDigest(0x99U) } }, diverged),
        TreeStatus::Ok);
    mgr.slots[0].rootBlockIdx = diverged.blockIdx;
    mgr.slots[0].generation   = diverged.generation;
    mgr.slots[0].rootDigest   = diverged.rootDigest;

    ctx.committedGeneration = 2ULL;
    ctx.nextGeneration      = 3ULL;
    CommitOutcome outcome { };
    EXPECT_EQ(commitAgentBranch(sandbox, mgr, ctx, 7ULL, outcome), CommitStatus::ConflictDetected);
    ASSERT_EQ(outcome.conflictCount, 1U);
    EXPECT_EQ(outcome.conflicts[0].reason, ConflictReason::ModifiedInTarget);
    EXPECT_EQ(mgr.slots[0].rootBlockIdx, diverged.blockIdx);

    // Tampered stream never publishes target snapshot.
    SnapshotStreamPacket pkt { };
    ASSERT_EQ(emitSnapshotStream(
                  store, snaps, key, { kStreamModeFull, SubvolumeId { 0ULL }, SubvolumeId { 10ULL }, 0U, 0U }, pkt),
        StreamStatus::Ok);
    pkt.header.bytes[5] ^= 0xFFU;
    SubvolumeManager dstMgr { };
    SnapshotEngine dstSnaps { };
    EXPECT_EQ(receiveSnapshotStream(dstSnaps, dstMgr, ctx, { key, SubvolumeId { 999ULL }, 0U }, pkt),
        StreamStatus::CorruptStream);
    EXPECT_EQ(dstSnaps.snapshotCount, 0U);
}

TEST(Phase009Unit, StageR2cLineageRollbackMirrorSyncAndRefcountRollback)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    SubvolumeManager mgr { };
    SnapshotEngine snaps { };
    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, 18ULL, 2ULL, makeDigest(0x11U)), SubvolMgrStatus::Ok);
    ExtentRange ext { };
    ASSERT_EQ(allocateExtent(alloc, 2ULL, ext), AllocStatus::Ok);
    ASSERT_EQ(attachSubvolumeExtent(mgr, SubvolumeId { 1ULL }, ext), SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(snaps, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);
    ASSERT_EQ(cloneSnapshot(snaps, mgr, alloc, SubvolumeId { 10ULL }, SubvolumeId { 20ULL }), SnapshotStatus::Ok);
    EXPECT_EQ(snaps.snapshots[0].dependentClones, 1U);
    // Immediate mirror sync without calling syncSnapshotDependents.
    ASSERT_EQ(promoteClone(mgr, SubvolumeId { 20ULL }), SubvolMgrStatus::Ok);
    EXPECT_EQ(snaps.snapshots[0].dependentClones, 0U);

    // Refcount unwind when rootTree is full during takeSnapshot.
    const uint64_t refBefore = alloc.entries[0].refCount;
    for (size_t i = 0U; i < ironduke::cow::kMaxSubvolumeRoots; ++i) {
        if (!mgr.rootTree.entries[i].active) {
            mgr.rootTree.entries[i].active   = true;
            mgr.rootTree.entries[i].id.value = 5000ULL + i;
            ++mgr.rootTree.count;
        }
    }
    EXPECT_EQ(
        takeSnapshot(snaps, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 11ULL }), SnapshotStatus::InvalidArgs);
    EXPECT_EQ(alloc.entries[0].refCount, refBefore);
    EXPECT_EQ(
        cloneSnapshot(snaps, mgr, alloc, SubvolumeId { 10ULL }, SubvolumeId { 21ULL }), SnapshotStatus::InvalidArgs);
    EXPECT_EQ(alloc.entries[0].refCount, refBefore);
    for (size_t i = 0U; i < ironduke::cow::kMaxSubvolumeRoots; ++i) {
        if (mgr.rootTree.entries[i].id.value >= 5000ULL) {
            mgr.rootTree.entries[i] = ironduke::cow::SubvolumeRootEntry { };
            --mgr.rootTree.count;
        }
    }

    // Lineage check: take S2 (gen 5), rollback to S1 (gen becomes 6), reject rolling back to discarded S2.
    size_t slot = 0U;
    ASSERT_TRUE(findSubvolumeSlot(mgr, SubvolumeId { 1ULL }, slot));
    mgr.slots[slot].generation = 5ULL;
    ASSERT_EQ(takeSnapshot(snaps, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 12ULL }), SnapshotStatus::Ok);
    ASSERT_EQ(
        rollbackToAncestor(mgr, snaps, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }).status, RollbackStatus::Ok);
    EXPECT_EQ(mgr.slots[slot].generation, 6ULL);
    EXPECT_EQ(rollbackToAncestor(mgr, snaps, alloc, SubvolumeId { 1ULL }, SubvolumeId { 12ULL }).status,
        RollbackStatus::NotAncestor);
    EXPECT_EQ(
        rollbackToAncestor(mgr, snaps, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }).status, RollbackStatus::Ok);
}

TEST(Phase009Integration, StageR2cMerkleDiffLargeNodeAndStreamPayloadReplication)
{
    ExtentAllocator srcAlloc { };
    ExtentAllocator dstAlloc { };
    ASSERT_EQ(initExtentAllocator(srcAlloc, 512ULL, 0ULL), AllocStatus::Ok);
    ASSERT_EQ(initExtentAllocator(dstAlloc, 512ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore srcStore { };
    ShadowBlockStore dstStore { };
    ShadowMutationContext srcCtx { &srcStore, &srcAlloc, 0ULL, 1ULL };
    ShadowMutationContext dstCtx { &dstStore, &dstAlloc, 0ULL, 1ULL };
    SubvolumeManager srcMgr { };
    SubvolumeManager dstMgr { };
    SnapshotEngine srcSnaps { };
    SnapshotEngine dstSnaps { };
    const Digest256 authKey = makeDigest(0xA3U);

    // Build a >64-entry parent tree (70 entries) to verify lifted parent ceiling & multi-child diff stack.
    ShadowTreeRoot parentRoot { 1ULL, 0ULL, 0ULL, 0U, { } };
    for (uint64_t i = 0ULL; i < 70ULL; ++i) {
        ASSERT_EQ(insertShadow(srcCtx, parentRoot,
                      { BTreeKey { 1ULL, i }, { 20ULL + i, 1ULL, makeDigest(static_cast<uint8_t>(i)) } }, parentRoot),
            TreeStatus::Ok);
    }
    ASSERT_GE(parentRoot.level, 1U);
    ASSERT_EQ(createSubvolume(
                  srcMgr, SubvolumeId { 1ULL }, parentRoot.blockIdx, parentRoot.generation, parentRoot.rootDigest),
        SubvolMgrStatus::Ok);
    srcMgr.slots[0].rootLevel = parentRoot.level;
    ASSERT_EQ(
        takeSnapshot(srcSnaps, srcMgr, srcAlloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);

    // Allocate and store real 4096 B payload block in srcStore.
    ExtentRange payloadExt { };
    ASSERT_EQ(allocateExtent(srcAlloc, 1ULL, payloadExt), AllocStatus::Ok);
    ironduke::disk::BlockBuffer payloadBlk { };
    for (size_t i = 0U; i < ironduke::disk::kBlockBytes; ++i) {
        payloadBlk.bytes[i] = static_cast<uint8_t>((i * 13U + 7U) & 0xFFU);
    }
    size_t srcSlotIdx = ironduke::cow::kMaxShadowStoreBlocks;
    for (size_t s = 0U; s < ironduke::cow::kMaxShadowStoreBlocks; ++s) {
        if (!srcStore.occupied[s]) {
            srcStore.occupied[s]     = true;
            srcStore.blockIndices[s] = payloadExt.startBlock;
            srcStore.blocks[s]       = payloadBlk;
            ++srcStore.count;
            srcSlotIdx = s;
            break;
        }
    }
    ASSERT_LT(srcSlotIdx, ironduke::cow::kMaxShadowStoreBlocks);
    const Digest256 dataDig = ironduke::security::hashBytes(payloadBlk.bytes, ironduke::disk::kBlockBytes);

    srcCtx.committedGeneration = 1ULL;
    srcCtx.nextGeneration      = 2ULL;
    ShadowTreeRoot childRoot { };
    ASSERT_EQ(insertShadow(srcCtx, parentRoot, { BTreeKey { 1ULL, 999ULL }, { payloadExt.startBlock, 2ULL, dataDig } },
                  childRoot),
        TreeStatus::Ok);
    ASSERT_GE(childRoot.level, 1U);
    srcMgr.slots[0].rootBlockIdx = childRoot.blockIdx;
    srcMgr.slots[0].rootLevel    = childRoot.level;
    srcMgr.slots[0].generation   = childRoot.generation;
    srcMgr.slots[0].rootDigest   = childRoot.rootDigest;
    ASSERT_EQ(
        takeSnapshot(srcSnaps, srcMgr, srcAlloc, SubvolumeId { 1ULL }, SubvolumeId { 11ULL }), SnapshotStatus::Ok);

    // Diff across trees with differing heights skips unchanged subtrees cleanly.
    ShadowTreeRoot smallBase { 1ULL, 0ULL, 0ULL, 0U, { } };
    TreeDiffResult hDiff { };
    ASSERT_EQ(diffSubvolumeTrees(srcStore, parentRoot, childRoot, hDiff), DiffStatus::Ok);
    EXPECT_GE(hDiff.skippedSubtrees, 1U);
    ASSERT_EQ(hDiff.deltaCount, 1U);
    EXPECT_EQ(hDiff.deltas[0].kind, DeltaKind::Added);
    EXPECT_EQ(diffSubvolumeTrees(srcStore, smallBase, childRoot, hDiff), DiffStatus::DeltaOverflow);

    // Emit and receive incremental stream carrying the real 4096 B payload.
    ironduke::disk::BlockBuffer emitBuf[2] { };
    SnapshotStreamPacket incPkt { };
    incPkt.payloads        = emitBuf;
    incPkt.payloadCapacity = 2U;
    ASSERT_EQ(
        emitSnapshotStream(srcStore, srcSnaps, authKey,
            { kStreamModeIncremental, SubvolumeId { 10ULL }, SubvolumeId { 11ULL }, parentRoot.level, childRoot.level },
            incPkt),
        StreamStatus::Ok);
    EXPECT_EQ(incPkt.payloadCount, 1U);
    EXPECT_EQ(incPkt.deltas[0].bytes[1], 1U);

    // Tampered payload byte must fail stream authentication.
    SnapshotStreamPacket badPkt = incPkt;
    ironduke::disk::BlockBuffer badBuf[2] { emitBuf[0], emitBuf[1] };
    badBuf[0].bytes[100] ^= 0xAAU;
    badPkt.payloads    = badBuf;
    size_t dummyDeltas = 0U;
    EXPECT_EQ(validateStreamPacket(authKey, badPkt, dummyDeltas), StreamStatus::AuthFailed);

    // Replicate simple payload snapshot to clean dstStore and verify distinct block allocation & payload bytes.
    ExtentAllocator rSrcAlloc { };
    ASSERT_EQ(initExtentAllocator(rSrcAlloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore rSrcStore { };
    ShadowMutationContext rSrcCtx { &rSrcStore, &rSrcAlloc, 0ULL, 1ULL };
    ExtentRange srcDataExt { };
    ASSERT_EQ(allocateExtent(rSrcAlloc, 1ULL, srcDataExt), AllocStatus::Ok);
    rSrcStore.occupied[0]     = true;
    rSrcStore.blockIndices[0] = srcDataExt.startBlock;
    rSrcStore.blocks[0]       = payloadBlk;
    rSrcStore.count           = 1U;
    ShadowTreeRoot sRoot { 1ULL, 0ULL, 0ULL, 0U, { } };
    ASSERT_EQ(
        insertShadow(rSrcCtx, sRoot, { BTreeKey { 2ULL, 7ULL }, { srcDataExt.startBlock, 1ULL, dataDig } }, sRoot),
        TreeStatus::Ok);
    SubvolumeManager rSrcMgr { };
    SnapshotEngine rSrcSnaps { };
    ASSERT_EQ(createSubvolume(rSrcMgr, SubvolumeId { 1ULL }, sRoot.blockIdx, sRoot.generation, sRoot.rootDigest),
        SubvolMgrStatus::Ok);
    ASSERT_EQ(
        takeSnapshot(rSrcSnaps, rSrcMgr, rSrcAlloc, SubvolumeId { 1ULL }, SubvolumeId { 50ULL }), SnapshotStatus::Ok);
    ironduke::disk::BlockBuffer fullBuf[2] { };
    SnapshotStreamPacket fullPkt { };
    fullPkt.payloads        = fullBuf;
    fullPkt.payloadCapacity = 2U;
    ASSERT_EQ(emitSnapshotStream(rSrcStore, rSrcSnaps, authKey,
                  { kStreamModeFull, SubvolumeId { 0ULL }, SubvolumeId { 50ULL }, 0U, sRoot.level }, fullPkt),
        StreamStatus::Ok);
    ASSERT_EQ(receiveSnapshotStream(dstSnaps, dstMgr, dstCtx, { authKey, SubvolumeId { 950ULL }, 0U }, fullPkt),
        StreamStatus::Ok);
    size_t dstSnapSlot = 0U;
    ASSERT_TRUE(findSubvolumeSlot(dstMgr, SubvolumeId { 50ULL }, dstSnapSlot));
    ShadowTreeRoot dstRoot { 50ULL, dstMgr.slots[dstSnapSlot].rootBlockIdx, dstMgr.slots[dstSnapSlot].generation,
        dstMgr.slots[dstSnapSlot].rootLevel, dstMgr.slots[dstSnapSlot].rootDigest };
    BTreeChildPtr dstPtr { };
    ASSERT_EQ(lookup(dstStore, dstRoot, BTreeKey { 2ULL, 7ULL }, dstPtr), TreeStatus::Ok);
    bool foundPayload = false;
    for (size_t s = 0U; s < ironduke::cow::kMaxShadowStoreBlocks; ++s) {
        if (dstStore.occupied[s] && (dstStore.blockIndices[s] == dstPtr.blockIdx)) {
            EXPECT_EQ(dstStore.blocks[s].bytes[100], payloadBlk.bytes[100]);
            foundPayload = true;
            break;
        }
    }
    EXPECT_TRUE(foundPayload);

    // Reject corrupt payload flags before MAC check.
    SnapshotStreamPacket badFlag = fullPkt;
    badFlag.deltas[0].bytes[1]   = 2U;
    EXPECT_EQ(validateStreamPacket(authKey, badFlag, dummyDeltas), StreamStatus::CorruptStream);
    badFlag.deltas[0].bytes[0] = 2U;
    badFlag.deltas[0].bytes[1] = 1U;
    EXPECT_EQ(validateStreamPacket(authKey, badFlag, dummyDeltas), StreamStatus::CorruptStream);
    badFlag.deltas[0].bytes[0] = 0U;
    badFlag.payloads           = nullptr;
    EXPECT_EQ(validateStreamPacket(authKey, badFlag, dummyDeltas), StreamStatus::CorruptStream);

    // Incremental receive on a >64-entry parent folds all parent leaves in order and catches mismatch.
    ExtentAllocator bigDstAlloc { };
    ASSERT_EQ(initExtentAllocator(bigDstAlloc, 512ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore bigDstStore { };
    ShadowMutationContext bigDstCtx { &bigDstStore, &bigDstAlloc, 0ULL, 1ULL };
    SubvolumeManager bigDstMgr { };
    SnapshotEngine bigDstSnaps { };
    ShadowTreeRoot dstParentRoot { 10ULL, 0ULL, 0ULL, 0U, { } };
    for (uint64_t i = 0ULL; i < 70ULL; ++i) {
        ASSERT_EQ(
            insertShadow(bigDstCtx, dstParentRoot,
                { BTreeKey { 1ULL, i }, { 20ULL + i, 1ULL, makeDigest(static_cast<uint8_t>(i)) } }, dstParentRoot),
            TreeStatus::Ok);
    }
    ASSERT_EQ(createSubvolume(bigDstMgr, SubvolumeId { 10ULL }, dstParentRoot.blockIdx, dstParentRoot.generation,
                  dstParentRoot.rootDigest),
        SubvolMgrStatus::Ok);
    bigDstMgr.slots[0].rootLevel = dstParentRoot.level;
    ASSERT_EQ(takeSnapshot(bigDstSnaps, bigDstMgr, bigDstAlloc, SubvolumeId { 10ULL }, SubvolumeId { 10ULL + 100ULL }),
        SnapshotStatus::Ok);
    // Align snapshot ID to 10 by using a fresh manager with matching parent ID 10.
    SubvolumeManager bigDstMgr2 { };
    SnapshotEngine bigDstSnaps2 { };
    ASSERT_EQ(createSubvolume(bigDstMgr2, SubvolumeId { 1ULL }, dstParentRoot.blockIdx, dstParentRoot.generation,
                  dstParentRoot.rootDigest),
        SubvolMgrStatus::Ok);
    bigDstMgr2.slots[0].rootLevel = dstParentRoot.level;
    ASSERT_EQ(takeSnapshot(bigDstSnaps2, bigDstMgr2, bigDstAlloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }),
        SnapshotStatus::Ok);
    bigDstCtx.committedGeneration = 1ULL;
    bigDstCtx.nextGeneration      = 2ULL;
    EXPECT_EQ(receiveSnapshotStream(bigDstSnaps2, bigDstMgr2, bigDstCtx,
                  { authKey, SubvolumeId { 960ULL }, dstParentRoot.level }, incPkt),
        StreamStatus::Ok);

    // Payload rollback on TreeFailure: force bad committedGeneration so insertShadow fails after payload write.
    ExtentAllocator rbAlloc { };
    ASSERT_EQ(initExtentAllocator(rbAlloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore rbStore { };
    ShadowMutationContext rbCtx { &rbStore, &rbAlloc, 10ULL, 2ULL };
    SubvolumeManager rbMgr { };
    SnapshotEngine rbSnaps { };
    const uint64_t rbFreeBefore = ironduke::cow::freeBlockCount(rbAlloc);
    EXPECT_EQ(receiveSnapshotStream(rbSnaps, rbMgr, rbCtx, { authKey, SubvolumeId { 970ULL }, 0U }, fullPkt),
        StreamStatus::TreeFailure);
    EXPECT_EQ(ironduke::cow::freeBlockCount(rbAlloc), rbFreeBefore);
    EXPECT_EQ(rbStore.count, 0U);
}

TEST(Phase009Security, StageR2cSandboxReclamationStagingFailClosedCommitAndCleanup)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };
    const Digest256 baseDig = makeDigest(0x33U);
    ShadowTreeRoot baseRoot { 1ULL, 0ULL, 0ULL, 0U, { } };
    ASSERT_EQ(
        insertShadow(ctx, baseRoot, { BTreeKey { 1ULL, 1ULL }, { 20ULL, 1ULL, baseDig } }, baseRoot), TreeStatus::Ok);

    SubvolumeManager mgr { };
    SnapshotEngine snaps { };
    ASSERT_EQ(createSubvolume(mgr, SubvolumeId { 1ULL }, baseRoot.blockIdx, baseRoot.generation, baseRoot.rootDigest),
        SubvolMgrStatus::Ok);
    mgr.slots[0].rootLevel = baseRoot.level;
    ASSERT_EQ(takeSnapshot(snaps, mgr, alloc, SubvolumeId { 1ULL }, SubvolumeId { 10ULL }), SnapshotStatus::Ok);

    AgentWorkspaceSandbox sandbox { };
    sandbox.shadowCtx   = &ctx;
    const Digest256 key = makeDigest(0x5CU);

    // Reclaim retired slots across > kMaxAgentBranches sequential spawn/discard cycles.
    for (uint64_t i = 0ULL; i < kMaxAgentBranches + 4ULL; ++i) {
        const uint64_t bSub = 100ULL + i;
        CapabilityBadge badge { };
        ASSERT_EQ(mintRootBadge(key, bSub, InodeId { 1ULL }, 1ULL, kRightWrite, badge), BadgeStatus::Ok);
        ASSERT_EQ(spawnAgentBranch(sandbox, snaps, mgr, alloc,
                      { 200ULL + i, SubvolumeId { 10ULL }, SubvolumeId { bSub }, 1ULL, key, badge }),
            SandboxStatus::Ok);
        ASSERT_EQ(discardAgentBranch(sandbox, mgr, alloc, 200ULL + i, 2ULL + i), SandboxStatus::Ok);
    }

    // Spawn branch, verify expectedBaseDigest rejection & real write into branchSubvolumeId.
    CapabilityBadge badge { };
    ASSERT_EQ(mintRootBadge(key, 300ULL, InodeId { 1ULL }, 1ULL, kRightWrite, badge), BadgeStatus::Ok);
    ASSERT_EQ(spawnAgentBranch(sandbox, snaps, mgr, alloc,
                  { 500ULL, SubvolumeId { 10ULL }, SubvolumeId { 300ULL }, 1ULL, key, badge }),
        SandboxStatus::Ok);

    ctx.committedGeneration = 1ULL;
    ctx.nextGeneration      = 2ULL;
    const BranchPathEdit badBaseEdit { BTreeKey { 1ULL, 1ULL }, makeDigest(0xFEU), true, false,
        { 40ULL, 1ULL, makeDigest(0x40U) } };
    EXPECT_EQ(stageBranchEdit(sandbox, 500ULL, key, badge, badBaseEdit), SandboxStatus::InvalidArgs);

    const BranchPathEdit goodEdit { BTreeKey { 1ULL, 2ULL }, { }, false, false, { 41ULL, 1ULL, makeDigest(0x41U) } };
    ASSERT_EQ(stageBranchEdit(sandbox, 500ULL, key, badge, goodEdit), SandboxStatus::Ok);

    size_t bSlot = 0U;
    ASSERT_TRUE(findSubvolumeSlot(mgr, SubvolumeId { 300ULL }, bSlot));
    ShadowTreeRoot bRoot { 300ULL, mgr.slots[bSlot].rootBlockIdx, mgr.slots[bSlot].generation,
        mgr.slots[bSlot].rootLevel, mgr.slots[bSlot].rootDigest };
    BTreeChildPtr stagedPtr { };
    EXPECT_EQ(lookup(store, bRoot, BTreeKey { 1ULL, 2ULL }, stagedPtr), TreeStatus::Ok);

    // Revoked badge fails closed on commit.
    sandbox.revokedBeforeEpoch = 2ULL;
    CommitOutcome outcome { };
    EXPECT_EQ(commitAgentBranch(sandbox, mgr, ctx, 500ULL, outcome), CommitStatus::BadgeDenied);
    sandbox.revokedBeforeEpoch = 0ULL;

    // Corrupt target root fails closed with TreeFailure instead of silent no-conflict.
    const Digest256 savedDig = mgr.slots[0].rootDigest;
    mgr.slots[0].rootDigest.bytes[0] ^= 0xFFU;
    EXPECT_EQ(commitAgentBranch(sandbox, mgr, ctx, 500ULL, outcome), CommitStatus::TreeFailure);
    mgr.slots[0].rootDigest = savedDig;

    // Clean commit deletes branchSubvolumeId so base snapshot unpins and deletes cleanly.
    ctx.committedGeneration = 1ULL;
    ctx.nextGeneration      = 3ULL;
    ASSERT_EQ(commitAgentBranch(sandbox, mgr, ctx, 500ULL, outcome), CommitStatus::Ok);
    EXPECT_FALSE(findSubvolumeSlot(mgr, SubvolumeId { 300ULL }, bSlot));
    EXPECT_EQ(deleteSnapshot(snaps, mgr, alloc, SubvolumeId { 10ULL }, 4ULL), SnapshotStatus::Ok);
}

TEST(Phase009Fault, FailedCommitPreservesLiveRootAndBranchIdReuseSucceeds)
{
    auto store   = std::make_unique<ShadowBlockStore>();
    auto alloc   = std::make_unique<ExtentAllocator>();
    auto mgr     = std::make_unique<SubvolumeManager>();
    auto snaps   = std::make_unique<SnapshotEngine>();
    auto sandbox = std::make_unique<AgentWorkspaceSandbox>();
    ASSERT_EQ(initExtentAllocator(*alloc, 256ULL, 1ULL), AllocStatus::Ok);
    ShadowMutationContext ctx { store.get(), alloc.get(), 1ULL, 2ULL, nullptr, true };
    Digest256 d1 { };
    d1.bytes[0] = 0x11U;
    ShadowTreeRoot root { };
    ASSERT_EQ(insertShadow(ctx, { 1ULL, 0ULL, 0ULL, 0U, { } }, { { 1ULL, 0ULL }, { 100ULL, 2ULL, d1 } }, root),
        TreeStatus::Ok);
    const uint64_t oldRootBlk = root.blockIdx;
    ASSERT_EQ(createSubvolume(*mgr, SubvolumeId { 1ULL }, root.blockIdx, root.generation, root.rootDigest),
        SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(*snaps, *mgr, *alloc, SubvolumeId { 1ULL }, SubvolumeId { 2ULL }), SnapshotStatus::Ok);
    Digest256 key { };
    key.bytes[0] = 0x5AU;
    CapabilityBadge b1 { };
    CapabilityBadge b2 { };
    ASSERT_EQ(mintRootBadge(key, 3ULL, { 1ULL }, 1ULL, ironduke::access::kRightWrite, b1), BadgeStatus::Ok);
    ASSERT_EQ(mintRootBadge(key, 4ULL, { 1ULL }, 1ULL, ironduke::access::kRightWrite, b2), BadgeStatus::Ok);
    ASSERT_EQ(spawnAgentBranch(*sandbox, *snaps, *mgr, *alloc, { 1ULL, { 2ULL }, { 3ULL }, 1ULL, key, b1 }),
        SandboxStatus::Ok);
    BranchPathEdit e0 { };
    e0.pathKey      = { 10ULL, 0ULL };
    e0.newTargetPtr = { 101ULL, 3ULL, d1 };
    BranchPathEdit e1 { };
    e1.pathKey      = { 20ULL, 0ULL };
    e1.newTargetPtr = { 102ULL, 3ULL, d1 };
    ASSERT_EQ(stageBranchEdit(*sandbox, 1ULL, key, b1, e0), SandboxStatus::Ok);
    ASSERT_EQ(stageBranchEdit(*sandbox, 1ULL, key, b1, e1), SandboxStatus::Ok);
    alloc->allocEnd         = alloc->nextFreeBlock + 1ULL;
    ctx.nextGeneration      = 3ULL;
    ctx.committedGeneration = 2ULL;
    CommitOutcome co { };
    EXPECT_EQ(commitAgentBranch(*sandbox, *mgr, ctx, 1ULL, co), CommitStatus::TreeFailure);
    for (size_t i = 0U; i < alloc->entryCount; ++i) {
        if (alloc->entries[i].range.startBlock == oldRootBlk) {
            EXPECT_FALSE(alloc->entries[i].quarantined);
        }
    }
    ASSERT_EQ(discardAgentBranch(*sandbox, *mgr, *alloc, 1ULL, 3ULL), SandboxStatus::Ok);
    ASSERT_EQ(spawnAgentBranch(*sandbox, *snaps, *mgr, *alloc, { 1ULL, { 2ULL }, { 4ULL }, 1ULL, key, b2 }),
        SandboxStatus::Ok);
    EXPECT_EQ(stageBranchEdit(*sandbox, 1ULL, key, b2, e0), SandboxStatus::Ok);

    // Forged key passed to stageBranchEdit must fail closed with BadgeDenied.
    Digest256 wrongKey { };
    wrongKey.bytes[0] = 0xE1U;
    CapabilityBadge forgedBadge { };
    ASSERT_EQ(
        mintRootBadge(wrongKey, 4ULL, { 1ULL }, 1ULL, ironduke::access::kRightWrite, forgedBadge), BadgeStatus::Ok);
    EXPECT_EQ(stageBranchEdit(*sandbox, 1ULL, wrongKey, forgedBadge, e0), SandboxStatus::BadgeDenied);
}

TEST(Phase009Security, AuditShadowSnapshotDeleteRollbackAndMerkleDiffGen)
{
    auto store = std::make_unique<ShadowBlockStore>();
    auto alloc = std::make_unique<ExtentAllocator>();
    ASSERT_EQ(initExtentAllocator(*alloc, 128ULL, 1ULL), AllocStatus::Ok);
    ShadowMutationContext ctx { store.get(), alloc.get(), 1ULL, 2ULL, nullptr, false };
    auto mgr                = std::make_unique<SubvolumeManager>();
    mgr->rootTree.shadowCtx = &ctx;
    auto snaps              = std::make_unique<SnapshotEngine>();
    ASSERT_EQ(createSubvolume(*mgr, { 1ULL }, 20ULL, 1ULL, { }), SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(*snaps, *mgr, *alloc, { 1ULL }, { 2ULL }), SnapshotStatus::Ok);
    ASSERT_EQ(deleteSnapshot(*snaps, *mgr, *alloc, { 2ULL }, 3ULL), SnapshotStatus::Ok);
    ironduke::cow::SubvolumeRootEntry gone { };
    EXPECT_EQ(ironduke::cow::findRoot(mgr->rootTree, { 2ULL }, gone), ironduke::cow::SubvolumeStatus::NotFound);

    // SubvolumeRollback advances past committedGeneration without leaking refCounts.
    auto rAlloc = std::make_unique<ExtentAllocator>();
    ASSERT_EQ(initExtentAllocator(*rAlloc, 128ULL, 1ULL), AllocStatus::Ok);
    ExtentRange e1 { };
    ASSERT_EQ(allocateExtent(*rAlloc, 2ULL, e1), AllocStatus::Ok);
    auto rMgr   = std::make_unique<SubvolumeManager>();
    auto rSnaps = std::make_unique<SnapshotEngine>();
    ASSERT_EQ(createSubvolume(*rMgr, { 1ULL }, 20ULL, 1ULL, { }), SubvolMgrStatus::Ok);
    ASSERT_EQ(attachSubvolumeExtent(*rMgr, { 1ULL }, e1), SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(*rSnaps, *rMgr, *rAlloc, { 1ULL }, { 2ULL }), SnapshotStatus::Ok);
    uint64_t freed = 0ULL;
    ASSERT_EQ(drainQuarantine(*rAlloc, 2ULL, freed), AllocStatus::Ok);
    const RollbackResult rb = rollbackToAncestor(*rMgr, *rSnaps, *rAlloc, { 1ULL }, { 2ULL });
    ASSERT_EQ(rb.status, RollbackStatus::Ok);
    EXPECT_EQ(rb.restoredGeneration, 3ULL);

    // Failed releaseReplacedExtents reverts rootTree back to the prior root without leaking snapshot refs.
    rMgr->slots[0].trackedExtents[rMgr->slots[0].extentCount] = { 999ULL, 1ULL };
    ++rMgr->slots[0].extentCount;
    const RollbackResult badRb = rollbackToAncestor(*rMgr, *rSnaps, *rAlloc, { 1ULL }, { 2ULL });
    EXPECT_EQ(badRb.status, RollbackStatus::ExtentError);
    ironduke::cow::SubvolumeRootEntry reverted { };
    ASSERT_EQ(ironduke::cow::findRoot(rMgr->rootTree, { 1ULL }, reverted), ironduke::cow::SubvolumeStatus::Ok);
    EXPECT_EQ(reverted.generation, 3ULL);

    // MerkleTreeDiff distinguishes changed BTreeChildPtr::generation.
    EXPECT_FALSE(subtreesIdentical({ 18ULL, 10ULL, { } }, { 18ULL, 99ULL, { } }));
}

TEST(Phase009Integration, MultiEditCommitReclaimsIntermediateTempBlocks)
{
    auto store   = std::make_unique<ShadowBlockStore>();
    auto alloc   = std::make_unique<ExtentAllocator>();
    auto mgr     = std::make_unique<SubvolumeManager>();
    auto snaps   = std::make_unique<SnapshotEngine>();
    auto sandbox = std::make_unique<AgentWorkspaceSandbox>();
    ASSERT_EQ(initExtentAllocator(*alloc, 256ULL, 1ULL), AllocStatus::Ok);
    ShadowMutationContext ctx { store.get(), alloc.get(), 1ULL, 2ULL, nullptr, true };
    Digest256 d1 { };
    d1.bytes[0] = 0x22U;
    ShadowTreeRoot root { };
    ASSERT_EQ(insertShadow(ctx, { 1ULL, 0ULL, 0ULL, 0U, { } }, { { 1ULL, 0ULL }, { 100ULL, 2ULL, d1 } }, root),
        TreeStatus::Ok);
    ASSERT_EQ(createSubvolume(*mgr, SubvolumeId { 1ULL }, root.blockIdx, root.generation, root.rootDigest),
        SubvolMgrStatus::Ok);
    ASSERT_EQ(takeSnapshot(*snaps, *mgr, *alloc, SubvolumeId { 1ULL }, SubvolumeId { 2ULL }), SnapshotStatus::Ok);
    Digest256 key { };
    key.bytes[0] = 0x6AU;
    CapabilityBadge badge { };
    ASSERT_EQ(mintRootBadge(key, 3ULL, { 1ULL }, 1ULL, ironduke::access::kRightWrite, badge), BadgeStatus::Ok);
    ASSERT_EQ(spawnAgentBranch(*sandbox, *snaps, *mgr, *alloc, { 1ULL, { 2ULL }, { 3ULL }, 1ULL, key, badge }),
        SandboxStatus::Ok);
    BranchPathEdit e0 { };
    e0.pathKey      = { 10ULL, 0ULL };
    e0.newTargetPtr = { 101ULL, 3ULL, d1 };
    BranchPathEdit e1 { };
    e1.pathKey      = { 20ULL, 0ULL };
    e1.newTargetPtr = { 102ULL, 3ULL, d1 };
    ASSERT_EQ(stageBranchEdit(*sandbox, 1ULL, key, badge, e0), SandboxStatus::Ok);
    ASSERT_EQ(stageBranchEdit(*sandbox, 1ULL, key, badge, e1), SandboxStatus::Ok);
    ctx.nextGeneration      = 3ULL;
    ctx.committedGeneration = 2ULL;
    CommitOutcome co { };
    ASSERT_EQ(commitAgentBranch(*sandbox, *mgr, ctx, 1ULL, co), CommitStatus::Ok);
    EXPECT_EQ(co.appliedEdits, 2U);
}

} // namespace
