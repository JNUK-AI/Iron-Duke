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

} // namespace
