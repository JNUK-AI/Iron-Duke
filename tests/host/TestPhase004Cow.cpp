#include "ironduke/cow/ArcBlockCache.hpp"
#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"
#include "ironduke/cow/TransactionBatch.hpp"

#include <gtest/gtest.h>

#include <memory>
#include <stdint.h>

namespace {

using ironduke::cow::allocateExtent;
using ironduke::cow::allocateStaged;
using ironduke::cow::AllocStatus;
using ironduke::cow::ArcBlockCache;
using ironduke::cow::areEntriesSortedAndValid;
using ironduke::cow::BatchState;
using ironduke::cow::BatchStatus;
using ironduke::cow::beginBatch;
using ironduke::cow::BTreeChildPtr;
using ironduke::cow::BTreeKey;
using ironduke::cow::BTreeNode;
using ironduke::cow::BTreeNodeEntry;
using ironduke::cow::cachedBytes;
using ironduke::cow::CacheStatus;
using ironduke::cow::commitBatch;
using ironduke::cow::compareKeys;
using ironduke::cow::decodeNode;
using ironduke::cow::drainQuarantine;
using ironduke::cow::encodeEntryWire;
using ironduke::cow::encodeNode;
using ironduke::cow::evictClean;
using ironduke::cow::ExtentAllocator;
using ironduke::cow::ExtentRange;
using ironduke::cow::findCacheSlot;
using ironduke::cow::findChildSlot;
using ironduke::cow::findRoot;
using ironduke::cow::flushPinnedGeneration;
using ironduke::cow::freeBlockCount;
using ironduke::cow::getCachedBlock;
using ironduke::cow::incrementExtentRef;
using ironduke::cow::initExtentAllocator;
using ironduke::cow::insertShadow;
using ironduke::cow::isValidSubvolumeEntry;
using ironduke::cow::kBTreeDigestOffset;
using ironduke::cow::kBTreeEntriesEndOffset;
using ironduke::cow::kBTreeLeafLevel;
using ironduke::cow::kBTreeMagic;
using ironduke::cow::kFirstAllocatableBlock;
using ironduke::cow::kMaxBatchStagedOps;
using ironduke::cow::kMaxBTreeDepth;
using ironduke::cow::kMaxBTreeEntries;
using ironduke::cow::kMaxCacheBlocks;
using ironduke::cow::kMaxCacheBytes;
using ironduke::cow::kMaxSubvolumeRoots;
using ironduke::cow::kMaxTrackedExtents;
using ironduke::cow::lookup;
using ironduke::cow::packSubvolumeLeaf;
using ironduke::cow::pinDirty;
using ironduke::cow::putCleanBlock;
using ironduke::cow::readVerifiedTreeNode;
using ironduke::cow::releaseExtent;
using ironduke::cow::removeRoot;
using ironduke::cow::removeShadow;
using ironduke::cow::ShadowBlockStore;
using ironduke::cow::ShadowMutationContext;
using ironduke::cow::ShadowTreeRoot;
using ironduke::cow::stageRetire;
using ironduke::cow::SubvolumeId;
using ironduke::cow::SubvolumeRootEntry;
using ironduke::cow::SubvolumeRootTree;
using ironduke::cow::SubvolumeStatus;
using ironduke::cow::TransactionBatch;
using ironduke::cow::TreeStatus;
using ironduke::cow::unpackSubvolumeLeaf;
using ironduke::cow::upsertRoot;
using ironduke::cow::writeShadowTreeNode;
using ironduke::disk::BlockBuffer;
using ironduke::disk::kMaxVolumeBlocks;
using ironduke::security::Digest256;

BTreeNodeEntry makeEntry(uint64_t obj, uint64_t off, uint64_t blockIdx, uint64_t gen)
{
    BTreeNodeEntry e { };
    e.key.objectId          = obj;
    e.key.offset            = off;
    e.child.blockIdx        = blockIdx;
    e.child.generation      = gen;
    e.child.digest.bytes[0] = static_cast<uint8_t>(obj & 0xFFULL);
    e.child.digest.bytes[1] = static_cast<uint8_t>(off & 0xFFULL);
    return e;
}

TEST(Phase004Unit, BTreeNodeWireRoundTripAndValidation)
{
    BTreeNode node { };
    node.header.subvolumeId  = 4ULL;
    node.header.generation   = 2ULL;
    node.header.nodeBlockIdx = 18ULL;
    node.header.entryCount   = 3U;
    node.entries[0]          = makeEntry(1ULL, 0ULL, 30ULL, 2ULL);
    node.entries[1]          = makeEntry(1ULL, 4096ULL, 31ULL, 2ULL);
    node.entries[2]          = makeEntry(2ULL, 0ULL, 32ULL, 2ULL);

    EXPECT_EQ(compareKeys({ 1ULL, 0ULL }, { 1ULL, 0ULL }), 0);
    EXPECT_LT(compareKeys({ 1ULL, 0ULL }, { 1ULL, 4096ULL }), 0);
    EXPECT_GT(compareKeys({ 2ULL, 0ULL }, { 1ULL, 9999ULL }), 0);
    EXPECT_TRUE(areEntriesSortedAndValid(node));

    encodeEntryWire(node.entries[0], nullptr);
    BlockBuffer wire { };
    Digest256 digest { };
    ASSERT_TRUE(encodeNode(node, wire, &digest));

    BTreeNode decoded { };
    ASSERT_TRUE(decodeNode(wire, decoded));
    EXPECT_EQ(decoded.header.entryCount, 3U);
    EXPECT_EQ(decoded.header.subvolumeId, 4ULL);
    EXPECT_EQ(decoded.entries[2].key.objectId, 2ULL);
    EXPECT_EQ(decoded.entries[2].child.blockIdx, 32ULL);
    EXPECT_EQ(decoded.nodeDigest.bytes[0], digest.bytes[0]);

    // Reject corrupt digest, dirty pad, unsorted keys, bad magic/version/level/count/gen/block.
    BlockBuffer badDigest = wire;
    badDigest.bytes[kBTreeDigestOffset] ^= 0x55U;
    EXPECT_FALSE(decodeNode(badDigest, decoded));

    BlockBuffer badPad                   = wire;
    badPad.bytes[kBTreeEntriesEndOffset] = 0xAAU;
    EXPECT_FALSE(decodeNode(badPad, decoded));

    BTreeNode badNode    = node;
    badNode.header.magic = kBTreeMagic + 1U;
    EXPECT_FALSE(encodeNode(badNode, wire));

    badNode              = node;
    badNode.header.level = static_cast<uint32_t>(kMaxBTreeDepth);
    EXPECT_FALSE(areEntriesSortedAndValid(badNode));

    badNode                   = node;
    badNode.header.generation = 0ULL;
    EXPECT_FALSE(areEntriesSortedAndValid(badNode));

    badNode                           = node;
    badNode.entries[0].child.blockIdx = kMaxVolumeBlocks;
    EXPECT_FALSE(areEntriesSortedAndValid(badNode));

    badNode                = node;
    badNode.entries[1].key = badNode.entries[0].key;
    EXPECT_FALSE(areEntriesSortedAndValid(badNode));

    badNode                   = node;
    badNode.header.entryCount = static_cast<uint32_t>(kMaxBTreeEntries + 1U);
    EXPECT_FALSE(areEntriesSortedAndValid(badNode));

    // Digest-valid wire block carrying invalid entryCount must still be rejected.
    BlockBuffer forged { };
    const uint64_t hdrWord1 = (static_cast<uint64_t>(kMaxBTreeEntries + 1U) << 32U);
    for (size_t b = 0U; b < 8U; ++b) {
        forged.bytes[8U + b] = static_cast<uint8_t>((hdrWord1 >> (b * 8U)) & 0xFFULL);
    }
    const Digest256 forgedDigest = ironduke::security::hashBytes(forged.bytes, kBTreeDigestOffset);
    for (size_t b = 0U; b < 32U; ++b) {
        forged.bytes[kBTreeDigestOffset + b] = forgedDigest.bytes[b];
    }
    EXPECT_FALSE(decodeNode(forged, decoded));
}

TEST(Phase004Unit, ShadowBTreeInsertSplitUpdateLookupAndRemove)
{
    auto store = std::make_unique<ShadowBlockStore>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);

    ShadowTreeRoot root0 { 1ULL, 0ULL, 0ULL, kBTreeLeafLevel, { } };
    BTreeChildPtr val { };
    EXPECT_EQ(lookup(*store, root0, { 1ULL, 0ULL }, val), TreeStatus::NotFound);

    BTreeNode empty { };
    bool exact = false;
    EXPECT_EQ(findChildSlot(empty, { 1ULL, 0ULL }, &exact), 0U);
    EXPECT_FALSE(exact);

    // Build root gen 1 with 62 entries (fills one leaf).
    ShadowMutationContext ctx { store.get(), &alloc, 0ULL, 1ULL };
    ShadowTreeRoot cur = root0;
    for (uint64_t i = 0ULL; i < kMaxBTreeEntries; ++i) {
        ShadowTreeRoot next { };
        ASSERT_EQ(insertShadow(ctx, cur, makeEntry(1ULL, (i + 1ULL) * 10ULL, 100ULL + i, 1ULL), next), TreeStatus::Ok);
        cur = next;
    }
    const ShadowTreeRoot gen1Root = cur;
    EXPECT_EQ(gen1Root.level, 0U);

    // Verify invalid remove and missing key remove.
    ShadowTreeRoot dummy { };
    EXPECT_EQ(removeShadow(ctx, root0, { 1ULL, 10ULL }, dummy), TreeStatus::NotFound);
    EXPECT_EQ(removeShadow(ctx, gen1Root, { 99ULL, 0ULL }, dummy), TreeStatus::NotFound);

    // Advance to gen 2 and insert 63rd entry (forces 31 + 32 leaf split and new level-1 root).
    ctx.committedGeneration = 1ULL;
    ctx.nextGeneration      = 2ULL;
    ShadowTreeRoot gen2Root { };
    ASSERT_EQ(insertShadow(ctx, gen1Root, makeEntry(1ULL, 5ULL, 200ULL, 2ULL), gen2Root), TreeStatus::Ok);
    EXPECT_EQ(gen2Root.level, 1U);

    // Prior gen 1 root remains completely intact and excludes key (1, 5).
    EXPECT_EQ(lookup(*store, gen1Root, { 1ULL, 5ULL }, val), TreeStatus::NotFound);
    EXPECT_EQ(lookup(*store, gen1Root, { 1ULL, 10ULL }, val), TreeStatus::Ok);
    EXPECT_EQ(val.blockIdx, 100ULL);

    // Gen 2 root contains both the new smallest key and all prior entries.
    EXPECT_EQ(lookup(*store, gen2Root, { 1ULL, 5ULL }, val), TreeStatus::Ok);
    EXPECT_EQ(val.blockIdx, 200ULL);
    EXPECT_EQ(lookup(*store, gen2Root, { 1ULL, 620ULL }, val), TreeStatus::Ok);
    EXPECT_EQ(val.blockIdx, 161ULL);

    // Update existing key via shadow copy without mutating gen 2 root.
    ctx.committedGeneration = 2ULL;
    ctx.nextGeneration      = 3ULL;
    ShadowTreeRoot gen3Root { };
    ASSERT_EQ(insertShadow(ctx, gen2Root, makeEntry(1ULL, 5ULL, 300ULL, 3ULL), gen3Root), TreeStatus::Ok);
    EXPECT_EQ(lookup(*store, gen2Root, { 1ULL, 5ULL }, val), TreeStatus::Ok);
    EXPECT_EQ(val.blockIdx, 200ULL);
    EXPECT_EQ(lookup(*store, gen3Root, { 1ULL, 5ULL }, val), TreeStatus::Ok);
    EXPECT_EQ(val.blockIdx, 300ULL);

    // Insert a smaller key into a level-1 tree to exercise parent.entries[0].key propagation.
    ShadowTreeRoot gen4Root { };
    ctx.committedGeneration = 3ULL;
    ctx.nextGeneration      = 4ULL;
    ASSERT_EQ(insertShadow(ctx, gen3Root, makeEntry(1ULL, 1ULL, 301ULL, 4ULL), gen4Root), TreeStatus::Ok);
    EXPECT_EQ(lookup(*store, gen4Root, { 1ULL, 1ULL }, val), TreeStatus::Ok);
    EXPECT_EQ(val.blockIdx, 301ULL);

    // Remove a key via shadow copy; gen 4 retains it, gen 5 omits it.
    ShadowTreeRoot gen5Root { };
    ctx.committedGeneration = 4ULL;
    ctx.nextGeneration      = 5ULL;
    ASSERT_EQ(removeShadow(ctx, gen4Root, { 1ULL, 1ULL }, gen5Root), TreeStatus::Ok);
    EXPECT_EQ(lookup(*store, gen4Root, { 1ULL, 1ULL }, val), TreeStatus::Ok);
    EXPECT_EQ(lookup(*store, gen5Root, { 1ULL, 1ULL }, val), TreeStatus::NotFound);

    // Remove single entry in a single-leaf tree yields empty root.
    auto smallStore = std::make_unique<ShadowBlockStore>();
    ExtentAllocator smallAlloc { };
    ASSERT_EQ(initExtentAllocator(smallAlloc, 64ULL, 0ULL), AllocStatus::Ok);
    ShadowMutationContext smallCtx { smallStore.get(), &smallAlloc, 0ULL, 1ULL };
    ShadowTreeRoot sRoot { };
    ASSERT_EQ(insertShadow(smallCtx, root0, makeEntry(7ULL, 0ULL, 50ULL, 1ULL), sRoot), TreeStatus::Ok);
    smallCtx.committedGeneration = 1ULL;
    smallCtx.nextGeneration      = 2ULL;
    ShadowTreeRoot emptyAfterRemove { };
    ASSERT_EQ(removeShadow(smallCtx, sRoot, { 7ULL, 0ULL }, emptyAfterRemove), TreeStatus::Ok);
    EXPECT_EQ(emptyAfterRemove.blockIdx, 0ULL);
}

TEST(Phase004Unit, ExtentAllocatorRefcountsReuseAndSplitting)
{
    ExtentAllocator alloc { };
    EXPECT_EQ(initExtentAllocator(alloc, 10ULL, 1ULL), AllocStatus::InvalidArgs);
    ASSERT_EQ(initExtentAllocator(alloc, 26ULL, 1ULL), AllocStatus::Ok);
    const uint64_t initialFree = freeBlockCount(alloc);
    EXPECT_EQ(initialFree, 6ULL); // blocks 18..23 (24..25 are trailing mirrors)

    ExtentRange bad { };
    EXPECT_EQ(allocateExtent(alloc, 0ULL, bad), AllocStatus::InvalidArgs);

    ExtentRange r4 { };
    ASSERT_EQ(allocateExtent(alloc, 4ULL, r4), AllocStatus::Ok);
    EXPECT_EQ(r4.startBlock, kFirstAllocatableBlock);
    EXPECT_EQ(freeBlockCount(alloc), 2ULL);

    // Increment and decrement shared refcount.
    ASSERT_EQ(incrementExtentRef(alloc, r4), AllocStatus::Ok);
    ASSERT_EQ(releaseExtent(alloc, r4, 2ULL), AllocStatus::Ok);
    EXPECT_EQ(freeBlockCount(alloc), 2ULL); // still refCount == 1

    // Final release quarantines r4 until gen 2 commits.
    ASSERT_EQ(releaseExtent(alloc, r4, 2ULL), AllocStatus::Ok);
    EXPECT_EQ(releaseExtent(alloc, r4, 2ULL), AllocStatus::AlreadyQuarantined);
    EXPECT_EQ(freeBlockCount(alloc), 2ULL);

    ExtentRange rTooBig { };
    EXPECT_EQ(allocateExtent(alloc, 3ULL, rTooBig), AllocStatus::OutOfSpace);

    uint64_t freed = 99ULL;
    EXPECT_EQ(drainQuarantine(alloc, 0ULL, freed), AllocStatus::InvalidArgs);
    ASSERT_EQ(drainQuarantine(alloc, 1ULL, freed), AllocStatus::Ok);
    EXPECT_EQ(freed, 0ULL);

    // Commit gen 2 drains quarantined r4 back to free space.
    ASSERT_EQ(drainQuarantine(alloc, 2ULL, freed), AllocStatus::Ok);
    EXPECT_EQ(freed, 4ULL);
    EXPECT_EQ(freeBlockCount(alloc), initialFree);

    // Consume 2-block tail cleanly (r4 coalesced back to nextFreeBlock == 18).
    ExtentRange rTail { };
    ASSERT_EQ(allocateExtent(alloc, 2ULL, rTail), AllocStatus::Ok);
    EXPECT_EQ(rTail.startBlock, r4.startBlock);
    ExtentRange rSplit { };
    ASSERT_EQ(allocateExtent(alloc, 2ULL, rSplit), AllocStatus::Ok);
    EXPECT_EQ(rSplit.startBlock, r4.startBlock + 2ULL);
    ExtentRange rExact { };
    ASSERT_EQ(allocateExtent(alloc, 2ULL, rExact), AllocStatus::Ok);
    EXPECT_EQ(rExact.startBlock, r4.startBlock + 4ULL);
    EXPECT_EQ(freeBlockCount(alloc), 0ULL);

    // Release middle extent rTail+rSplit (with rExact still anchored) to test hole splitting.
    ASSERT_EQ(releaseExtent(alloc, rTail, 3ULL), AllocStatus::Ok);
    ASSERT_EQ(releaseExtent(alloc, rSplit, 3ULL), AllocStatus::Ok);
    ASSERT_EQ(drainQuarantine(alloc, 3ULL, freed), AllocStatus::Ok);
    EXPECT_EQ(freed, 4ULL);
    ExtentRange rReused { };
    ASSERT_EQ(allocateExtent(alloc, 2ULL, rReused), AllocStatus::Ok);
    EXPECT_EQ(rReused.startBlock, r4.startBlock);

    // Verify UINT64_MAX reference overflow and invalid/missing rejections.
    alloc.entries[0].refCount = UINT64_MAX;
    EXPECT_EQ(incrementExtentRef(alloc, alloc.entries[0].range), AllocStatus::RefOverflow);
    EXPECT_EQ(incrementExtentRef(alloc, { 0ULL, 0ULL }), AllocStatus::InvalidArgs);
    EXPECT_EQ(incrementExtentRef(alloc, { 999ULL, 1ULL }), AllocStatus::NotFound);
    EXPECT_EQ(releaseExtent(alloc, { 0ULL, 1ULL }, 4ULL), AllocStatus::InvalidArgs);
    EXPECT_EQ(releaseExtent(alloc, { 999ULL, 1ULL }, 4ULL), AllocStatus::NotFound);
}

TEST(Phase004Unit, SubvolumeRootTreePackUpsertFindAndReadOnly)
{
    uint64_t packed = 0ULL;
    EXPECT_FALSE(packSubvolumeLeaf(0ULL, false, packed));
    ASSERT_TRUE(packSubvolumeLeaf(1234ULL, true, packed));
    uint64_t outGen = 0ULL;
    bool outRo      = false;
    ASSERT_TRUE(unpackSubvolumeLeaf(packed, outGen, outRo));
    EXPECT_EQ(outGen, 1234ULL);
    EXPECT_TRUE(outRo);

    ASSERT_TRUE(packSubvolumeLeaf(55ULL, false, packed));
    ASSERT_TRUE(unpackSubvolumeLeaf(packed, outGen, outRo));
    EXPECT_EQ(outGen, 55ULL);
    EXPECT_FALSE(outRo);

    SubvolumeRootTree tree { };
    SubvolumeRootEntry entry { };
    EXPECT_FALSE(isValidSubvolumeEntry(entry));
    EXPECT_EQ(findRoot(tree, SubvolumeId { 0ULL }, entry), SubvolumeStatus::InvalidArgs);
    EXPECT_EQ(findRoot(tree, SubvolumeId { 1ULL }, entry), SubvolumeStatus::NotFound);
    EXPECT_EQ(upsertRoot(tree, entry), SubvolumeStatus::InvalidArgs);
    EXPECT_EQ(removeRoot(tree, SubvolumeId { 0ULL }), SubvolumeStatus::InvalidArgs);
    EXPECT_EQ(removeRoot(tree, SubvolumeId { 1ULL }), SubvolumeStatus::NotFound);

    entry.id           = SubvolumeId { 10ULL };
    entry.rootBlockIdx = 20ULL;
    entry.generation   = 1ULL;
    entry.readOnly     = false;
    ASSERT_EQ(upsertRoot(tree, entry), SubvolumeStatus::Ok);
    entry.generation = 2ULL;
    ASSERT_EQ(upsertRoot(tree, entry), SubvolumeStatus::Ok);

    SubvolumeRootEntry found { };
    ASSERT_EQ(findRoot(tree, SubvolumeId { 10ULL }, found), SubvolumeStatus::Ok);
    EXPECT_EQ(found.generation, 2ULL);

    // Freeze as read-only snapshot; subsequent overwrite and remove must fail closed.
    entry.readOnly = true;
    ASSERT_EQ(upsertRoot(tree, entry), SubvolumeStatus::Ok);
    entry.generation = 3ULL;
    EXPECT_EQ(upsertRoot(tree, entry), SubvolumeStatus::ReadOnlyViolation);
    EXPECT_EQ(removeRoot(tree, SubvolumeId { 10ULL }), SubvolumeStatus::ReadOnlyViolation);

    // Fill remaining directory slots and check TableFull.
    for (uint64_t id = 11ULL; id < 10ULL + kMaxSubvolumeRoots; ++id) {
        SubvolumeRootEntry next { };
        next.id           = SubvolumeId { id };
        next.rootBlockIdx = id + 10ULL;
        next.generation   = 1ULL;
        ASSERT_EQ(upsertRoot(tree, next), SubvolumeStatus::Ok);
    }
    SubvolumeRootEntry overflow { };
    overflow.id           = SubvolumeId { 999ULL };
    overflow.rootBlockIdx = 99ULL;
    overflow.generation   = 1ULL;
    EXPECT_EQ(upsertRoot(tree, overflow), SubvolumeStatus::TableFull);

    // Writable subvolume removal succeeds.
    ASSERT_EQ(removeRoot(tree, SubvolumeId { 11ULL }), SubvolumeStatus::Ok);
    EXPECT_EQ(findRoot(tree, SubvolumeId { 11ULL }, found), SubvolumeStatus::NotFound);
}

TEST(Phase004Integration, TransactionBatchEnospcRollbackZeroLeakAndCommit)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 30ULL, 1ULL), AllocStatus::Ok); // 10 allocatable blocks (18..27)

    ExtentRange committedRootRange { };
    ASSERT_EQ(allocateExtent(alloc, 2ULL, committedRootRange), AllocStatus::Ok);
    const uint64_t freeBeforeBatch = freeBlockCount(alloc);
    EXPECT_EQ(freeBeforeBatch, 8ULL);

    TransactionBatch batch { };
    EXPECT_EQ(beginBatch(batch, UINT64_MAX, committedRootRange.startBlock), BatchStatus::InvalidArgs);
    EXPECT_EQ(abortBatch(batch, alloc), BatchStatus::InvalidState);
    uint64_t committedRoot = 0ULL;
    EXPECT_EQ(commitBatch(batch, alloc, committedRoot), BatchStatus::InvalidState);
    EXPECT_EQ(stageRetire(batch, committedRootRange), BatchStatus::InvalidState);

    ASSERT_EQ(beginBatch(batch, 1ULL, committedRootRange.startBlock), BatchStatus::Ok);
    ExtentRange s1 { };
    ExtentRange s2 { };
    ExtentRange s3 { };
    ASSERT_EQ(allocateStaged(batch, alloc, 3ULL, s1), BatchStatus::Ok);
    ASSERT_EQ(allocateStaged(batch, alloc, 3ULL, s2), BatchStatus::Ok);
    ASSERT_EQ(stageRetire(batch, committedRootRange), BatchStatus::Ok);
    EXPECT_EQ(stageRetire(batch, { 0ULL, 0ULL }), BatchStatus::InvalidArgs);
    batch.stagedRootBlock = s1.startBlock;

    // Requesting 3 more blocks when only 2 remain triggers ENOSPC auto-abort with zero leaks.
    EXPECT_EQ(allocateStaged(batch, alloc, 3ULL, s3), BatchStatus::OutOfSpace);
    EXPECT_EQ(batch.state, BatchState::Aborted);
    EXPECT_EQ(batch.stagedRootBlock, committedRootRange.startBlock);
    EXPECT_EQ(freeBlockCount(alloc), freeBeforeBatch);

    // Next batch succeeds and commits, quarantining the prior root until gen 2 drains.
    ASSERT_EQ(beginBatch(batch, 1ULL, committedRootRange.startBlock), BatchStatus::Ok);
    ASSERT_EQ(allocateStaged(batch, alloc, 2ULL, s1), BatchStatus::Ok);
    ASSERT_EQ(stageRetire(batch, committedRootRange), BatchStatus::Ok);
    batch.stagedRootBlock = s1.startBlock;
    ASSERT_EQ(commitBatch(batch, alloc, committedRoot), BatchStatus::Ok);
    EXPECT_EQ(committedRoot, s1.startBlock);
    EXPECT_EQ(batch.state, BatchState::Committed);
    EXPECT_EQ(freeBlockCount(alloc), 6ULL);

    uint64_t freed = 0ULL;
    ASSERT_EQ(drainQuarantine(alloc, 2ULL, freed), AllocStatus::Ok);
    EXPECT_EQ(freed, 2ULL);
    EXPECT_EQ(freeBlockCount(alloc), 8ULL);

    // Exercise BatchFull path.
    ExtentAllocator bigAlloc { };
    ASSERT_EQ(initExtentAllocator(bigAlloc, 200ULL, 1ULL), AllocStatus::Ok);
    ASSERT_EQ(beginBatch(batch, 1ULL, 18ULL), BatchStatus::Ok);
    for (size_t i = 0U; i < kMaxBatchStagedOps; ++i) {
        ASSERT_EQ(allocateStaged(batch, bigAlloc, 1ULL, s1), BatchStatus::Ok);
    }
    EXPECT_EQ(allocateStaged(batch, bigAlloc, 1ULL, s1), BatchStatus::BatchFull);
    EXPECT_EQ(batch.state, BatchState::Aborted);
    EXPECT_EQ(freeBlockCount(bigAlloc), 180ULL);
}

TEST(Phase004Perf, ArcBlockCacheStaysWithin4MbCeilingUnderChurn)
{
    auto cache = std::make_unique<ArcBlockCache<kMaxCacheBlocks>>();
    BlockBuffer blk { };
    blk.bytes[0] = 0x42U;

    for (uint64_t i = 0ULL; i < 2500ULL; ++i) {
        ASSERT_EQ(putCleanBlock(*cache, i + 18ULL, 1ULL, blk), CacheStatus::Ok);
        ASSERT_LE(cachedBytes(*cache), kMaxCacheBytes);
        if ((i % 3ULL) == 0ULL) {
            BlockBuffer out { };
            EXPECT_EQ(getCachedBlock(*cache, i + 18ULL, out), CacheStatus::Hit);
            EXPECT_EQ(getCachedBlock(*cache, i + 18ULL, out), CacheStatus::Hit);
        }
    }
    EXPECT_EQ(cachedBytes(*cache), kMaxCacheBytes);
    EXPECT_NE(findCacheSlot(*cache, 2517ULL), kMaxCacheBlocks);
}

TEST(Phase004Fault, QuarantineSafetyCorruptNodesAndAllPinnedCache)
{
    // 1. Corrupt Merkle digest, overwrite rejection, and depth overflow in ShadowBTree.
    auto store = std::make_unique<ShadowBlockStore>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
    ShadowMutationContext badCtx { nullptr, &alloc, 1ULL, 2ULL };
    BTreeNode dummy { };
    BTreeChildPtr ptr { };
    EXPECT_EQ(writeShadowTreeNode(badCtx, dummy, ptr), TreeStatus::InvalidArgs);

    ShadowMutationContext ctx { store.get(), &alloc, 5ULL, 5ULL };
    EXPECT_EQ(writeShadowTreeNode(ctx, dummy, ptr), TreeStatus::OverwriteRejected);
    ShadowTreeRoot root { 1ULL, 0ULL, 0ULL, 0U, { } };
    ShadowTreeRoot next { };
    EXPECT_EQ(insertShadow(ctx, root, makeEntry(1ULL, 0ULL, 30ULL, 5ULL), next), TreeStatus::OverwriteRejected);
    ctx.nextGeneration = 6ULL;
    root.level         = static_cast<uint32_t>(kMaxBTreeDepth);
    EXPECT_EQ(insertShadow(ctx, root, makeEntry(1ULL, 0ULL, 30ULL, 6ULL), next), TreeStatus::DepthExceeded);
    BTreeChildPtr val { };
    root.blockIdx = 18ULL;
    EXPECT_EQ(lookup(*store, root, { 1ULL, 0ULL }, val), TreeStatus::DepthExceeded);

    root.level = 0U;
    ASSERT_EQ(
        insertShadow(ctx, { 1ULL, 0ULL, 0ULL, 0U, { } }, makeEntry(1ULL, 0ULL, 30ULL, 6ULL), root), TreeStatus::Ok);
    store->blocks[0].bytes[50] ^= 0xFFU;
    EXPECT_EQ(readVerifiedTreeNode(*store, { root.blockIdx, root.generation, root.rootDigest }, dummy),
        TreeStatus::CorruptNode);
    EXPECT_EQ(lookup(*store, root, { 1ULL, 0ULL }, val), TreeStatus::CorruptNode);

    // 2. All-pinned cache refuses eviction until generation flush completes.
    ArcBlockCache<2U> tiny { };
    BlockBuffer blk { };
    EXPECT_EQ(putCleanBlock(tiny, 0ULL, 0ULL, blk), CacheStatus::InvalidArgs);
    EXPECT_EQ(pinDirty(tiny, 0ULL, 0ULL, blk), CacheStatus::InvalidArgs);
    ASSERT_EQ(pinDirty(tiny, 18ULL, 2ULL, blk), CacheStatus::Ok);
    ASSERT_EQ(pinDirty(tiny, 19ULL, 3ULL, blk), CacheStatus::Ok);
    EXPECT_EQ(putCleanBlock(tiny, 18ULL, 2ULL, blk), CacheStatus::InvalidArgs);
    size_t victim = 0U;
    EXPECT_FALSE(evictClean(tiny, victim));
    EXPECT_EQ(putCleanBlock(tiny, 20ULL, 3ULL, blk), CacheStatus::AllPinnedFull);
    EXPECT_EQ(pinDirty(tiny, 20ULL, 3ULL, blk), CacheStatus::AllPinnedFull);
    EXPECT_EQ(flushPinnedGeneration(tiny, 2ULL), 1U);
    ASSERT_EQ(putCleanBlock(tiny, 20ULL, 3ULL, blk), CacheStatus::Ok);
    BlockBuffer out { };
    EXPECT_EQ(getCachedBlock(tiny, 19ULL, out), CacheStatus::Hit);

    // 3. ExtentAllocator TableFull safety.
    ExtentAllocator fullAlloc { };
    ASSERT_EQ(initExtentAllocator(fullAlloc, 512ULL, 1ULL), AllocStatus::Ok);
    for (size_t i = 0U; i < kMaxTrackedExtents; ++i) {
        ExtentRange r { };
        ASSERT_EQ(allocateExtent(fullAlloc, 1ULL, r), AllocStatus::Ok);
    }
    ExtentRange extra { };
    EXPECT_EQ(allocateExtent(fullAlloc, 1ULL, extra), AllocStatus::TableFull);
}

TEST(Phase004Integration, AdaptiveArcCoalescingAllocatorAtomicBatchAndBTreeRootTree)
{
    // 1. Adaptive ARC ignores unpopulated zero ghost slots and protects hot T2 entries during scans.
    ArcBlockCache<4U> arc { };
    BlockBuffer blk { };
    blk.bytes[0] = 0x11U;
    ASSERT_EQ(putCleanBlock(arc, 0ULL, 1ULL, blk), CacheStatus::Ok);
    EXPECT_FALSE(arc.entries[0].frequent); // Zero ghost slots must not promote blockIdx 0.
    ASSERT_EQ(putCleanBlock(arc, 1ULL, 1ULL, blk), CacheStatus::Ok);
    ASSERT_EQ(putCleanBlock(arc, 2ULL, 1ULL, blk), CacheStatus::Ok);
    ASSERT_EQ(putCleanBlock(arc, 3ULL, 1ULL, blk), CacheStatus::Ok);
    BlockBuffer out { };
    EXPECT_EQ(getCachedBlock(arc, 0ULL, out), CacheStatus::Hit); // Promote 0 to T2.
    EXPECT_EQ(getCachedBlock(arc, 1ULL, out), CacheStatus::Hit); // Promote 1 to T2.
    arc.targetRecent = 1U;
    for (uint64_t scan = 10ULL; scan < 18ULL; ++scan) {
        ASSERT_EQ(putCleanBlock(arc, scan, 1ULL, blk), CacheStatus::Ok);
    }
    EXPECT_EQ(getCachedBlock(arc, 0ULL, out), CacheStatus::Hit);
    EXPECT_EQ(getCachedBlock(arc, 1ULL, out), CacheStatus::Hit);

    // 2. ExtentAllocator blocks premature retireGeneration and coalesces 500 churn cycles back to entryCount == 0.
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 5ULL), AllocStatus::Ok);
    ExtentRange rA { };
    ASSERT_EQ(allocateExtent(alloc, 2ULL, rA), AllocStatus::Ok);
    EXPECT_EQ(releaseExtent(alloc, rA, 5ULL), AllocStatus::InvalidArgs);
    ASSERT_EQ(releaseExtent(alloc, rA, 6ULL), AllocStatus::Ok);
    uint64_t freed = 0ULL;
    ASSERT_EQ(drainQuarantine(alloc, 6ULL, freed), AllocStatus::Ok);
    EXPECT_EQ(freed, 2ULL);
    EXPECT_EQ(alloc.entryCount, 0U);
    for (uint64_t iter = 0ULL; iter < 500ULL; ++iter) {
        ExtentRange a { };
        ExtentRange b { };
        ASSERT_EQ(allocateExtent(alloc, 1ULL, a), AllocStatus::Ok);
        ASSERT_EQ(allocateExtent(alloc, 1ULL, b), AllocStatus::Ok);
        const uint64_t gen = 7ULL + iter;
        ASSERT_EQ(releaseExtent(alloc, a, gen), AllocStatus::Ok);
        ASSERT_EQ(releaseExtent(alloc, b, gen), AllocStatus::Ok);
        ASSERT_EQ(drainQuarantine(alloc, gen, freed), AllocStatus::Ok);
    }
    EXPECT_EQ(alloc.entryCount, 0U);

    // 3. TransactionBatch decrements refCount > 1 on abort and rejects duplicate/missing retires atomically.
    TransactionBatch batch { };
    ASSERT_EQ(beginBatch(batch, 1000ULL, 0ULL), BatchStatus::Ok);
    ExtentRange staged { };
    ASSERT_EQ(allocateStaged(batch, alloc, 1ULL, staged), BatchStatus::Ok);
    ASSERT_EQ(incrementExtentRef(alloc, staged), AllocStatus::Ok);
    ASSERT_EQ(abortBatch(batch, alloc), BatchStatus::Ok);
    EXPECT_EQ(alloc.entries[0].refCount, 1ULL);
    EXPECT_TRUE(alloc.entries[0].active);

    ASSERT_EQ(beginBatch(batch, 1000ULL, 0ULL), BatchStatus::Ok);
    ASSERT_EQ(stageRetire(batch, staged), BatchStatus::Ok);
    ASSERT_EQ(stageRetire(batch, staged), BatchStatus::Ok); // Exceeds refCount == 1!
    uint64_t newRoot = 0ULL;
    EXPECT_EQ(commitBatch(batch, alloc, newRoot), BatchStatus::NotFound);
    EXPECT_FALSE(alloc.entries[0].quarantined);
    ASSERT_EQ(abortBatch(batch, alloc), BatchStatus::Ok);
    ASSERT_EQ(releaseExtent(alloc, staged, 1001ULL), AllocStatus::Ok);
    ASSERT_EQ(drainQuarantine(alloc, 1001ULL, freed), AllocStatus::Ok);

    // 4. Device+ARC-backed ShadowBTree scales past 128 blocks, merges/collapses on delete, and empties cleanly.
    struct RamDisk {
        std::vector<BlockBuffer> blocks;
        bool readBlock(uint64_t idx, BlockBuffer& dst) const noexcept
        {
            if (idx >= blocks.size()) {
                return false;
            }
            dst = blocks[idx];
            return true;
        }
        bool writeBlock(uint64_t idx, const BlockBuffer& src) noexcept
        {
            if (idx >= blocks.size()) {
                return false;
            }
            blocks[idx] = src;
            return true;
        }
    };
    auto ram = std::make_unique<RamDisk>();
    ram->blocks.resize(8192U);
    auto cache        = std::make_unique<ArcBlockCache<kMaxCacheBlocks>>();
    auto store        = std::make_unique<ShadowBlockStore>();
    store->deviceCtx  = ram.get();
    store->deviceRead = [](void* c, uint64_t idx, BlockBuffer& dst) noexcept -> bool {
        return static_cast<RamDisk*>(c)->readBlock(idx, dst);
    };
    store->deviceWrite = [](void* c, uint64_t idx, const BlockBuffer& src) noexcept -> bool {
        return static_cast<RamDisk*>(c)->writeBlock(idx, src);
    };
    store->cache = cache.get();
    ExtentAllocator bigAlloc { };
    ASSERT_EQ(initExtentAllocator(bigAlloc, 8192ULL, 0ULL), AllocStatus::Ok);
    ShadowMutationContext ctx { store.get(), &bigAlloc, 0ULL, 1ULL, nullptr, true };
    ShadowTreeRoot root { 1ULL, 0ULL, 0ULL, kBTreeLeafLevel, { } };
    for (uint64_t k = 1ULL; k <= 200ULL; ++k) {
        ShadowTreeRoot next { };
        ctx.committedGeneration = k - 1ULL;
        ctx.nextGeneration      = k;
        ASSERT_EQ(insertShadow(ctx, root, makeEntry(1ULL, k, 5000ULL + k, k), next), TreeStatus::Ok);
        root = next;
        ASSERT_EQ(drainQuarantine(bigAlloc, k, freed), AllocStatus::Ok);
    }
    EXPECT_GE(root.level, 1U);
    for (uint64_t k = 1ULL; k <= 200ULL; ++k) {
        ShadowTreeRoot next { };
        ctx.committedGeneration = 200ULL + k - 1ULL;
        ctx.nextGeneration      = 200ULL + k;
        ASSERT_EQ(removeShadow(ctx, root, { 1ULL, k }, next), TreeStatus::Ok);
        root = next;
        ASSERT_EQ(drainQuarantine(bigAlloc, 200ULL + k, freed), AllocStatus::Ok);
    }
    EXPECT_EQ(root.blockIdx, 0ULL);
    EXPECT_EQ(root.level, 0U);

    // 5. SubvolumeRootTree backed by ShadowBTree supports > 62 subvolumes and read-only guards.
    SubvolumeRootTree subTree { };
    ctx.committedGeneration = 400ULL;
    ctx.nextGeneration      = 401ULL;
    subTree.shadowCtx       = &ctx;
    for (uint64_t sid = 1ULL; sid <= 100ULL; ++sid) {
        SubvolumeRootEntry e { SubvolumeId { sid }, 6000ULL + sid, 1ULL, { }, (sid == 50ULL), true };
        ASSERT_EQ(upsertRoot(subTree, e), SubvolumeStatus::Ok);
    }
    EXPECT_EQ(subTree.count, 100U);
    SubvolumeRootEntry found { };
    ASSERT_EQ(findRoot(subTree, SubvolumeId { 77ULL }, found), SubvolumeStatus::Ok);
    EXPECT_EQ(found.rootBlockIdx, 6077ULL);
    EXPECT_EQ(removeRoot(subTree, SubvolumeId { 50ULL }), SubvolumeStatus::ReadOnlyViolation);
    ASSERT_EQ(removeRoot(subTree, SubvolumeId { 77ULL }), SubvolumeStatus::Ok);
    EXPECT_EQ(findRoot(subTree, SubvolumeId { 77ULL }, found), SubvolumeStatus::NotFound);
    EXPECT_EQ(subTree.count, 99U);

    // 6. Exercise TransactionBatch-backed ShadowBTree, right-leaf borrow/merge, and write-failure rollback.
    TransactionBatch treeBatch { };
    ASSERT_EQ(beginBatch(treeBatch, 401ULL, subTree.btreeRoot.blockIdx), BatchStatus::Ok);
    ctx.committedGeneration = 401ULL;
    ctx.nextGeneration      = 402ULL;
    ctx.batch               = &treeBatch;
    ShadowTreeRoot bRoot { };
    ASSERT_EQ(insertShadow(ctx, subTree.btreeRoot, makeEntry(2ULL, 999ULL, 7000ULL, 402ULL), bRoot), TreeStatus::Ok);
    uint64_t committedTreeRoot = 0ULL;
    ASSERT_EQ(commitBatch(treeBatch, bigAlloc, committedTreeRoot), BatchStatus::Ok);
    ASSERT_EQ(drainQuarantine(bigAlloc, 402ULL, freed), AllocStatus::Ok);
    ctx.batch = nullptr;

    ShadowTreeRoot bmRoot { 3ULL, 0ULL, 0ULL, kBTreeLeafLevel, { } };
    ctx.committedGeneration = 402ULL;
    ctx.nextGeneration      = 403ULL;
    for (uint64_t k = 1ULL; k <= 64ULL; ++k) {
        ShadowTreeRoot next { };
        ASSERT_EQ(insertShadow(ctx, bmRoot, makeEntry(3ULL, k, 8000ULL + k, 403ULL), next), TreeStatus::Ok);
        bmRoot = next;
    }
    ctx.committedGeneration = 403ULL;
    ctx.nextGeneration      = 404ULL;
    ShadowTreeRoot afterRightDel { };
    ASSERT_EQ(removeShadow(ctx, bmRoot, { 3ULL, 64ULL }, afterRightDel), TreeStatus::Ok);
    ASSERT_EQ(removeShadow(ctx, afterRightDel, { 3ULL, 63ULL }, afterRightDel), TreeStatus::Ok);
    ASSERT_EQ(removeShadow(ctx, afterRightDel, { 3ULL, 62ULL }, afterRightDel), TreeStatus::Ok);
    EXPECT_EQ(afterRightDel.level, 0U);

    // Build a 2-leaf level-1 tree and delete from left leaf (right sibling borrow) then fail writes to exercise
    // rollback.
    struct FailDisk {
        std::vector<BlockBuffer> blocks;
        int failAfter { 100 };
        int writes { 0 };
        bool readBlock(uint64_t idx, BlockBuffer& dst) const noexcept
        {
            if (idx >= blocks.size()) {
                return false;
            }
            dst = blocks[idx];
            return true;
        }
        bool writeBlock(uint64_t idx, const BlockBuffer& src) noexcept
        {
            if ((idx >= blocks.size()) || (writes >= failAfter)) {
                return false;
            }
            ++writes;
            blocks[idx] = src;
            return true;
        }
    };
    auto failRam = std::make_unique<FailDisk>();
    failRam->blocks.resize(512U);
    auto failStore        = std::make_unique<ShadowBlockStore>();
    failStore->deviceCtx  = failRam.get();
    failStore->deviceRead = [](void* c, uint64_t idx, BlockBuffer& dst) noexcept -> bool {
        return static_cast<FailDisk*>(c)->readBlock(idx, dst);
    };
    failStore->deviceWrite = [](void* c, uint64_t idx, const BlockBuffer& src) noexcept -> bool {
        return static_cast<FailDisk*>(c)->writeBlock(idx, src);
    };
    ExtentAllocator failAlloc { };
    ASSERT_EQ(initExtentAllocator(failAlloc, 512ULL, 0ULL), AllocStatus::Ok);
    ShadowMutationContext fctx { failStore.get(), &failAlloc, 0ULL, 1ULL, nullptr, false };
    ShadowTreeRoot fRoot { 4ULL, 0ULL, 0ULL, kBTreeLeafLevel, { } };
    failRam->failAfter = 0;
    EXPECT_EQ(insertShadow(fctx, fRoot, makeEntry(4ULL, 1ULL, 50ULL, 1ULL), fRoot), TreeStatus::OutOfSpace);
    failRam->failAfter = 10000;
    for (uint64_t k = 1ULL; k <= 64ULL; ++k) {
        ShadowTreeRoot fn { };
        ASSERT_EQ(insertShadow(fctx, fRoot, makeEntry(4ULL, k, 50ULL + k, 1ULL), fn), TreeStatus::Ok);
        fRoot = fn;
    }
    fctx.committedGeneration = 1ULL;
    fctx.nextGeneration      = 2ULL;
    // Fail mid-path on insertShadow (after writing leaf, before writing parent).
    failRam->writes    = 0;
    failRam->failAfter = 1;
    ShadowTreeRoot fTmp { };
    EXPECT_EQ(insertShadow(fctx, fRoot, makeEntry(4ULL, 100ULL, 999ULL, 2ULL), fTmp), TreeStatus::OutOfSpace);
    // Fail mid-path on removeShadow (after writing leaf, before writing parent).
    failRam->writes    = 0;
    failRam->failAfter = 1;
    EXPECT_EQ(removeShadow(fctx, fRoot, { 4ULL, 2ULL }, fTmp), TreeStatus::OutOfSpace);
    // Succeed right-sibling borrow then trigger RAM rollback.
    failRam->failAfter = 10000;
    ASSERT_EQ(removeShadow(fctx, fRoot, { 4ULL, 2ULL }, fTmp), TreeStatus::Ok);
    BTreeChildPtr fVal { };
    EXPECT_EQ(lookup(*failStore, fTmp, { 4ULL, 2ULL }, fVal), TreeStatus::NotFound);
    EXPECT_EQ(lookup(*failStore, fTmp, { 4ULL, 64ULL }, fVal), TreeStatus::Ok);
    // Also exercise RAM-mode writeShadowTreeNode OutOfSpace path.
    auto ramFull   = std::make_unique<ShadowBlockStore>();
    ramFull->count = ironduke::cow::kMaxShadowStoreBlocks;
    ShadowMutationContext fullCtx { ramFull.get(), &failAlloc, 1ULL, 2ULL, nullptr, false };
    BTreeNode fullNode { };
    BTreeChildPtr fullPtr { };
    EXPECT_EQ(writeShadowTreeNode(fullCtx, fullNode, fullPtr), TreeStatus::OutOfSpace);
}

TEST(Phase004Unit, ExtentAllocatorSubRangeSplitAndMultiEntryRelease)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 128ULL, 0ULL), AllocStatus::Ok);
    const uint64_t baselineFree = freeBlockCount(alloc);
    ExtentRange ext { };
    ASSERT_EQ(allocateExtent(alloc, 6ULL, ext), AllocStatus::Ok); // [18, 24)
    ASSERT_EQ(incrementExtentRef(alloc, { ext.startBlock + 2ULL, 2ULL }), AllocStatus::Ok); // [20, 22) ref=2
    // Middle split leaves [18, 20) ref=1, [22, 24) ref=1, [20, 22) ref=2.
    EXPECT_EQ(releaseExtent(alloc, { ext.startBlock + 2ULL, 2ULL }, 1ULL), AllocStatus::Ok); // [20, 22) ref=1
    EXPECT_EQ(releaseExtent(alloc, ext, 1ULL), AllocStatus::Ok); // Multi-entry release across all 3 slices
    uint64_t freed = 0ULL;
    ASSERT_EQ(drainQuarantine(alloc, 1ULL, freed), AllocStatus::Ok);
    EXPECT_EQ(freed, 6ULL);
    EXPECT_EQ(freeBlockCount(alloc), baselineFree);
    EXPECT_EQ(alloc.entryCount, 0U);

    // TableFull when splitting a middle slice would exceed kMaxTrackedExtents.
    ExtentAllocator fullAlloc { };
    ASSERT_EQ(initExtentAllocator(fullAlloc, 512ULL, 0ULL), AllocStatus::Ok);
    ExtentRange big { };
    ASSERT_EQ(allocateExtent(fullAlloc, 4ULL, big), AllocStatus::Ok);
    while (fullAlloc.entryCount < ironduke::cow::kMaxTrackedExtents) {
        ExtentRange tmp { };
        ASSERT_EQ(allocateExtent(fullAlloc, 1ULL, tmp), AllocStatus::Ok);
    }
    EXPECT_EQ(releaseExtent(fullAlloc, { big.startBlock + 1ULL, 1ULL }, 1ULL), AllocStatus::TableFull);
    EXPECT_EQ(incrementExtentRef(fullAlloc, { big.startBlock + 1ULL, 1ULL }), AllocStatus::TableFull);
}

TEST(Phase004Fault, AbortBatchReclaimsTrackedSlotsWithoutTableFullLeak)
{
    auto alloc = std::make_unique<ExtentAllocator>();
    ASSERT_EQ(initExtentAllocator(*alloc, 100000ULL, 1ULL), AllocStatus::Ok);
    TransactionBatch batch { };
    ExtentRange r1 { };
    ExtentRange r2 { };
    for (uint64_t k = 2ULL; k < 300ULL; ++k) {
        ASSERT_EQ(beginBatch(batch, 1ULL, 0ULL), BatchStatus::Ok);
        ASSERT_EQ(allocateStaged(batch, *alloc, k, r1), BatchStatus::Ok);
        ASSERT_EQ(allocateStaged(batch, *alloc, 1ULL, r2), BatchStatus::Ok);
        ASSERT_EQ(abortBatch(batch, *alloc), BatchStatus::Ok);
        EXPECT_EQ(alloc->entryCount, 0U);
    }
}

TEST(Phase004Fault, ShadowBTreeBatchAbortCleansRamStoreAndArcCache)
{
    auto store = std::make_unique<ShadowBlockStore>();
    auto alloc = std::make_unique<ExtentAllocator>();
    ASSERT_EQ(initExtentAllocator(*alloc, 64ULL, 1ULL), AllocStatus::Ok);
    TransactionBatch batch { };
    ASSERT_EQ(beginBatch(batch, 1ULL, 0ULL), BatchStatus::Ok);
    ShadowMutationContext ctx { store.get(), alloc.get(), 1ULL, 2ULL, &batch, false };
    ShadowTreeRoot root0 { 1ULL, 0ULL, 1ULL, 0U, { } };
    ShadowTreeRoot root1 { };
    ASSERT_EQ(insertShadow(ctx, root0, { { 1ULL, 1ULL }, { 18ULL, 2ULL, { } } }, root1), TreeStatus::Ok);
    ASSERT_EQ(abortBatch(batch, *alloc), BatchStatus::Ok);
    EXPECT_EQ(store->count, 0U);

    ShadowMutationContext cleanCtx { store.get(), alloc.get(), 1ULL, 2ULL, nullptr, false };
    ShadowTreeRoot root2 { };
    EXPECT_EQ(insertShadow(cleanCtx, root0, { { 1ULL, 2ULL }, { 18ULL, 2ULL, { } } }, root2), TreeStatus::Ok);
    EXPECT_EQ(store->count, 1U);

    ArcBlockCache<4U> cache { };
    BlockBuffer blk { };
    blk.bytes[0] = 0x5AU;
    ASSERT_EQ(pinDirty(cache, 18ULL, 2ULL, blk), CacheStatus::Ok);
    EXPECT_EQ(cache.pinnedCount, 1U);
    EXPECT_TRUE(invalidateUncommittedBlock(cache, 18ULL));
    EXPECT_EQ(cache.pinnedCount, 0U);
    EXPECT_EQ(cache.validCount, 0U);
}

} // namespace
