#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/FileStreamIo.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/posix/ReflinkCloner.hpp"

#include <gtest/gtest.h>
#include <memory>
#include <stdint.h>
#include <vector>

namespace {

using ironduke::cow::allocateExtent;
using ironduke::cow::AllocStatus;
using ironduke::cow::drainQuarantine;
using ironduke::cow::ExtentAllocator;
using ironduke::cow::ExtentRange;
using ironduke::cow::initExtentAllocator;
using ironduke::posix::bindBlockExtent;
using ironduke::posix::cloneFileExtents;
using ironduke::posix::ExtentMapStatus;
using ironduke::posix::FileExtentMap;
using ironduke::posix::FileStreamContext;
using ironduke::posix::InodeId;
using ironduke::posix::InodeRecord;
using ironduke::posix::IoResult;
using ironduke::posix::kMaxFileExtents;
using ironduke::posix::kMaxStreamDataBlocks;
using ironduke::posix::NanoTimestamp;
using ironduke::posix::PosixNodeKind;
using ironduke::posix::preadStream;
using ironduke::posix::pwriteStream;
using ironduke::posix::ReflinkStatus;
using ironduke::posix::storeInlinePayload;
using ironduke::posix::StreamDataPool;
using ironduke::posix::StreamStatus;
using ironduke::posix::truncateStream;

struct StreamStateSnapshot {
    InodeRecord inode { };
    FileExtentMap map { };
    ExtentAllocator alloc { };
    size_t poolCount { 0U };
    bool occupied[kMaxStreamDataBlocks] { };
    uint64_t blockIndices[kMaxStreamDataBlocks] { };
    std::vector<ironduke::disk::BlockBuffer> activeBlocks;

    void capture(const InodeRecord& in, const FileExtentMap& mp, const ExtentAllocator& al, const StreamDataPool& pl)
    {
        inode     = in;
        map       = mp;
        alloc     = al;
        poolCount = pl.count;
        activeBlocks.assign(kMaxStreamDataBlocks, ironduke::disk::BlockBuffer { });
        for (size_t i = 0U; i < kMaxStreamDataBlocks; ++i) {
            occupied[i]     = pl.occupied[i];
            blockIndices[i] = pl.blockIndices[i];
            if (pl.occupied[i]) {
                activeBlocks[i] = pl.blocks[i];
            }
        }
    }

    void assertEqual(
        const InodeRecord& in, const FileExtentMap& mp, const ExtentAllocator& al, const StreamDataPool& pl) const
    {
        EXPECT_EQ(in.id.value, inode.id.value);
        EXPECT_EQ(in.generation, inode.generation);
        EXPECT_EQ(in.byteLength, inode.byteLength);
        EXPECT_EQ(in.hasInlineData, inode.hasInlineData);
        EXPECT_EQ(in.inlineLength, inode.inlineLength);
        EXPECT_EQ(in.modifyTime.seconds, inode.modifyTime.seconds);
        EXPECT_EQ(in.changeTime.seconds, inode.changeTime.seconds);
        EXPECT_EQ(mp.isInline, map.isInline);
        EXPECT_EQ(mp.byteLength, map.byteLength);
        EXPECT_EQ(mp.extentCount, map.extentCount);
        for (size_t i = 0U; i < ironduke::posix::kMaxInlineBytes; ++i) {
            EXPECT_EQ(mp.inlineData[i], map.inlineData[i]);
            EXPECT_EQ(in.inlineBytes[i], inode.inlineBytes[i]);
        }
        for (size_t i = 0U; i < kMaxFileExtents; ++i) {
            EXPECT_EQ(mp.extents[i].active, map.extents[i].active);
            EXPECT_EQ(mp.extents[i].logicalBlockOffset, map.extents[i].logicalBlockOffset);
            EXPECT_EQ(mp.extents[i].physical.startBlock, map.extents[i].physical.startBlock);
            EXPECT_EQ(mp.extents[i].physical.blockCount, map.extents[i].physical.blockCount);
            EXPECT_EQ(mp.extents[i].shared, map.extents[i].shared);
        }
        EXPECT_EQ(al.allocStart, alloc.allocStart);
        EXPECT_EQ(al.allocEnd, alloc.allocEnd);
        EXPECT_EQ(al.nextFreeBlock, alloc.nextFreeBlock);
        EXPECT_EQ(al.committedGeneration, alloc.committedGeneration);
        EXPECT_EQ(al.entryCount, alloc.entryCount);
        for (size_t i = 0U; i < al.entryCount; ++i) {
            EXPECT_EQ(al.entries[i].range.startBlock, alloc.entries[i].range.startBlock);
            EXPECT_EQ(al.entries[i].range.blockCount, alloc.entries[i].range.blockCount);
            EXPECT_EQ(al.entries[i].refCount, alloc.entries[i].refCount);
            EXPECT_EQ(al.entries[i].retireGeneration, alloc.entries[i].retireGeneration);
            EXPECT_EQ(al.entries[i].active, alloc.entries[i].active);
            EXPECT_EQ(al.entries[i].quarantined, alloc.entries[i].quarantined);
        }
        EXPECT_EQ(pl.count, poolCount);
        for (size_t i = 0U; i < kMaxStreamDataBlocks; ++i) {
            EXPECT_EQ(pl.occupied[i], occupied[i]);
            EXPECT_EQ(pl.blockIndices[i], blockIndices[i]);
            if (pl.occupied[i]) {
                for (size_t b = 0U; b < static_cast<size_t>(ironduke::disk::kBlockBytes); ++b) {
                    EXPECT_EQ(pl.blocks[i].bytes[b], activeBlocks[i].bytes[b]);
                }
            }
        }
    }
};

InodeRecord makeRegular(uint64_t id)
{
    InodeRecord inode { };
    inode.id            = InodeId { id };
    inode.subvolumeId   = 1ULL;
    inode.kind          = PosixNodeKind::Regular;
    inode.mode          = 0644U;
    inode.generation    = 1ULL;
    inode.hasInlineData = true;
    return inode;
}

TEST(StreamRollbackAtomicity, MultiBlockOverwriteFirstIntermediateFinalFailureAndRetry)
{
    const NanoTimestamp t1 { 100LL, 0U, 0U };
    const NanoTimestamp t2 { 200LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    for (size_t failAt = 0U; failAt < 3U; ++failAt) {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 128ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegular(100ULL + failAt);
        FileExtentMap map { };
        std::vector<uint8_t> initData(static_cast<size_t>(3ULL * blkSz), 0x33U);
        ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, initData.data(), initData.size(), t1).status, StreamStatus::Ok);
        ASSERT_EQ(map.extentCount, 3U);
        // Corrupt the first (0), intermediate (1), or final (2) live extent to fail releaseExtent.
        alloc.entries[failAt].active           = false;
        alloc.entries[failAt].quarantined      = true;
        alloc.entries[failAt].refCount         = 0ULL;
        alloc.entries[failAt].retireGeneration = 2ULL;
        ctx.nextGeneration                     = 3ULL;
        StreamStateSnapshot snap { };
        snap.capture(inode, map, alloc, *pool);
        std::vector<uint8_t> patch(static_cast<size_t>(3ULL * blkSz), 0xAAU);
        const IoResult res = pwriteStream(ctx, inode, map, 0ULL, patch.data(), patch.size(), t2);
        EXPECT_EQ(res.status, StreamStatus::CorruptExtent);
        snap.assertEqual(inode, map, alloc, *pool);
        // Restore entry and confirm retry succeeds with full payload.
        alloc.entries[failAt].active           = true;
        alloc.entries[failAt].quarantined      = false;
        alloc.entries[failAt].refCount         = 1ULL;
        alloc.entries[failAt].retireGeneration = 0ULL;
        const IoResult retry                   = pwriteStream(ctx, inode, map, 0ULL, patch.data(), patch.size(), t2);
        ASSERT_EQ(retry.status, StreamStatus::Ok);
        std::vector<uint8_t> got(static_cast<size_t>(3ULL * blkSz), 0x00U);
        ASSERT_EQ(preadStream(*pool, inode, map, 0ULL, got.data(), got.size(), t2).status, StreamStatus::Ok);
        EXPECT_EQ(got, patch);
    }
}

TEST(StreamRollbackAtomicity, IntermediateAllocationAndInlinePromotionRollback)
{
    const NanoTimestamp t1 { 100LL, 0U, 0U };
    const NanoTimestamp t2 { 200LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    // 1. Multi-block extension fails on intermediate block allocation when allocator only has 2 blocks left.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 22ULL, 1ULL), AllocStatus::Ok); // 2 usable blocks.
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegular(200ULL);
        FileExtentMap map { };
        const uint8_t tiny[4] = { 'A', 'B', 'C', 'D' };
        ASSERT_EQ(storeInlinePayload(inode, map, tiny, 4U), ExtentMapStatus::Ok);
        StreamStateSnapshot snap { };
        snap.capture(inode, map, alloc, *pool);
        // Writing 2 blocks at block 1 requires 1 promo block + 2 data blocks = 3 > 2 -> fails mid-write.
        std::vector<uint8_t> twoBlks(static_cast<size_t>(2ULL * blkSz), 0xEEU);
        EXPECT_EQ(
            pwriteStream(ctx, inode, map, blkSz, twoBlks.data(), twoBlks.size(), t1).status, StreamStatus::OutOfSpace);
        snap.assertEqual(inode, map, alloc, *pool);
    }
    // 2. Partial-block truncation where tail CoW succeeds and 1st/2nd/final dropped release fails.
    for (size_t failDrop = 1U; failDrop <= 3U; ++failDrop) {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 128ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegular(210ULL + failDrop);
        FileExtentMap map { };
        std::vector<uint8_t> initData(static_cast<size_t>(4ULL * blkSz), 0x77U);
        ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, initData.data(), initData.size(), t1).status, StreamStatus::Ok);
        alloc.entries[failDrop].active           = false;
        alloc.entries[failDrop].quarantined      = true;
        alloc.entries[failDrop].refCount         = 0ULL;
        alloc.entries[failDrop].retireGeneration = 2ULL;
        ctx.nextGeneration                       = 3ULL;
        StreamStateSnapshot snap { };
        snap.capture(inode, map, alloc, *pool);
        EXPECT_EQ(truncateStream(ctx, inode, map, 128ULL, t2).status, StreamStatus::CorruptExtent);
        snap.assertEqual(inode, map, alloc, *pool);
    }
}

TEST(StreamRollbackAtomicity, ReflinkSharedExtentRollbackPreservesPeerAndRetries)
{
    const NanoTimestamp t1 { 100LL, 0U, 0U };
    const NanoTimestamp t2 { 200LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    auto pool            = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 512ULL, 1ULL), AllocStatus::Ok);
    FileStreamContext ctx { pool.get(), &alloc, 2ULL };
    InodeRecord src = makeRegular(301ULL);
    InodeRecord dst = makeRegular(302ULL);
    FileExtentMap srcMap { };
    FileExtentMap dstMap { };
    std::vector<uint8_t> data(static_cast<size_t>(2ULL * blkSz), 0x55U);
    ASSERT_EQ(pwriteStream(ctx, src, srcMap, 0ULL, data.data(), data.size(), t1).status, StreamStatus::Ok);
    ASSERT_EQ(cloneFileExtents(alloc, src, srcMap, dst, dstMap).status, ReflinkStatus::Ok);
    EXPECT_EQ(alloc.entries[0].refCount, 2ULL);
    EXPECT_EQ(alloc.entries[1].refCount, 2ULL);
    // Leave 1 free slot so first block allocates and second shared block fails mid-write.
    while (alloc.entryCount < (ironduke::cow::kMaxTrackedExtents - 1U)) {
        ExtentRange filler { };
        ASSERT_EQ(allocateExtent(alloc, 1ULL, filler), AllocStatus::Ok);
    }
    ctx.nextGeneration = 3ULL;
    StreamStateSnapshot snap { };
    snap.capture(src, srcMap, alloc, *pool);
    std::vector<uint8_t> patch(static_cast<size_t>(2ULL * blkSz), 0x99U);
    EXPECT_EQ(pwriteStream(ctx, src, srcMap, 0ULL, patch.data(), patch.size(), t2).status, StreamStatus::OutOfSpace);
    snap.assertEqual(src, srcMap, alloc, *pool);
    // Peer file remains completely readable with original bytes.
    std::vector<uint8_t> peerGot(static_cast<size_t>(2ULL * blkSz), 0x00U);
    ASSERT_EQ(preadStream(*pool, dst, dstMap, 0ULL, peerGot.data(), peerGot.size(), t2).status, StreamStatus::Ok);
    EXPECT_EQ(peerGot, data);
    // Also verify clean drain on fresh allocator.
    uint64_t freed = 0ULL;
    ASSERT_EQ(drainQuarantine(alloc, 3ULL, freed), AllocStatus::Ok);
    EXPECT_EQ(alloc.entries[0].refCount, 2ULL);
}

TEST(StreamRollbackAtomicity, IntermediateBindFailureRollsBackStagedPoolSlots)
{
    const NanoTimestamp t1 { 100LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    auto pool            = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 1ULL), AllocStatus::Ok);
    InodeRecord inode   = makeRegular(400ULL);
    inode.hasInlineData = false;
    inode.byteLength    = 128ULL * blkSz;
    FileExtentMap map { };
    map.isInline   = false;
    map.byteLength = 128ULL * blkSz;
    for (size_t i = 0U; i < kMaxFileExtents - 1U; ++i) {
        const uint64_t phys   = 100ULL + i;
        pool->occupied[i]     = true;
        pool->blockIndices[i] = phys;
        ++pool->count;
        ASSERT_EQ(bindBlockExtent(map, i * 2ULL, { phys, 1ULL }, false), ExtentMapStatus::Ok);
    }
    FileStreamContext ctx { pool.get(), &alloc, 2ULL };
    StreamStateSnapshot snap { };
    snap.capture(inode, map, alloc, *pool);
    // Writing 2 sparse holes at logical blocks 1 and 3 succeeds on first bind (fills slot 64) then fails on second.
    std::vector<uint8_t> span(static_cast<size_t>(3ULL * blkSz), 0x66U);
    EXPECT_EQ(pwriteStream(ctx, inode, map, blkSz, span.data(), span.size(), t1).status, StreamStatus::OutOfSpace);
    snap.assertEqual(inode, map, alloc, *pool);
}

} // namespace
