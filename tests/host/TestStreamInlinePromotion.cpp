#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/FileStreamIo.hpp"
#include "ironduke/posix/InodeRecord.hpp"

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
using ironduke::cow::releaseExtent;
using ironduke::posix::ExtentMapStatus;
using ironduke::posix::FileExtentMap;
using ironduke::posix::FileStreamContext;
using ironduke::posix::InodeId;
using ironduke::posix::InodeRecord;
using ironduke::posix::kMaxFileExtents;
using ironduke::posix::kMaxStreamDataBlocks;
using ironduke::posix::NanoTimestamp;
using ironduke::posix::PosixNodeKind;
using ironduke::posix::preadStream;
using ironduke::posix::pwriteStream;
using ironduke::posix::storeInlinePayload;
using ironduke::posix::StreamDataPool;
using ironduke::posix::StreamStatus;
using ironduke::posix::truncateStream;

InodeRecord makeInlineInode(uint64_t id)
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

TEST(StreamInlinePromotion, PoolFullAndAllocatorFullPreserveInlineBytes)
{
    const NanoTimestamp t1 { 100LL, 0U, 0U };
    const uint64_t blkSz     = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    const uint8_t payload[6] = { 'I', 'R', 'O', 'N', 'D', 'K' };
    // 1. Pool exhausted -> truncateStream and pwriteStream return OutOfSpace with inline bytes preserved.
    {
        auto pool = std::make_unique<StreamDataPool>();
        for (size_t i = 0U; i < kMaxStreamDataBlocks; ++i) {
            pool->occupied[i]     = true;
            pool->blockIndices[i] = 50000ULL + i;
            ++pool->count;
        }
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 128ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeInlineInode(1ULL);
        FileExtentMap map { };
        ASSERT_EQ(storeInlinePayload(inode, map, payload, sizeof(payload)), ExtentMapStatus::Ok);
        EXPECT_EQ(truncateStream(ctx, inode, map, blkSz, t1).status, StreamStatus::OutOfSpace);
        EXPECT_TRUE(map.isInline);
        EXPECT_EQ(inode.byteLength, sizeof(payload));
        EXPECT_EQ(alloc.entryCount, 0U);
        const uint8_t oneByte[1] = { 0xEEU };
        EXPECT_EQ(pwriteStream(ctx, inode, map, blkSz, oneByte, 1U, t1).status, StreamStatus::OutOfSpace);
        EXPECT_TRUE(map.isInline);
        for (size_t i = 0U; i < sizeof(payload); ++i) {
            EXPECT_EQ(map.inlineData[i], payload[i]);
            EXPECT_EQ(inode.inlineBytes[i], payload[i]);
        }
    }
    // 2. Allocator table exhausted -> OutOfSpace with zero entry leak.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 512ULL, 1ULL), AllocStatus::Ok);
        while (alloc.entryCount < ironduke::cow::kMaxTrackedExtents) {
            ExtentRange filler { };
            ASSERT_EQ(allocateExtent(alloc, 1ULL, filler), AllocStatus::Ok);
        }
        AllocStatus lastAlloc = AllocStatus::Ok;
        FileStreamContext ctx { pool.get(), &alloc, 2ULL, &lastAlloc };
        InodeRecord inode = makeInlineInode(2ULL);
        FileExtentMap map { };
        ASSERT_EQ(storeInlinePayload(inode, map, payload, sizeof(payload)), ExtentMapStatus::Ok);
        const size_t savedEntries = alloc.entryCount;
        EXPECT_EQ(truncateStream(ctx, inode, map, blkSz, t1).status, StreamStatus::OutOfSpace);
        EXPECT_EQ(lastAlloc, AllocStatus::TableFull);
        EXPECT_EQ(alloc.entryCount, savedEntries);
        EXPECT_TRUE(map.isInline);
        EXPECT_EQ(pool->count, 0U);
    }
}

TEST(StreamInlinePromotion, GapSplitRollbackLeaksZeroAllocatorEntries)
{
    const NanoTimestamp t1 { 100LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    auto pool            = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
    // Create a 3-block free hole before a pinned tail extent so allocateExtent(1) triggers a gap split.
    ExtentRange gap { };
    ExtentRange tail { };
    ASSERT_EQ(allocateExtent(alloc, 3ULL, gap), AllocStatus::Ok);
    ASSERT_EQ(allocateExtent(alloc, 1ULL, tail), AllocStatus::Ok);
    ASSERT_EQ(releaseExtent(alloc, gap, 2ULL), AllocStatus::Ok);
    uint64_t freed = 0ULL;
    ASSERT_EQ(drainQuarantine(alloc, 2ULL, freed), AllocStatus::Ok);
    ASSERT_EQ(freed, 3ULL);
    const size_t entriesBefore = alloc.entryCount;
    const uint64_t nextBefore  = alloc.nextFreeBlock;
    // Simulate a full extent map on an inline promotion so bindBlockExtent fails after gap-split allocation.
    InodeRecord inode = makeInlineInode(3ULL);
    FileExtentMap map { };
    const uint8_t payload[4] = { 0x12U, 0x34U, 0x56U, 0x78U };
    ASSERT_EQ(storeInlinePayload(inode, map, payload, sizeof(payload)), ExtentMapStatus::Ok);
    map.extentCount = kMaxFileExtents;
    FileStreamContext ctx { pool.get(), &alloc, 3ULL };
    EXPECT_EQ(truncateStream(ctx, inode, map, blkSz, t1).status, StreamStatus::OutOfSpace);
    EXPECT_EQ(alloc.entryCount, entriesBefore);
    EXPECT_EQ(alloc.nextFreeBlock, nextBefore);
    EXPECT_EQ(pool->count, 0U);
    EXPECT_TRUE(map.isInline);
    for (size_t i = 0U; i < sizeof(payload); ++i) {
        EXPECT_EQ(map.inlineData[i], payload[i]);
    }
}

TEST(StreamInlinePromotion, SuccessfulPromotionPreservesBytesAndZeroFillsTail)
{
    const NanoTimestamp t1 { 100LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    auto pool            = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
    FileStreamContext ctx { pool.get(), &alloc, 2ULL };
    InodeRecord inode = makeInlineInode(4ULL);
    FileExtentMap map { };
    std::vector<uint8_t> inlineBytes(ironduke::posix::kMaxInlineBytes, 0x00U);
    for (size_t i = 0U; i < inlineBytes.size(); ++i) {
        inlineBytes[i] = static_cast<uint8_t>((i + 1U) & 0xFFU);
    }
    ASSERT_EQ(storeInlinePayload(inode, map, inlineBytes.data(), inlineBytes.size()), ExtentMapStatus::Ok);
    ASSERT_EQ(truncateStream(ctx, inode, map, 2ULL * blkSz, t1).status, StreamStatus::Ok);
    EXPECT_FALSE(map.isInline);
    EXPECT_EQ(inode.byteLength, 2ULL * blkSz);
    EXPECT_EQ(pool->count, 1U);
    std::vector<uint8_t> got(static_cast<size_t>(2ULL * blkSz), 0xFFU);
    ASSERT_EQ(preadStream(*pool, inode, map, 0ULL, got.data(), got.size(), t1).status, StreamStatus::Ok);
    for (size_t i = 0U; i < inlineBytes.size(); ++i) {
        EXPECT_EQ(got[i], inlineBytes[i]);
    }
    for (size_t i = inlineBytes.size(); i < got.size(); ++i) {
        EXPECT_EQ(got[i], 0U);
    }
    // Verify inline shrink then grow clears stale tail bytes to zero.
    InodeRecord sInode = makeInlineInode(5ULL);
    FileExtentMap sMap { };
    const uint8_t fourBytes[4] = { 0xAAU, 0xBBU, 0xCCU, 0xDDU };
    ASSERT_EQ(storeInlinePayload(sInode, sMap, fourBytes, 4U), ExtentMapStatus::Ok);
    ASSERT_EQ(truncateStream(ctx, sInode, sMap, 1ULL, t1).status, StreamStatus::Ok);
    EXPECT_EQ(sMap.inlineData[1], 0U);
    EXPECT_EQ(sInode.inlineBytes[1], 0U);
    ASSERT_EQ(truncateStream(ctx, sInode, sMap, 4ULL, t1).status, StreamStatus::Ok);
    uint8_t sGot[4] = { 0xFFU, 0xFFU, 0xFFU, 0xFFU };
    ASSERT_EQ(preadStream(*pool, sInode, sMap, 0ULL, sGot, 4U, t1).status, StreamStatus::Ok);
    EXPECT_EQ(sGot[0], 0xAAU);
    EXPECT_EQ(sGot[1], 0U);
    EXPECT_EQ(sGot[2], 0U);
    EXPECT_EQ(sGot[3], 0U);
}

} // namespace
