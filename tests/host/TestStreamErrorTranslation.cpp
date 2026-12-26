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
using ironduke::cow::ExtentAllocator;
using ironduke::cow::ExtentRange;
using ironduke::cow::initExtentAllocator;
using ironduke::posix::bindBlockExtent;
using ironduke::posix::ExtentMapStatus;
using ironduke::posix::FileExtentMap;
using ironduke::posix::FileStreamContext;
using ironduke::posix::InodeId;
using ironduke::posix::InodeRecord;
using ironduke::posix::IoResult;
using ironduke::posix::kMaxFileExtents;
using ironduke::posix::NanoTimestamp;
using ironduke::posix::PosixNodeKind;
using ironduke::posix::preadStream;
using ironduke::posix::pwriteStream;
using ironduke::posix::StreamDataPool;
using ironduke::posix::StreamStatus;
using ironduke::posix::translateAllocStatus;
using ironduke::posix::truncateStream;

InodeRecord makeRegularInode(uint64_t id)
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

TEST(StreamErrorTranslation, ExhaustiveStatusMapping)
{
    EXPECT_EQ(translateAllocStatus(AllocStatus::Ok, false), StreamStatus::Ok);
    EXPECT_EQ(translateAllocStatus(AllocStatus::Ok, true), StreamStatus::Ok);
    EXPECT_EQ(translateAllocStatus(AllocStatus::OutOfSpace, false), StreamStatus::OutOfSpace);
    EXPECT_EQ(translateAllocStatus(AllocStatus::OutOfSpace, true), StreamStatus::OutOfSpace);
    EXPECT_EQ(translateAllocStatus(AllocStatus::TableFull, false), StreamStatus::OutOfSpace);
    EXPECT_EQ(translateAllocStatus(AllocStatus::TableFull, true), StreamStatus::OutOfSpace);
    EXPECT_EQ(translateAllocStatus(AllocStatus::RefOverflow, false), StreamStatus::OutOfSpace);
    EXPECT_EQ(translateAllocStatus(AllocStatus::RefOverflow, true), StreamStatus::OutOfSpace);
    EXPECT_EQ(translateAllocStatus(AllocStatus::NotFound, false), StreamStatus::InvalidArgs);
    EXPECT_EQ(translateAllocStatus(AllocStatus::NotFound, true), StreamStatus::CorruptExtent);
    EXPECT_EQ(translateAllocStatus(AllocStatus::AlreadyQuarantined, true), StreamStatus::CorruptExtent);
    EXPECT_EQ(translateAllocStatus(AllocStatus::InvalidArgs, false), StreamStatus::InvalidArgs);
    EXPECT_EQ(translateAllocStatus(AllocStatus::InvalidArgs, true), StreamStatus::InvalidArgs);
}

TEST(StreamErrorTranslation, SplitReleaseTableFullReturnsOutOfSpace)
{
    const NanoTimestamp t1 { 100LL, 0U, 0U };
    const NanoTimestamp t2 { 200LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    auto pool            = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 512ULL, 1ULL), AllocStatus::Ok);
    // Allocate a contiguous 4-block extent and place block 1 in the backing pool.
    ExtentRange multi { };
    ASSERT_EQ(allocateExtent(alloc, 4ULL, multi), AllocStatus::Ok);
    // Leave 1 free slot so allocateExtent(1) succeeds and releaseExtent on middle block 1 hits TableFull.
    while (alloc.entryCount < (ironduke::cow::kMaxTrackedExtents - 1U)) {
        ExtentRange filler { };
        ASSERT_EQ(allocateExtent(alloc, 1ULL, filler), AllocStatus::Ok);
    }
    pool->blocks[0].bytes[0] = 0x5AU;
    pool->blockIndices[0]    = multi.startBlock + 1ULL;
    pool->occupied[0]        = true;
    pool->count              = 1U;
    InodeRecord inode        = makeRegularInode(10ULL);
    inode.hasInlineData      = false;
    inode.byteLength         = 4ULL * blkSz;
    FileExtentMap map { };
    map.isInline   = false;
    map.byteLength = 4ULL * blkSz;
    ASSERT_EQ(bindBlockExtent(map, 0ULL, multi, false), ExtentMapStatus::Ok);
    AllocStatus lastAlloc = AllocStatus::Ok;
    FileStreamContext ctx { pool.get(), &alloc, 2ULL, &lastAlloc };
    const size_t savedEntries = alloc.entryCount;
    const uint64_t savedGen   = inode.generation;
    const uint64_t savedLen   = inode.byteLength;
    std::vector<uint8_t> patch(static_cast<size_t>(blkSz), 0xA5U);
    // Overwriting logical block 1 forces a middle split of `multi` (needs 2 extra slots) -> OutOfSpace.
    const IoResult wr = pwriteStream(ctx, inode, map, blkSz, patch.data(), patch.size(), t1);
    EXPECT_EQ(wr.status, StreamStatus::OutOfSpace);
    EXPECT_EQ(lastAlloc, AllocStatus::TableFull);
    EXPECT_EQ(alloc.entryCount, savedEntries);
    EXPECT_EQ(inode.generation, savedGen);
    EXPECT_EQ(inode.byteLength, savedLen);
    // Fill final slot so truncate to 2 blocks also hits TableFull on split release (no tail CoW).
    ExtentRange finalFiller { };
    ASSERT_EQ(allocateExtent(alloc, 1ULL, finalFiller), AllocStatus::Ok);
    const size_t savedFullEntries = alloc.entryCount;
    const IoResult tr             = truncateStream(ctx, inode, map, 2ULL * blkSz, t2);
    EXPECT_EQ(tr.status, StreamStatus::OutOfSpace);
    EXPECT_EQ(lastAlloc, AllocStatus::TableFull);
    EXPECT_EQ(alloc.entryCount, savedFullEntries);
    EXPECT_EQ(inode.generation, savedGen);
    EXPECT_EQ(inode.byteLength, savedLen);
}

TEST(StreamErrorTranslation, MissingDoubleRetireInvalidGenAndSuccess)
{
    const NanoTimestamp t1 { 100LL, 0U, 0U };
    const NanoTimestamp t2 { 200LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    auto pool            = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 128ULL, 1ULL), AllocStatus::Ok);
    AllocStatus lastAlloc = AllocStatus::Ok;
    FileStreamContext ctx { pool.get(), &alloc, 2ULL, &lastAlloc };
    InodeRecord inode = makeRegularInode(20ULL);
    FileExtentMap map { };
    std::vector<uint8_t> blk(static_cast<size_t>(blkSz), 0x42U);
    ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, blk.data(), blk.size(), t1).status, StreamStatus::Ok);
    // Invalid caller generation on overwrite/retire.
    ctx.nextGeneration = 1ULL;
    EXPECT_EQ(pwriteStream(ctx, inode, map, 0ULL, blk.data(), blk.size(), t2).status, StreamStatus::InvalidArgs);
    EXPECT_EQ(truncateStream(ctx, inode, map, 0ULL, t2).status, StreamStatus::InvalidArgs);
    // Double retirement of an already quarantined extent -> CorruptExtent + AlreadyQuarantined.
    ctx.nextGeneration                = 3ULL;
    alloc.entries[0].active           = false;
    alloc.entries[0].quarantined      = true;
    alloc.entries[0].refCount         = 0ULL;
    alloc.entries[0].retireGeneration = 2ULL;
    EXPECT_EQ(truncateStream(ctx, inode, map, 0ULL, t2).status, StreamStatus::CorruptExtent);
    EXPECT_EQ(lastAlloc, AllocStatus::AlreadyQuarantined);
    // Missing live extent -> CorruptExtent + NotFound.
    alloc.entries[0].quarantined = false;
    EXPECT_EQ(truncateStream(ctx, inode, map, 0ULL, t2).status, StreamStatus::CorruptExtent);
    EXPECT_EQ(lastAlloc, AllocStatus::NotFound);
    // Restore active state and confirm normal successful release.
    alloc.entries[0].active   = true;
    alloc.entries[0].refCount = 1ULL;
    EXPECT_EQ(truncateStream(ctx, inode, map, 0ULL, t2).status, StreamStatus::Ok);
    EXPECT_EQ(lastAlloc, AllocStatus::Ok);
    EXPECT_EQ(inode.byteLength, 0ULL);
    uint8_t byte = 0U;
    EXPECT_EQ(preadStream(*pool, inode, map, 0ULL, &byte, 1U, t2).bytesTransferred, 0U);
}

TEST(StreamErrorTranslation, AllocationTableFullReturnsOutOfSpace)
{
    const NanoTimestamp t1 { 100LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    auto pool            = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 512ULL, 1ULL), AllocStatus::Ok);
    while (alloc.entryCount < ironduke::cow::kMaxTrackedExtents) {
        ExtentRange filler { };
        ASSERT_EQ(allocateExtent(alloc, 1ULL, filler), AllocStatus::Ok);
    }
    AllocStatus lastAlloc = AllocStatus::Ok;
    FileStreamContext ctx { pool.get(), &alloc, 2ULL, &lastAlloc };
    InodeRecord inode = makeRegularInode(30ULL);
    FileExtentMap map { };
    std::vector<uint8_t> blk(static_cast<size_t>(blkSz), 0x11U);
    EXPECT_EQ(pwriteStream(ctx, inode, map, 0ULL, blk.data(), blk.size(), t1).status, StreamStatus::OutOfSpace);
    EXPECT_EQ(lastAlloc, AllocStatus::TableFull);
    EXPECT_EQ(pool->count, 0U);
    EXPECT_EQ(inode.byteLength, 0ULL);
    // Also check kMaxFileExtents failure path cleanly.
    ASSERT_EQ(initExtentAllocator(alloc, 512ULL, 1ULL), AllocStatus::Ok);
    InodeRecord fullMapInode   = makeRegularInode(31ULL);
    fullMapInode.hasInlineData = false;
    fullMapInode.byteLength    = 128ULL * blkSz;
    FileExtentMap fullMap { };
    fullMap.isInline   = false;
    fullMap.byteLength = 128ULL * blkSz;
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        ASSERT_EQ(bindBlockExtent(fullMap, i * 2ULL, { 100ULL + i, 1ULL }, false), ExtentMapStatus::Ok);
    }
    EXPECT_EQ(
        pwriteStream(ctx, fullMapInode, fullMap, blkSz, blk.data(), blk.size(), t1).status, StreamStatus::OutOfSpace);
    EXPECT_EQ(pool->count, 0U);
}

} // namespace
