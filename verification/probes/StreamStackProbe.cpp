#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/posix/FileStreamIo.hpp"

using ironduke::cow::AllocStatus;
using ironduke::cow::ExtentAllocator;
using ironduke::cow::ExtentRange;
using ironduke::posix::FileExtentMap;
using ironduke::posix::FileStreamContext;
using ironduke::posix::InodeRecord;
using ironduke::posix::IoResult;
using ironduke::posix::NanoTimestamp;
using ironduke::posix::StreamDataPool;

IoResult probePread(const StreamDataPool& pool, InodeRecord& inode, const FileExtentMap& map, uint64_t offset,
    uint8_t* outBuf, size_t len, const NanoTimestamp& now)
{
    return ironduke::posix::preadStream(pool, inode, map, offset, outBuf, len, now);
}

IoResult probePwrite(FileStreamContext& ctx, InodeRecord& inode, FileExtentMap& map, uint64_t offset,
    const uint8_t* data, size_t len, const NanoTimestamp& now)
{
    return ironduke::posix::pwriteStream(ctx, inode, map, offset, data, len, now);
}

IoResult probeTruncate(
    FileStreamContext& ctx, InodeRecord& inode, FileExtentMap& map, uint64_t newLen, const NanoTimestamp& now)
{
    return ironduke::posix::truncateStream(ctx, inode, map, newLen, now);
}

AllocStatus probeAllocate(ExtentAllocator& alloc, uint64_t blocks, ExtentRange& outRange)
{
    return ironduke::cow::allocateExtent(alloc, blocks, outRange);
}

AllocStatus probeRelease(ExtentAllocator& alloc, const ExtentRange& range, uint64_t gen)
{
    return ironduke::cow::releaseExtent(alloc, range, gen);
}
