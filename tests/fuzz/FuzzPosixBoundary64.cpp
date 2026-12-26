#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/FileStreamIo.hpp"
#include "ironduke/posix/InodeRecord.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

namespace {

uint64_t readU64Le(const uint8_t* src)
{
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < 8U; ++i) {
        v |= static_cast<uint64_t>(src[i]) << (i * 8U);
    }
    return v;
}

uint64_t pickBoundary(uint8_t selector, uint64_t fallback)
{
    constexpr uint64_t kMax = ironduke::posix::kMaxFileBytes;
    switch (selector % 12U) {
    case 0U:
        return 0ULL;
    case 1U:
        return 1ULL;
    case 2U:
        return 4095ULL;
    case 3U:
        return 4096ULL;
    case 4U:
        return 4097ULL;
    case 5U:
        return kMax - 1ULL;
    case 6U:
        return kMax;
    case 7U:
        return kMax + 1ULL;
    case 8U:
        return UINT64_MAX - 4095ULL;
    case 9U:
        return UINT64_MAX - 1ULL;
    case 10U:
        return UINT64_MAX;
    default:
        return fallback;
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < 10U)) {
        return 0;
    }
    ironduke::posix::StreamDataPool pool { };
    ironduke::cow::ExtentAllocator alloc { };
    assert(ironduke::cow::initExtentAllocator(alloc, 32ULL, 1ULL) == ironduke::cow::AllocStatus::Ok);
    const uint64_t baselineFree = ironduke::cow::freeBlockCount(alloc);
    ironduke::posix::FileStreamContext ctx { &pool, &alloc, 2ULL };
    ironduke::posix::InodeRecord inode { };
    inode.id            = ironduke::posix::InodeId { 1ULL };
    inode.subvolumeId   = 1ULL;
    inode.kind          = ironduke::posix::PosixNodeKind::Regular;
    inode.mode          = 0644U;
    inode.generation    = 1ULL;
    inode.hasInlineData = true;
    ironduke::posix::FileExtentMap map { };
    map.isInline = true;

    const uint64_t rawOff     = readU64Le(data + 2U);
    const uint64_t offset     = pickBoundary(data[0], rawOff);
    const size_t len          = static_cast<size_t>(data[1] % 16U);
    const uint8_t payload[16] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U };
    const uint64_t savedLen   = inode.byteLength;
    const uint64_t savedGen   = inode.generation;
    const bool overLimit      = (offset > ironduke::posix::kMaxFileBytes)
        || (static_cast<uint64_t>(len) > (ironduke::posix::kMaxFileBytes - offset));

    for (uint8_t step = 0U; step < 2U; ++step) {
        if (step == 0U) {
            const ironduke::posix::IoResult wr
                = ironduke::posix::pwriteStream(ctx, inode, map, offset, payload, len, { 10LL, 0U, 0U });
            if (overLimit) {
                assert(wr.status == ironduke::posix::StreamStatus::InvalidArgs);
                assert(inode.byteLength == savedLen);
                assert(inode.generation == savedGen);
                assert(pool.count == 0U);
            } else {
                assert(wr.status == ironduke::posix::StreamStatus::Ok);
                assert(wr.bytesTransferred == len);
            }
        } else {
            const uint64_t target = pickBoundary(static_cast<uint8_t>(data[0] + 1U), rawOff);
            const uint64_t preLen = inode.byteLength;
            const ironduke::posix::IoResult tr
                = ironduke::posix::truncateStream(ctx, inode, map, target, { 20LL, 0U, 0U });
            if (target > ironduke::posix::kMaxFileBytes) {
                assert(tr.status == ironduke::posix::StreamStatus::InvalidArgs);
                assert(inode.byteLength == preLen);
            } else {
                assert(tr.status == ironduke::posix::StreamStatus::Ok);
                assert(inode.byteLength == target);
            }
        }
    }

    assert(ironduke::posix::truncateStream(ctx, inode, map, 0ULL, { 30LL, 0U, 0U }).status
        == ironduke::posix::StreamStatus::Ok);
    uint64_t freed = 0ULL;
    assert(ironduke::cow::drainQuarantine(alloc, ctx.nextGeneration + 1ULL, freed) == ironduke::cow::AllocStatus::Ok);
    assert(ironduke::cow::freeBlockCount(alloc) == baselineFree);
    assert(pool.count == 0U);
    assert(map.extentCount == 0U);
    return 0;
}
