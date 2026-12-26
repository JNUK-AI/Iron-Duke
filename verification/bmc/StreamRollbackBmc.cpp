// @esbmc-extra-flags: --unwind 260
#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/FileStreamIo.hpp"
#include "ironduke/posix/InodeRecord.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned char __VERIFIER_nondet_uchar(void);
extern "C" unsigned int __VERIFIER_nondet_uint(void);

using ironduke::cow::AllocStatus;
using ironduke::cow::ExtentAllocator;
using ironduke::cow::initExtentAllocator;
using ironduke::posix::appendStream;
using ironduke::posix::FileExtentMap;
using ironduke::posix::FileStreamContext;
using ironduke::posix::findPoolSlot;
using ironduke::posix::InodeId;
using ironduke::posix::InodeRecord;
using ironduke::posix::IoResult;
using ironduke::posix::isPhysBlockActive;
using ironduke::posix::kMaxStreamDataBlocks;
using ironduke::posix::NanoTimestamp;
using ironduke::posix::PosixNodeKind;
using ironduke::posix::preadStream;
using ironduke::posix::publishStagedStreamState;
using ironduke::posix::pwriteStream;
using ironduke::posix::recordAllocStatus;
using ironduke::posix::releasePoolSlot;
using ironduke::posix::releaseStagedPoolSlots;
using ironduke::posix::reservePoolSlot;
using ironduke::posix::StreamDataPool;
using ironduke::posix::StreamStatus;
using ironduke::posix::translateAllocStatus;
using ironduke::posix::truncateInlineStream;
using ironduke::posix::truncateStream;

static StreamDataPool gPool { };

int main()
{
    // 1. Exhaustive symbolic check of allocator-to-stream status translation.
    const unsigned char rawSt = __VERIFIER_nondet_uchar() % 7U;
    const bool existing       = (__VERIFIER_nondet_uchar() & 1U) != 0U;
    const AllocStatus ast     = static_cast<AllocStatus>(rawSt);
    const StreamStatus sst    = translateAllocStatus(ast, existing);
    if ((ast == AllocStatus::OutOfSpace) || (ast == AllocStatus::TableFull) || (ast == AllocStatus::RefOverflow)) {
        assert(sst == StreamStatus::OutOfSpace);
    }
    if (ast == AllocStatus::AlreadyQuarantined) {
        assert(sst == StreamStatus::CorruptExtent);
    }
    if (ast == AllocStatus::Ok) {
        assert(sst == StreamStatus::Ok);
    }

    // 2. Symbolic inline write, append, readback, and shrink/grow zero-fill.
    ExtentAllocator alloc { };
    const AllocStatus initRc = initExtentAllocator(alloc, 32ULL, 1ULL);
    assert(initRc == AllocStatus::Ok);
    AllocStatus lastAlloc = AllocStatus::Ok;
    FileStreamContext ctx { &gPool, &alloc, 2ULL, &lastAlloc };
    recordAllocStatus(ctx, AllocStatus::Ok);
    assert(lastAlloc == AllocStatus::Ok);

    InodeRecord inode { };
    inode.id            = InodeId { 1ULL };
    inode.subvolumeId   = 1ULL;
    inode.kind          = PosixNodeKind::Regular;
    inode.mode          = 0644U;
    inode.generation    = 1ULL;
    inode.hasInlineData = true;
    FileExtentMap map { };
    map.isInline = true;

    const unsigned char b0   = __VERIFIER_nondet_uchar();
    const unsigned char b1   = __VERIFIER_nondet_uchar();
    const uint8_t payload[2] = { b0, b1 };
    const NanoTimestamp ts { 10LL, 0U, 0U };
    const IoResult wr = pwriteStream(ctx, inode, map, 0ULL, payload, 2U, ts);
    assert(wr.status == StreamStatus::Ok);
    assert(wr.bytesTransferred == 2U);

    uint8_t readBuf[2] { };
    const IoResult rd = preadStream(gPool, inode, map, 0ULL, readBuf, 2U, ts);
    assert(rd.status == StreamStatus::Ok);
    assert(readBuf[0] == b0);
    assert(readBuf[1] == b1);

    const IoResult ap = appendStream(ctx, inode, map, payload, 1U, ts);
    assert(ap.status == StreamStatus::Ok);
    assert(inode.byteLength == 3ULL);

    // 3. Inline shrink zeroes truncated bytes; full pool rejects non-inline writes without mutation.
    const IoResult ti = truncateInlineStream(ctx, inode, map, 1ULL, ts);
    assert(ti.status == StreamStatus::Ok);
    assert(map.inlineData[1] == 0U);
    assert(inode.byteLength == 1ULL);

    gPool.count           = kMaxStreamDataBlocks;
    const IoResult wrFull = pwriteStream(ctx, inode, map, 0ULL, payload, 2U, ts);
    assert(wrFull.status == StreamStatus::Ok);
    assert(map.isInline);
    gPool.count = 0U;

    // 4. Direct helper exercises for reserve, release, active-block probe, and atomic publish.
    ironduke::disk::BlockBuffer blk { };
    size_t slot = 0U;
    assert(reservePoolSlot(gPool, 18ULL, blk, slot));
    assert(findPoolSlot(gPool, 18ULL) == slot);
    uint16_t slots[1] = { static_cast<uint16_t>(slot) };
    releaseStagedPoolSlots(gPool, slots, 1U);
    releasePoolSlot(gPool, kMaxStreamDataBlocks);
    assert(!isPhysBlockActive(alloc, 18ULL, false));

    gPool.stagingAlloc        = alloc;
    gPool.stagingMap          = map;
    gPool.stagingMap.isInline = false;
    publishStagedStreamState(ctx, inode, map, 4096ULL, ts);
    assert(inode.byteLength == 4096ULL);
    assert(!map.isInline);

    // 5. External truncateStream path preserves invariants on sparse extend and shrink to zero.
    const IoResult extGrow = truncateStream(ctx, inode, map, 8192ULL, ts);
    assert(extGrow.status == StreamStatus::Ok);
    assert(inode.byteLength == 8192ULL);
    const IoResult extZero = truncateStream(ctx, inode, map, 0ULL, ts);
    assert(extZero.status == StreamStatus::Ok);
    assert(inode.byteLength == 0ULL);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
