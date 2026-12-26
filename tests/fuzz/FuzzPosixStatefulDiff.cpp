#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/FileStreamIo.hpp"
#include "ironduke/posix/InodeRecord.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

namespace {

constexpr size_t kRefCapacity    = 16384U;
constexpr size_t kMaxOpPayload   = 512U;
constexpr uint64_t kPoolCapacity = 32ULL;

void verifyReadback(ironduke::posix::StreamDataPool& pool, ironduke::posix::InodeRecord& inode,
    const ironduke::posix::FileExtentMap& map, const uint8_t* refBuf, size_t refLen)
{
    assert(inode.byteLength == static_cast<uint64_t>(refLen));
    if (refLen == 0U) {
        return;
    }
    uint8_t got[kRefCapacity] { };
    const ironduke::posix::IoResult rr
        = ironduke::posix::preadStream(pool, inode, map, 0ULL, got, refLen, { 10LL, 0U, 0U });
    assert(rr.status == ironduke::posix::StreamStatus::Ok);
    assert(rr.bytesTransferred == refLen);
    for (size_t i = 0U; i < refLen; ++i) {
        assert(got[i] == refBuf[i]);
    }
}

void applyWriteOp(ironduke::posix::FileStreamContext& ctx, ironduke::posix::InodeRecord& inode,
    ironduke::posix::FileExtentMap& map, uint8_t* refBuf, size_t& refLen, uint64_t offset, const uint8_t* payload,
    size_t len)
{
    const uint64_t savedLen = inode.byteLength;
    const uint64_t savedGen = inode.generation;
    const ironduke::posix::IoResult wr
        = ironduke::posix::pwriteStream(ctx, inode, map, offset, payload, len, { 20LL, 0U, 0U });
    if (wr.status != ironduke::posix::StreamStatus::Ok) {
        // Failed write must preserve prior visible length, generation, and bytes.
        assert(inode.byteLength == savedLen);
        assert(inode.generation == savedGen);
        verifyReadback(*ctx.pool, inode, map, refBuf, refLen);
        return;
    }
    assert(wr.bytesTransferred == len);
    if (len > 0U) {
        const size_t start = static_cast<size_t>(offset);
        if (start > refLen) {
            for (size_t i = refLen; i < start; ++i) {
                refBuf[i] = 0U;
            }
        }
        for (size_t i = 0U; i < len; ++i) {
            refBuf[start + i] = payload[i];
        }
        if ((start + len) > refLen) {
            refLen = start + len;
        }
        ++ctx.nextGeneration;
    } else {
        assert(inode.byteLength == savedLen);
        assert(inode.generation == savedGen);
    }
    verifyReadback(*ctx.pool, inode, map, refBuf, refLen);
}

void applyTruncateOp(ironduke::posix::FileStreamContext& ctx, ironduke::posix::InodeRecord& inode,
    ironduke::posix::FileExtentMap& map, uint8_t* refBuf, size_t& refLen, uint64_t targetLen)
{
    const uint64_t savedLen            = inode.byteLength;
    const ironduke::posix::IoResult tr = ironduke::posix::truncateStream(ctx, inode, map, targetLen, { 30LL, 0U, 0U });
    if (tr.status != ironduke::posix::StreamStatus::Ok) {
        assert(inode.byteLength == savedLen);
        verifyReadback(*ctx.pool, inode, map, refBuf, refLen);
        return;
    }
    const size_t nextLen = static_cast<size_t>(targetLen);
    if (nextLen > refLen) {
        for (size_t i = refLen; i < nextLen; ++i) {
            refBuf[i] = 0U;
        }
    }
    refLen = nextLen;
    ++ctx.nextGeneration;
    verifyReadback(*ctx.pool, inode, map, refBuf, refLen);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < 4U)) {
        return 0;
    }

    ironduke::posix::StreamDataPool pool { };
    ironduke::cow::ExtentAllocator alloc { };
    const ironduke::cow::AllocStatus initSt = ironduke::cow::initExtentAllocator(alloc, kPoolCapacity, 1ULL);
    assert(initSt == ironduke::cow::AllocStatus::Ok);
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

    uint8_t refBuf[kRefCapacity] { };
    size_t refLen = 0U;

    size_t cursor = 0U;
    uint8_t steps = 0U;
    while ((cursor + 4U <= size) && (steps < 32U)) {
        const uint8_t op = data[cursor] & 0x03U;
        const uint16_t rawOff
            = static_cast<uint16_t>(data[cursor + 1U]) | (static_cast<uint16_t>(data[cursor + 2U]) << 8U);
        const uint8_t rawLen = data[cursor + 3U];
        cursor += 4U;
        ++steps;

        switch (op) {
        case 0U: {
            const uint64_t offset = static_cast<uint64_t>(rawOff % (kRefCapacity - kMaxOpPayload));
            size_t len            = static_cast<size_t>(rawLen);
            uint8_t payload[kMaxOpPayload] { };
            for (size_t i = 0U; i < len; ++i) {
                payload[i] = (cursor < size) ? data[cursor++] : static_cast<uint8_t>(i & 0xFFU);
            }
            applyWriteOp(ctx, inode, map, refBuf, refLen, offset, payload, len);
            break;
        }
        case 1U: {
            const uint64_t targetLen = static_cast<uint64_t>(rawOff % (kRefCapacity + 1U));
            applyTruncateOp(ctx, inode, map, refBuf, refLen, targetLen);
            break;
        }
        case 2U: {
            uint64_t drained                     = 0ULL;
            const ironduke::cow::AllocStatus dst = ironduke::cow::drainQuarantine(alloc, ctx.nextGeneration, drained);
            assert(dst == ironduke::cow::AllocStatus::Ok);
            ++ctx.nextGeneration;
            verifyReadback(pool, inode, map, refBuf, refLen);
            break;
        }
        default: {
            // Zero-length write invariant check at arbitrary valid offset.
            const uint64_t offset = static_cast<uint64_t>(rawOff % kRefCapacity);
            applyWriteOp(ctx, inode, map, refBuf, refLen, offset, nullptr, 0U);
            break;
        }
        }
    }

    // Drain everything after truncating to zero and verify exact extent conservation.
    const ironduke::posix::IoResult endTr = ironduke::posix::truncateStream(ctx, inode, map, 0ULL, { 99LL, 0U, 0U });
    assert(endTr.status == ironduke::posix::StreamStatus::Ok);
    assert(inode.byteLength == 0ULL);
    uint64_t finalDrained = 0ULL;
    const ironduke::cow::AllocStatus finalDrain
        = ironduke::cow::drainQuarantine(alloc, ctx.nextGeneration + 1ULL, finalDrained);
    assert(finalDrain == ironduke::cow::AllocStatus::Ok);
    assert(ironduke::cow::freeBlockCount(alloc) <= baselineFree);
    return 0;
}
