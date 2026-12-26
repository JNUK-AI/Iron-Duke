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
    switch (selector % 18U) {
    case 0U:
        return 0ULL;
    case 1U:
        return 1ULL;
    case 2U:
        return ironduke::posix::kMaxInlineBytes - 1U;
    case 3U:
        return ironduke::posix::kMaxInlineBytes;
    case 4U:
        return ironduke::posix::kMaxInlineBytes + 1U;
    case 5U:
        return 4095ULL;
    case 6U:
        return 4096ULL;
    case 7U:
        return 4097ULL;
    case 8U:
        return 8191ULL;
    case 9U:
        return 8192ULL;
    case 10U:
        return 8193ULL;
    case 11U:
        return kMax - 4096ULL;
    case 12U:
        return kMax - 1ULL;
    case 13U:
        return kMax;
    case 14U:
        return kMax + 1ULL;
    case 15U:
        return UINT64_MAX - 4095ULL;
    case 16U:
        return UINT64_MAX;
    default:
        return fallback;
    }
}

void verifyBoundaryPayloadRoundtrip(ironduke::posix::FileStreamContext& ctx, ironduke::posix::InodeRecord& inode,
    ironduke::posix::FileExtentMap& map, uint64_t offset, const uint8_t* payload, size_t len)
{
    uint8_t got[16] { };
    const ironduke::posix::IoResult rd
        = ironduke::posix::preadStream(*ctx.pool, inode, map, offset, got, len, { 11LL, 0U, 0U });
    assert(rd.status == ironduke::posix::StreamStatus::Ok);
    assert(rd.bytesTransferred == len);
    for (size_t i = 0U; i < len; ++i) {
        assert(got[i] == payload[i]);
    }
    if (offset > 0ULL) {
        uint8_t holeByte = 0xAAU;
        const ironduke::posix::IoResult hr
            = ironduke::posix::preadStream(*ctx.pool, inode, map, offset - 1ULL, &holeByte, 1U, { 12LL, 0U, 0U });
        assert(hr.status == ironduke::posix::StreamStatus::Ok);
        assert(hr.bytesTransferred == 1U);
        assert(holeByte == 0U);
    }
    const size_t keepBytes = (len > 1U) ? (len / 2U) : len;
    const uint64_t midLen  = offset + static_cast<uint64_t>(keepBytes);
    ++ctx.nextGeneration;
    const ironduke::posix::IoResult trMid = ironduke::posix::truncateStream(ctx, inode, map, midLen, { 13LL, 0U, 0U });
    assert(trMid.status == ironduke::posix::StreamStatus::Ok);
    assert(inode.byteLength == midLen);
    uint8_t kept[16] { };
    const ironduke::posix::IoResult rdKeep
        = ironduke::posix::preadStream(*ctx.pool, inode, map, offset, kept, keepBytes, { 14LL, 0U, 0U });
    assert(rdKeep.status == ironduke::posix::StreamStatus::Ok);
    for (size_t i = 0U; i < keepBytes; ++i) {
        assert(kept[i] == payload[i]);
    }
    if (midLen < ironduke::posix::kMaxFileBytes) {
        const uint64_t extLen = midLen + 1ULL;
        ++ctx.nextGeneration;
        const ironduke::posix::IoResult trExt
            = ironduke::posix::truncateStream(ctx, inode, map, extLen, { 15LL, 0U, 0U });
        assert(trExt.status == ironduke::posix::StreamStatus::Ok);
        uint8_t tailZero = 0xFFU;
        const ironduke::posix::IoResult rdZero
            = ironduke::posix::preadStream(*ctx.pool, inode, map, midLen, &tailZero, 1U, { 16LL, 0U, 0U });
        assert(rdZero.status == ironduke::posix::StreamStatus::Ok);
        assert(rdZero.bytesTransferred == 1U);
        assert(tailZero == 0U);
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
    const size_t len          = static_cast<size_t>((data[1] % 15U) + 1U);
    const uint8_t payload[16] = { 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U, 0x99U, 0xAAU, 0xBBU, 0xCCU,
        0xDDU, 0xEEU, 0xF1U, 0xF2U };
    const uint64_t savedLen   = inode.byteLength;
    const uint64_t savedGen   = inode.generation;
    const bool overLimit      = (offset > ironduke::posix::kMaxFileBytes)
        || (static_cast<uint64_t>(len) > (ironduke::posix::kMaxFileBytes - offset));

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
        verifyBoundaryPayloadRoundtrip(ctx, inode, map, offset, payload, len);
    }

    const uint64_t target = pickBoundary(static_cast<uint8_t>(data[0] + 1U), rawOff);
    const uint64_t preLen = inode.byteLength;
    ++ctx.nextGeneration;
    const ironduke::posix::IoResult tr = ironduke::posix::truncateStream(ctx, inode, map, target, { 20LL, 0U, 0U });
    if (target > ironduke::posix::kMaxFileBytes) {
        assert(tr.status == ironduke::posix::StreamStatus::InvalidArgs);
        assert(inode.byteLength == preLen);
    } else {
        assert(tr.status == ironduke::posix::StreamStatus::Ok);
        assert(inode.byteLength == target);
    }

    ++ctx.nextGeneration;
    assert(ironduke::posix::truncateStream(ctx, inode, map, 0ULL, { 30LL, 0U, 0U }).status
        == ironduke::posix::StreamStatus::Ok);
    uint64_t freed = 0ULL;
    assert(ironduke::cow::drainQuarantine(alloc, ctx.nextGeneration + 1ULL, freed) == ironduke::cow::AllocStatus::Ok);
    assert(ironduke::cow::freeBlockCount(alloc) == baselineFree);
    assert(pool.count == 0U);
    assert(map.extentCount == 0U);
    return 0;
}
