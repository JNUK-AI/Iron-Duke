#include "ironduke/workspace/SnapshotSendReceive.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ironduke::workspace::SnapshotStreamPacket pkt { };
    const size_t hdrCopy = (size < sizeof(pkt.header.bytes)) ? size : sizeof(pkt.header.bytes);
    for (size_t i = 0U; i < hdrCopy; ++i) {
        pkt.header.bytes[i] = data[i];
    }
    if (size > sizeof(pkt.header.bytes)) {
        const size_t rem      = size - sizeof(pkt.header.bytes);
        const size_t maxBytes = ironduke::workspace::kMaxStreamDeltas * sizeof(ironduke::workspace::StreamDeltaWire);
        const size_t bodyCopy = (rem < maxBytes) ? rem : maxBytes;
        for (size_t i = 0U; i < bodyCopy; ++i) {
            const size_t slot           = i / sizeof(ironduke::workspace::StreamDeltaWire);
            const size_t off            = i % sizeof(ironduke::workspace::StreamDeltaWire);
            pkt.deltas[slot].bytes[off] = data[sizeof(pkt.header.bytes) + i];
        }
    }
    ironduke::security::Digest256 authKey { };
    authKey.bytes[0]                            = 0x4DU;
    size_t deltaCount                           = 0U;
    const ironduke::workspace::StreamStatus vRc = ironduke::workspace::validateStreamPacket(authKey, pkt, deltaCount);
    ironduke::cow::ExtentAllocator alloc { };
    if (ironduke::cow::initExtentAllocator(alloc, 256ULL, 0ULL) == ironduke::cow::AllocStatus::Ok) {
        ironduke::cow::ShadowBlockStore store { };
        ironduke::cow::ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };
        ironduke::workspace::SnapshotEngine dstSnaps { };
        ironduke::workspace::SubvolumeManager dstMgr { };
        const ironduke::workspace::StreamStatus rRc = ironduke::workspace::receiveSnapshotStream(
            dstSnaps, dstMgr, ctx, { authKey, ironduke::cow::SubvolumeId { 999ULL }, 0U }, pkt);
        if (vRc != ironduke::workspace::StreamStatus::Ok) {
            assert(rRc != ironduke::workspace::StreamStatus::Ok);
            assert(dstSnaps.snapshotCount == 0U);
        }
    }

    if (size >= 8U) {
        ironduke::workspace::SnapshotStreamPacket validPkt { };
        auto writeLe32 = [](uint8_t* dst, uint32_t v) {
            for (size_t b = 0U; b < 4U; ++b) {
                dst[b] = static_cast<uint8_t>((v >> (b * 8U)) & 0xFFU);
            }
        };
        auto writeLe64 = [](uint8_t* dst, uint64_t v) {
            for (size_t b = 0U; b < 8U; ++b) {
                dst[b] = static_cast<uint8_t>((v >> (b * 8U)) & 0xFFULL);
            }
        };
        writeLe32(validPkt.header.bytes + 0U, ironduke::workspace::kStreamMagic);
        writeLe32(validPkt.header.bytes + 4U, ironduke::workspace::kStreamVersion);
        writeLe32(validPkt.header.bytes + 8U, ironduke::workspace::kStreamModeFull);
        writeLe32(validPkt.header.bytes + 12U, 1U);
        writeLe64(validPkt.header.bytes + 16U, 0ULL);
        writeLe64(validPkt.header.bytes + 24U, 10ULL);
        writeLe64(validPkt.header.bytes + 32U, 1ULL);
        validPkt.deltas[0].bytes[0] = 0U;
        writeLe64(validPkt.deltas[0].bytes + 8U, 1ULL);
        writeLe64(validPkt.deltas[0].bytes + 16U, static_cast<uint64_t>(data[0]));
        writeLe64(validPkt.deltas[0].bytes + 24U, 20ULL);
        const ironduke::security::Digest256 tag
            = ironduke::workspace::computeStreamAuthTag(authKey, validPkt.header, validPkt.deltas, 1U);
        for (size_t b = 0U; b < ironduke::security::kBlake3DigestBytes; ++b) {
            validPkt.header.bytes[ironduke::workspace::kStreamSignedHeaderPrefixBytes + b] = tag.bytes[b];
        }
        ironduke::cow::ExtentAllocator vAlloc { };
        if (ironduke::cow::initExtentAllocator(vAlloc, 256ULL, 0ULL) == ironduke::cow::AllocStatus::Ok) {
            ironduke::cow::ShadowBlockStore vStore { };
            ironduke::cow::ShadowMutationContext vCtx { &vStore, &vAlloc, 0ULL, 1ULL };
            ironduke::workspace::SnapshotEngine vSnaps { };
            ironduke::workspace::SubvolumeManager vMgr { };
            assert(ironduke::workspace::receiveSnapshotStream(
                       vSnaps, vMgr, vCtx, { authKey, ironduke::cow::SubvolumeId { 998ULL }, 0U }, validPkt)
                == ironduke::workspace::StreamStatus::Ok);
            validPkt.header.bytes[ironduke::workspace::kStreamSignedHeaderPrefixBytes] ^= 0x5AU;
            assert(ironduke::workspace::validateStreamPacket(authKey, validPkt, deltaCount)
                == ironduke::workspace::StreamStatus::AuthFailed);
        }
    }
    return 0;
}
