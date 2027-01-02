// @esbmc-extra-flags: --unwind 66
#include "ironduke/cow/ArcBlockCache.hpp"
#include "ironduke/workspace/MerkleTreeDiff.hpp"
#include "ironduke/workspace/SnapshotSendReceive.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned char __VERIFIER_nondet_uchar(void);
extern "C" unsigned int __VERIFIER_nondet_uint(void);

using ironduke::cow::BTreeChildPtr;
using ironduke::cow::BTreeKey;
using ironduke::security::Digest256;
using ironduke::workspace::DiffStatus;
using ironduke::workspace::kMaxStreamDeltas;
using ironduke::workspace::kStreamDeltaWireBytes;
using ironduke::workspace::kStreamHeaderWireBytes;
using ironduke::workspace::kStreamMagic;
using ironduke::workspace::kStreamModeFull;
using ironduke::workspace::kStreamSignedHeaderPrefixBytes;
using ironduke::workspace::kStreamVersion;
using ironduke::workspace::LeafCollectBuffer;
using ironduke::workspace::mergeCollectedLeaves;
using ironduke::workspace::SnapshotStreamPacket;
using ironduke::workspace::StreamDeltaWire;
using ironduke::workspace::StreamHeaderWire;
using ironduke::workspace::StreamStatus;
using ironduke::workspace::subtreesIdentical;
using ironduke::workspace::TreeDiffResult;
using ironduke::workspace::validateStreamPacket;

static void writeLe32(uint8_t* dst, uint32_t v)
{
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

static void writeLe64(uint8_t* dst, uint64_t v)
{
    for (size_t b = 0U; b < 8U; ++b) {
        dst[b] = static_cast<uint8_t>((v >> (b * 8U)) & 0xFFULL);
    }
}

int main()
{
    // 1. Merkle diff skips identical leaves and reports Modified when digests differ.
    Digest256 d0 { };
    d0.bytes[0] = __VERIFIER_nondet_uchar();
    BTreeChildPtr ptr0 { 20ULL, 1ULL, d0 };
    assert(subtreesIdentical(ptr0, ptr0));

    LeafCollectBuffer base { };
    LeafCollectBuffer target { };
    base.count                     = 1U;
    target.count                   = 1U;
    base.entries[0].key.objectId   = 1ULL;
    base.entries[0].key.offset     = 10ULL;
    base.entries[0].child          = ptr0;
    target.entries[0].key.objectId = 1ULL;
    target.entries[0].key.offset   = 10ULL;
    target.entries[0].child        = ptr0;

    TreeDiffResult sameRes { };
    assert(mergeCollectedLeaves(base, target, sameRes) == DiffStatus::Ok);
    assert(sameRes.deltaCount == 0U);

    const uint8_t flip = __VERIFIER_nondet_uchar();
    if (flip != 0U) {
        BTreeChildPtr mutated { 20ULL, 1ULL, { } };
        mutated.digest.bytes[0] = static_cast<uint8_t>(d0.bytes[0] ^ flip);
        assert(!subtreesIdentical(ptr0, mutated));
    }

    // 2. Snapshot stream wire geometry and fail-closed structural validation.
    assert(sizeof(StreamHeaderWire) == kStreamHeaderWireBytes);
    assert(sizeof(StreamDeltaWire) == kStreamDeltaWireBytes);
    assert(kStreamSignedHeaderPrefixBytes == 80U);
    assert(kMaxStreamDeltas == 32U);

    Digest256 key { };
    SnapshotStreamPacket pkt { };
    writeLe32(pkt.header.bytes + 0U, __VERIFIER_nondet_uint());
    writeLe32(pkt.header.bytes + 4U, kStreamVersion);
    writeLe32(pkt.header.bytes + 8U, kStreamModeFull);
    writeLe32(pkt.header.bytes + 12U, 0U);
    writeLe64(pkt.header.bytes + 16U, 0ULL);
    writeLe64(pkt.header.bytes + 24U, 9ULL);
    writeLe64(pkt.header.bytes + 32U, 2ULL);
    size_t outCount = 99U;
    if (static_cast<uint32_t>(pkt.header.bytes[0]) != (kStreamMagic & 0xFFU)) {
        assert(validateStreamPacket(key, pkt, outCount) == StreamStatus::CorruptStream);
        assert(outCount == 0U);
    }

    // Invalid delta kind fails closed before authentication.
    SnapshotStreamPacket badDelta { };
    writeLe32(badDelta.header.bytes + 0U, kStreamMagic);
    writeLe32(badDelta.header.bytes + 4U, kStreamVersion);
    writeLe32(badDelta.header.bytes + 8U, kStreamModeFull);
    writeLe32(badDelta.header.bytes + 12U, 1U);
    writeLe64(badDelta.header.bytes + 16U, 0ULL);
    writeLe64(badDelta.header.bytes + 24U, 9ULL);
    writeLe64(badDelta.header.bytes + 32U, 2ULL);
    badDelta.deltas[0].bytes[0] = 7U;
    assert(validateStreamPacket(key, badDelta, outCount) == StreamStatus::CorruptStream);

    // 3. Direct linkage checks for diffSubvolumeTrees and receiveSnapshotStream fail-closed paths.
    const ironduke::cow::ShadowBlockStore emptyStore { };
    const ironduke::cow::ShadowTreeRoot emptyRoot { };
    TreeDiffResult emptyDiff { };
    assert(ironduke::workspace::diffSubvolumeTrees(emptyStore, emptyRoot, emptyRoot, emptyDiff) == DiffStatus::Ok);
    assert(emptyDiff.skippedSubtrees == 1U);
    assert(emptyDiff.deltaCount == 0U);
    ironduke::cow::ShadowTreeRoot badLevelRoot { };
    badLevelRoot.level = 8U;
    assert(ironduke::workspace::diffSubvolumeTrees(emptyStore, badLevelRoot, emptyRoot, emptyDiff)
        == DiffStatus::InvalidTree);

    ironduke::workspace::SnapshotEngine dstSnaps { };
    ironduke::workspace::SubvolumeManager dstMgr { };
    ironduke::cow::ShadowMutationContext nullCtx { };
    assert(ironduke::workspace::receiveSnapshotStream(
               dstSnaps, dstMgr, nullCtx, { key, ironduke::cow::SubvolumeId { 99ULL }, 0U }, badDelta)
        == StreamStatus::InvalidArgs);
    assert(dstSnaps.snapshotCount == 0U);
    ironduke::cow::ArcBlockCache<2U> bmcCache { };
    ironduke::disk::BlockBuffer bmcBlk { };
    bmcBlk.bytes[0] = d0.bytes[0];
    assert(ironduke::cow::putCleanBlock(bmcCache, 20ULL, 1ULL, bmcBlk) == ironduke::cow::CacheStatus::Ok);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
