// @esbmc-extra-flags: --unwind 70
#include "ironduke/cow/ArcBlockCache.hpp"
#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned long long __VERIFIER_nondet_ulonglong(void);
extern "C" unsigned char __VERIFIER_nondet_uchar(void);

using ironduke::cow::ArcBlockCache;
using ironduke::cow::BTreeKey;
using ironduke::cow::BTreeNode;
using ironduke::cow::cachedBytes;
using ironduke::cow::CacheStatus;
using ironduke::cow::compareKeys;
using ironduke::cow::evictClean;
using ironduke::cow::flushPinnedGeneration;
using ironduke::cow::kMaxBTreeDepth;
using ironduke::cow::kMaxBTreeEntries;
using ironduke::cow::kMaxCacheBytes;
using ironduke::cow::packSubvolumeLeaf;
using ironduke::cow::pinDirty;
using ironduke::cow::putCleanBlock;
using ironduke::cow::SubvolumeId;
using ironduke::cow::SubvolumeRootEntry;
using ironduke::cow::SubvolumeRootTree;
using ironduke::cow::SubvolumeStatus;
using ironduke::cow::unpackSubvolumeLeaf;
using ironduke::cow::upsertRoot;
using ironduke::disk::BlockBuffer;

static bool bmcDummyWrite(void*, uint64_t, const BlockBuffer&) noexcept
{
    return false;
}

int main()
{
    // 1. Key ordering trichotomy and B+tree node wire invariants.
    const BTreeKey a { __VERIFIER_nondet_ulonglong(), __VERIFIER_nondet_ulonglong() };
    const BTreeKey b { __VERIFIER_nondet_ulonglong(), __VERIFIER_nondet_ulonglong() };
    const int32_t ab = compareKeys(a, b);
    const int32_t ba = compareKeys(b, a);
    assert(ab == -ba);
    if (ab == 0) {
        assert((a.objectId == b.objectId) && (a.offset == b.offset));
    }
    assert(kMaxBTreeEntries == 62U);
    assert(kMaxBTreeDepth == 8U);
    BTreeNode emptyNode { };
    emptyNode.header.generation   = 1ULL;
    emptyNode.header.nodeBlockIdx = 18ULL;
    assert(ironduke::cow::areEntriesSortedAndValid(emptyNode));

    // 2. Bounded ARC cache pinning safety and 4 MB byte ceiling.
    ArcBlockCache<2U> cache { };
    BlockBuffer blk { };
    blk.bytes[0]                 = __VERIFIER_nondet_uchar();
    cache.entries[0].blockIdx    = 18ULL;
    cache.entries[0].generation  = 2ULL;
    cache.entries[0].valid       = true;
    cache.entries[0].dirtyPinned = true;
    cache.entries[1].blockIdx    = 19ULL;
    cache.entries[1].generation  = 2ULL;
    cache.entries[1].valid       = true;
    cache.entries[1].dirtyPinned = true;
    cache.validCount             = 2U;
    cache.pinnedCount            = 2U;
    assert(cachedBytes(cache) <= kMaxCacheBytes);
    size_t victim = 0U;
    assert(!evictClean(cache, victim));
    assert(putCleanBlock(cache, 20ULL, 2ULL, blk) == CacheStatus::AllPinnedFull);
    assert(pinDirty(cache, 20ULL, 2ULL, blk) == CacheStatus::AllPinnedFull);
    assert(flushPinnedGeneration(cache, 2ULL) == 2U);
    assert(cache.pinnedCount == 0U);
    assert(evictClean(cache, victim));
    assert(cachedBytes(cache) <= kMaxCacheBytes);

    // 3. Subvolume leaf bit-packing round-trip and read-only protection.
    const uint64_t rawGen = __VERIFIER_nondet_ulonglong();
    const bool rawRo      = (__VERIFIER_nondet_uchar() & 1U) != 0U;
    uint64_t packed       = 0ULL;
    if (packSubvolumeLeaf(rawGen, rawRo, packed)) {
        uint64_t outGen = 0ULL;
        bool outRo      = false;
        assert(unpackSubvolumeLeaf(packed, outGen, outRo));
        assert(outGen == rawGen);
        assert(outRo == rawRo);
    }
    SubvolumeRootTree subTree { };
    SubvolumeRootEntry snap { };
    snap.id           = SubvolumeId { 7ULL };
    snap.rootBlockIdx = 18ULL;
    snap.generation   = 3ULL;
    snap.readOnly     = true;
    assert(upsertRoot(subTree, snap) == SubvolumeStatus::Ok);
    snap.readOnly = false;
    assert(upsertRoot(subTree, snap) == SubvolumeStatus::ReadOnlyViolation);

    // 4. ShadowBTree lookup/slot selection, abort cleanup, and snapshot root removal.
    assert(!ironduke::cow::invalidateUncommittedBlock(cache, 99ULL));
    ironduke::cow::ShadowBlockStore emptyStore { };
    emptyStore.deviceWrite = &bmcDummyWrite;
    ironduke::cow::releaseAbortedShadowBlockImpl(emptyStore, 99ULL);
    ironduke::cow::releaseAbortedShadowBlock(&emptyStore, 99ULL);
    assert(ironduke::cow::removeSnapshotRoot(subTree, SubvolumeId { 7ULL }) == SubvolumeStatus::Ok);
    SubvolumeRootEntry foundEntry { };
    assert(ironduke::cow::findRoot(subTree, SubvolumeId { 7ULL }, foundEntry) == SubvolumeStatus::NotFound);
    assert(ironduke::cow::removeRoot(subTree, SubvolumeId { 7ULL }) == SubvolumeStatus::NotFound);
    BTreeNode populated { };
    populated.header.entryCount = 2U;
    populated.entries[0].key    = BTreeKey { 1ULL, 10ULL };
    populated.entries[1].key    = BTreeKey { 1ULL, 20ULL };
    bool exact                  = false;
    const size_t chosenSlot     = ironduke::cow::findChildSlot(populated, a, &exact);
    assert(chosenSlot < 2U);
    const ironduke::cow::ShadowTreeRoot emptyRoot { };
    ironduke::cow::BTreeChildPtr outPtr { };
    assert(ironduke::cow::lookup(emptyStore, emptyRoot, a, outPtr) == ironduke::cow::TreeStatus::NotFound);
    BlockBuffer badWire { };
    badWire.bytes[0] = 0xFFU;
    BTreeNode decodedWire { };
    assert(!ironduke::cow::decodeNode(badWire, decodedWire));

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
