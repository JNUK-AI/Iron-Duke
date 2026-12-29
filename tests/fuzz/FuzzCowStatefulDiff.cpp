#include "ironduke/cow/ArcBlockCache.hpp"
#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/cow/TransactionBatch.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < 4U)) {
        return 0;
    }
    constexpr size_t kKeys = 8U;
    uint64_t refVal[kKeys] { };
    bool refPresent[kKeys] { };

    ironduke::cow::ShadowBlockStore store { };
    ironduke::cow::ExtentAllocator alloc { };
    const auto initRc = ironduke::cow::initExtentAllocator(alloc, 128ULL, 1ULL);
    assert(initRc == ironduke::cow::AllocStatus::Ok);
    ironduke::cow::ShadowTreeRoot root { 1ULL, 0ULL, 1ULL, 0U, { } };
    uint64_t nextGen = 2ULL;

    ironduke::cow::ArcBlockCache<4U> cache { };
    ironduke::disk::BlockBuffer blk { };
    blk.bytes[0] = data[0];
    assert(ironduke::cow::putCleanBlock(cache, 18ULL, 1ULL, blk) == ironduke::cow::CacheStatus::Ok);
    ironduke::disk::BlockBuffer gotBlk { };
    assert(ironduke::cow::getCachedBlock(cache, 18ULL, gotBlk) == ironduke::cow::CacheStatus::Hit);
    assert(gotBlk.bytes[0] == blk.bytes[0]);

    for (size_t pos = 1U; (pos + 2U) <= size; pos += 2U) {
        const uint8_t op  = data[pos] % 3U;
        const size_t kIdx = static_cast<size_t>(data[pos + 1U] % kKeys);
        const uint64_t kv = static_cast<uint64_t>((data[pos + 1U] >> 3U) + 1U);
        const ironduke::cow::BTreeKey key { 1ULL, static_cast<uint64_t>(kIdx + 1U) };

        if (op == 0U) {
            ironduke::cow::ShadowMutationContext ctx { &store, &alloc, nextGen - 1ULL, nextGen, nullptr, false };
            ironduke::cow::ShadowTreeRoot nextRoot { };
            const auto st = ironduke::cow::insertShadow(ctx, root, { key, { 18ULL, kv, { } } }, nextRoot);
            if (st == ironduke::cow::TreeStatus::Ok) {
                root             = nextRoot;
                refPresent[kIdx] = true;
                refVal[kIdx]     = kv;
                ++nextGen;
            } else {
                assert((st == ironduke::cow::TreeStatus::OutOfSpace)
                    || (st == ironduke::cow::TreeStatus::OverwriteRejected));
            }
        } else if (op == 1U) {
            ironduke::cow::ShadowMutationContext ctx { &store, &alloc, nextGen - 1ULL, nextGen, nullptr, false };
            ironduke::cow::ShadowTreeRoot nextRoot { };
            const auto st = ironduke::cow::removeShadow(ctx, root, key, nextRoot);
            if (refPresent[kIdx]) {
                if (st == ironduke::cow::TreeStatus::Ok) {
                    root             = nextRoot;
                    refPresent[kIdx] = false;
                    refVal[kIdx]     = 0ULL;
                    ++nextGen;
                }
            } else {
                assert(st == ironduke::cow::TreeStatus::NotFound);
            }
        } else {
            ironduke::cow::TransactionBatch batch { };
            assert(ironduke::cow::beginBatch(batch, nextGen - 1ULL, root.blockIdx) == ironduke::cow::BatchStatus::Ok);
            ironduke::cow::ShadowMutationContext ctx { &store, &alloc, nextGen - 1ULL, nextGen, &batch, true };
            ironduke::cow::ShadowTreeRoot tmpRoot { };
            const uint64_t freeBefore = ironduke::cow::freeBlockCount(alloc);
            const size_t countBefore  = store.count;
            const auto insRc          = ironduke::cow::insertShadow(ctx, root, { key, { 18ULL, kv, { } } }, tmpRoot);
            if (batch.state == ironduke::cow::BatchState::Active) {
                assert(ironduke::cow::abortBatch(batch, alloc) == ironduke::cow::BatchStatus::Ok);
            }
            if (insRc == ironduke::cow::TreeStatus::Ok) {
                assert(ironduke::cow::freeBlockCount(alloc) == freeBefore);
                assert(store.count == countBefore);
            }
        }

        for (size_t i = 0U; i < kKeys; ++i) {
            ironduke::cow::BTreeChildPtr found { };
            const auto lk = ironduke::cow::lookup(store, root, { 1ULL, static_cast<uint64_t>(i + 1U) }, found);
            if (refPresent[i]) {
                assert(lk == ironduke::cow::TreeStatus::Ok);
                assert(found.generation == refVal[i]);
            } else {
                assert(lk == ironduke::cow::TreeStatus::NotFound);
            }
        }
    }
    return 0;
}
