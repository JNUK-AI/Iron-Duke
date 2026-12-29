#include "ironduke/ipc/ServerLifecycle.hpp"
#include "ironduke/ipc/SmpServerDispatcher.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

namespace {

struct FuzzBlkMem {
    uint8_t bytes[256ULL * 4096ULL] { };
};

uint32_t fuzzBlkRead(void* ctx, uint64_t lba, uint32_t count, uint8_t* dst, size_t len) noexcept
{
    auto* m            = static_cast<FuzzBlkMem*>(ctx);
    const uint64_t off = lba * 512ULL;
    const size_t need  = static_cast<size_t>(count) * 512U;
    if ((len < need) || ((off + need) > sizeof(m->bytes))) {
        return 0U;
    }
    for (size_t i = 0U; i < need; ++i) {
        dst[i] = m->bytes[off + i];
    }
    return count;
}

uint32_t fuzzBlkWrite(void* ctx, uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept
{
    auto* m            = static_cast<FuzzBlkMem*>(ctx);
    const uint64_t off = lba * 512ULL;
    const size_t need  = static_cast<size_t>(count) * 512U;
    if ((len < need) || ((off + need) > sizeof(m->bytes))) {
        return 0U;
    }
    for (size_t i = 0U; i < need; ++i) {
        m->bytes[off + i] = src[i];
    }
    return count;
}

bool fuzzBlkFlush(void*) noexcept
{
    return true;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < 4U)) {
        return 0;
    }
    ironduke::ipc::SmpServerDispatcher disp { };
    size_t refReaders  = 0U;
    bool refCommitHeld = false;
    bool refFlushHeld  = false;
    bool refMounted    = false;
    ironduke::ipc::LockRank refRank[ironduke::ipc::kMaxWorkers] { };
    bool refRead[ironduke::ipc::kMaxWorkers] { };
    bool refCommit[ironduke::ipc::kMaxWorkers] { };
    bool refFlush[ironduke::ipc::kMaxWorkers] { };

    for (size_t pos = 0U; (pos + 2U) <= size; pos += 2U) {
        const uint8_t op = data[pos] % 4U;
        const size_t w   = static_cast<size_t>(data[pos + 1U] % ironduke::ipc::kMaxWorkers);
        const uint8_t rk = static_cast<uint8_t>((data[pos + 1U] / 4U) % 3U) + 1U;
        const auto rank  = static_cast<ironduke::ipc::LockRank>(rk);

        if (op == 0U) {
            const bool badOrder   = static_cast<uint8_t>(rank) <= static_cast<uint8_t>(refRank[w]);
            const size_t otherR   = refReaders - (refRead[w] ? 1U : 0U);
            const bool otherC     = refCommitHeld && !refCommit[w];
            const bool expectBusy = ((rank == ironduke::ipc::LockRank::ReadShared) && (refCommitHeld || refFlushHeld))
                || ((rank == ironduke::ipc::LockRank::CommitExclusive)
                    && (refCommitHeld || refFlushHeld || (otherR > 0U)))
                || ((rank == ironduke::ipc::LockRank::CheckpointFlush) && (refFlushHeld || otherC || (otherR > 0U)));
            const auto st = ironduke::ipc::acquireLockOrdered(disp, w, rank);
            if (badOrder) {
                assert(st == ironduke::ipc::DispatchStatus::LockOrderViolation);
            } else if (expectBusy) {
                assert(st == ironduke::ipc::DispatchStatus::Busy);
            } else {
                assert(st == ironduke::ipc::DispatchStatus::Ok);
                refRank[w] = rank;
                if (rank == ironduke::ipc::LockRank::ReadShared) {
                    refRead[w] = true;
                    ++refReaders;
                } else if (rank == ironduke::ipc::LockRank::CommitExclusive) {
                    refCommit[w]  = true;
                    refCommitHeld = true;
                } else {
                    refFlush[w]  = true;
                    refFlushHeld = true;
                }
            }
        } else if (op == 1U) {
            const auto st = ironduke::ipc::releaseLockOrdered(disp, w, rank);
            if (refRank[w] != rank) {
                assert(st == ironduke::ipc::DispatchStatus::LockOrderViolation);
            } else {
                assert(st == ironduke::ipc::DispatchStatus::Ok);
                if (rank == ironduke::ipc::LockRank::ReadShared) {
                    refRead[w] = false;
                    refRank[w] = ironduke::ipc::LockRank::None;
                    --refReaders;
                } else if (rank == ironduke::ipc::LockRank::CommitExclusive) {
                    refCommit[w]  = false;
                    refCommitHeld = false;
                    refRank[w]    = refRead[w] ? ironduke::ipc::LockRank::ReadShared : ironduke::ipc::LockRank::None;
                } else {
                    refFlush[w]  = false;
                    refFlushHeld = false;
                    refRank[w]   = refCommit[w]
                        ? ironduke::ipc::LockRank::CommitExclusive
                        : (refRead[w] ? ironduke::ipc::LockRank::ReadShared : ironduke::ipc::LockRank::None);
                }
            }
        } else {
            ironduke::ipc::DecodedIpcRequest req { };
            req.opcode    = (op == 2U) ? ironduke::ipc::IronDukeOp::MountVolume : ironduke::ipc::IronDukeOp::ReadBytes;
            const auto st = ironduke::ipc::dispatchRequest(disp, w, req);
            if (!refMounted && (op == 3U)) {
                assert(st == ironduke::ipc::DispatchStatus::NotMounted);
            }
            if ((op == 2U) && (st == ironduke::ipc::DispatchStatus::Ok)) {
                refMounted = true;
            }
        }
        assert(disp.activeReaders == refReaders);
        assert(disp.commitLockHeld == refCommitHeld);
        assert(disp.flushLockHeld == refFlushHeld);
        assert(disp.volumeMounted == refMounted);
        for (size_t i = 0U; i < ironduke::ipc::kMaxWorkers; ++i) {
            const ironduke::ipc::LockRank gotRank[1] = { disp.workers[i].heldRank };
            assert(gotRank[0] == refRank[i]);
        }
        if (disp.commitLockHeld || disp.flushLockHeld) {
            assert(disp.activeReaders <= 1U);
        }
    }

    // Exercise ServerLifecycle recovery and checkpoint root-digest preservation.
    static FuzzBlkMem mem { };
    for (size_t i = 0U; i < sizeof(mem.bytes); ++i) {
        mem.bytes[i] = 0U;
    }
    ironduke::ipc::BlkIpcAdapter adapter { &mem, 256ULL * 8ULL, &fuzzBlkRead, &fuzzBlkWrite, &fuzzBlkFlush, true,
        0ULL };
    ironduke::disk::SuperblockHeader initHdr { };
    initHdr.generation                 = 1ULL;
    initHdr.totalBlocks                = 256ULL;
    initHdr.subvolumeTreeRoot          = 18ULL;
    initHdr.activeBootSubvolId         = 1ULL;
    initHdr.subvolumeTreeRootDigest[0] = data[0];
    if (ironduke::disk::commitCheckpoint(adapter, 0ULL, initHdr, nullptr, 0U).status
        == ironduke::disk::CommitStatus::Ok) {
        ironduke::ipc::ServerLifecycle lc { };
        assert(ironduke::ipc::startAndRecover(lc, adapter) == ironduke::ipc::LifecycleStatus::Ok);
        assert(lc.subvolumeTreeRootDigest[0] == data[0]);
        assert(ironduke::ipc::shutdownCleanly(lc, adapter, 18ULL) == ironduke::ipc::LifecycleStatus::Ok);
        ironduke::ipc::ServerLifecycle lc2 { };
        assert(ironduke::ipc::startAndRecover(lc2, adapter) == ironduke::ipc::LifecycleStatus::Ok);
        assert(lc2.subvolumeTreeRootDigest[0] == data[0]);
        assert(lc2.activeBootSubvolId == 1ULL);
    }
    return 0;
}
