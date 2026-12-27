#include "ironduke/ipc/ServerLifecycle.hpp"
#include "ironduke/ipc/SmpServerDispatcher.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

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
            const auto st = ironduke::ipc::acquireLockOrdered(disp, w, rank);
            if (st == ironduke::ipc::DispatchStatus::Ok) {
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
            if (st == ironduke::ipc::DispatchStatus::Ok) {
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
    return 0;
}
