#include "ironduke/disk/CheckpointCommitter.hpp"
#include "ironduke/ipc/BlkIpcAdapter.hpp"
#include "ironduke/ipc/IronDukeProtocol.hpp"
#include "ironduke/ipc/ServerLifecycle.hpp"
#include "ironduke/ipc/SharedBufferCodec.hpp"
#include "ironduke/ipc/SmpServerDispatcher.hpp"

#include <gtest/gtest.h>

#include <cstring>
#include <memory>
#include <stdint.h>
#include <vector>

namespace {

using ironduke::disk::BlockBuffer;
using ironduke::disk::BlockIndex;
using ironduke::disk::CommitStatus;
using ironduke::disk::SuperblockHeader;
using ironduke::disk::TransferStatus;
using ironduke::ipc::acquireLockOrdered;
using ironduke::ipc::BlkIpcAdapter;
using ironduke::ipc::commitLiveCheckpoint;
using ironduke::ipc::DecodedIpcRequest;
using ironduke::ipc::decodeFrame;
using ironduke::ipc::dispatchRequest;
using ironduke::ipc::DispatchStatus;
using ironduke::ipc::encodeFrame;
using ironduke::ipc::flushIpc;
using ironduke::ipc::FrameStatus;
using ironduke::ipc::IronDukeOp;
using ironduke::ipc::isMutatingIronDukeOp;
using ironduke::ipc::isValidIronDukeOp;
using ironduke::ipc::kBlkMaxTransferBytes;
using ironduke::ipc::kBlkTransferSectors;
using ironduke::ipc::kCredsTailBytes;
using ironduke::ipc::kFrameBytes;
using ironduke::ipc::kIronDukeOpMax;
using ironduke::ipc::kIronDukeOpMin;
using ironduke::ipc::kMaxPendingRequests;
using ironduke::ipc::kMaxWorkers;
using ironduke::ipc::kPathBytes;
using ironduke::ipc::kPayloadBytes;
using ironduke::ipc::LifecycleStatus;
using ironduke::ipc::LockRank;
using ironduke::ipc::opRequiresVolumeMount;
using ironduke::ipc::readBlockIpc;
using ironduke::ipc::releaseLockOrdered;
using ironduke::ipc::ServerLifecycle;
using ironduke::ipc::ServerState;
using ironduke::ipc::SharedIpcFrame;
using ironduke::ipc::shutdownCleanly;
using ironduke::ipc::SmpServerDispatcher;
using ironduke::ipc::startAndRecover;
using ironduke::ipc::writeBlockIpc;
using ironduke::security::Digest256;

struct MockBlkBackend {
    std::vector<uint8_t> bytes;
    uint64_t totalSectors { 0ULL };
    bool failFlush { false };
    bool failWrite { false };

    explicit MockBlkBackend(uint64_t totalBlocks)
        : bytes(static_cast<size_t>(totalBlocks * ironduke::disk::kBlockBytes), 0U)
        , totalSectors(totalBlocks * ironduke::disk::kSectorsPerBlockU64)
    {
    }
};

BlkIpcAdapter makeAdapter(MockBlkBackend& backend, bool connected)
{
    BlkIpcAdapter adapter { };
    adapter.ctx          = &backend;
    adapter.totalSectors = backend.totalSectors;
    adapter.connected    = connected;
    adapter.readFn       = [](void* c, uint64_t lba, uint32_t count, uint8_t* dst, size_t len) noexcept -> uint32_t {
        MockBlkBackend* b  = static_cast<MockBlkBackend*>(c);
        const uint64_t off = lba * ironduke::disk::kSectorBytes;
        const size_t need  = static_cast<size_t>(count) * ironduke::disk::kSectorBytes;
        if ((len < need) || ((off + need) > b->bytes.size())) {
            return 0U;
        }
        std::memcpy(dst, b->bytes.data() + off, need);
        return count;
    };
    adapter.writeFn = [](void* c, uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept -> uint32_t {
        MockBlkBackend* b = static_cast<MockBlkBackend*>(c);
        if (b->failWrite) {
            return 0U;
        }
        const uint64_t off = lba * ironduke::disk::kSectorBytes;
        const size_t need  = static_cast<size_t>(count) * ironduke::disk::kSectorBytes;
        if ((len < need) || ((off + need) > b->bytes.size())) {
            return 0U;
        }
        std::memcpy(b->bytes.data() + off, src, need);
        return count;
    };
    adapter.flushFn = [](void* c) noexcept -> bool { return !static_cast<MockBlkBackend*>(c)->failFlush; };
    return adapter;
}

TEST(Phase011Unit, OpcodesAndSharedFrameCodecValidation)
{
    EXPECT_EQ(kIronDukeOpMin, 0x701ULL);
    EXPECT_EQ(kIronDukeOpMax, 0x7FFULL);
    EXPECT_TRUE(isValidIronDukeOp(static_cast<uint64_t>(IronDukeOp::MountVolume)));
    EXPECT_TRUE(isValidIronDukeOp(static_cast<uint64_t>(IronDukeOp::ScrubBatch)));
    EXPECT_TRUE(isValidIronDukeOp(static_cast<uint64_t>(IronDukeOp::Shutdown)));
    EXPECT_FALSE(isValidIronDukeOp(0x700ULL));
    EXPECT_FALSE(isValidIronDukeOp(0x710ULL));
    EXPECT_FALSE(isValidIronDukeOp(0x800ULL));
    EXPECT_TRUE(isMutatingIronDukeOp(IronDukeOp::WriteBytes));
    EXPECT_FALSE(isMutatingIronDukeOp(IronDukeOp::ReadBytes));
    EXPECT_FALSE(opRequiresVolumeMount(IronDukeOp::MountVolume));
    EXPECT_TRUE(opRequiresVolumeMount(IronDukeOp::ReadBytes));

    EXPECT_EQ(kPathBytes + kPayloadBytes + kCredsTailBytes, kFrameBytes);
    EXPECT_EQ(kMaxPendingRequests, 16U);

    Digest256 key { };
    key.bytes[0] = 0xAAU;
    DecodedIpcRequest req { };
    req.opcode        = IronDukeOp::WriteBytes;
    req.pathLen       = 9U;
    req.payloadLength = 5U;
    req.tail.uid      = 1000U;
    req.tail.gid      = 100U;
    req.tail.pid      = 42U;
    req.tail.tid      = 7U;
    std::memcpy(req.path, "/data.bin", 9U);
    const uint8_t payload[5] = { 'h', 'e', 'l', 'l', 'o' };

    auto frame = std::make_unique<SharedIpcFrame>();
    ASSERT_EQ(encodeFrame(key, req, payload, *frame), FrameStatus::Ok);
    DecodedIpcRequest out { };
    ASSERT_EQ(decodeFrame(key, *frame, out), FrameStatus::Ok);
    EXPECT_EQ(out.opcode, IronDukeOp::WriteBytes);
    EXPECT_EQ(out.pathLen, 9U);
    EXPECT_STREQ(out.path, "/data.bin");
    EXPECT_EQ(out.payloadLength, 5U);
    EXPECT_EQ(out.tail.uid, 1000U);
    EXPECT_EQ(out.tail.pid, 42U);

    // Reject oversized path, embedded null, oversized payload, and bad opcode.
    DecodedIpcRequest bad = req;
    bad.opcode            = static_cast<IronDukeOp>(0x755ULL);
    EXPECT_EQ(encodeFrame(key, bad, payload, *frame), FrameStatus::InvalidOpcode);
    bad         = req;
    bad.pathLen = kPathBytes;
    EXPECT_EQ(encodeFrame(key, bad, payload, *frame), FrameStatus::InvalidPath);
    bad         = req;
    bad.path[2] = '\0';
    EXPECT_EQ(encodeFrame(key, bad, payload, *frame), FrameStatus::InvalidPath);
    bad               = req;
    bad.payloadLength = static_cast<uint32_t>(kPayloadBytes + 1U);
    EXPECT_EQ(encodeFrame(key, bad, payload, *frame), FrameStatus::PayloadTooLarge);

    // Decode rejects non-terminated path and invalid opcode/payload length.
    ASSERT_EQ(encodeFrame(key, req, payload, *frame), FrameStatus::Ok);
    for (size_t i = 0U; i < kPathBytes; ++i) {
        frame->bytes[i] = 'a';
    }
    EXPECT_EQ(decodeFrame(key, *frame, out), FrameStatus::InvalidPath);
    const size_t tOff        = kPathBytes + kPayloadBytes;
    frame->bytes[tOff + 24U] = 0xFFU;
    frame->bytes[tOff + 25U] = 0xFFU;
    EXPECT_EQ(decodeFrame(key, *frame, out), FrameStatus::PayloadTooLarge);
    frame->bytes[tOff + 16U] = 0x00U;
    EXPECT_EQ(decodeFrame(key, *frame, out), FrameStatus::InvalidOpcode);
}

TEST(Phase011Integration, VfsToIronDukeToBlkLoopbackRoundTrip)
{
    MockBlkBackend backend(256ULL);
    BlkIpcAdapter adapter = makeAdapter(backend, true);
    EXPECT_EQ(kBlkTransferSectors, 8U);
    EXPECT_EQ(kBlkMaxTransferBytes, 7680U);

    // Reject oversized (> 7680 B) sector transfer.
    uint8_t big[8192] { };
    EXPECT_EQ(adapter.readSectors(0ULL, 16U, big, sizeof(big)), 0U);
    EXPECT_EQ(adapter.writeSectors(0ULL, 16U, big, sizeof(big)), 0U);

    BlockBuffer src { };
    BlockBuffer dst { };
    std::memset(src.bytes, 0x3CU, sizeof(src.bytes));
    ASSERT_EQ(writeBlockIpc(adapter, BlockIndex { 20ULL }, src), TransferStatus::Ok);
    ASSERT_TRUE(flushIpc(adapter));
    EXPECT_EQ(adapter.flushesIssued, 1ULL);
    ASSERT_EQ(readBlockIpc(adapter, BlockIndex { 20ULL }, dst), TransferStatus::Ok);
    EXPECT_EQ(std::memcmp(src.bytes, dst.bytes, sizeof(src.bytes)), 0);

    // Disconnected adapter rejects all calls fail-closed.
    BlkIpcAdapter disc = makeAdapter(backend, false);
    EXPECT_EQ(readBlockIpc(disc, BlockIndex { 20ULL }, dst), TransferStatus::InvalidDevice);
    EXPECT_EQ(writeBlockIpc(disc, BlockIndex { 20ULL }, src), TransferStatus::InvalidDevice);
    EXPECT_FALSE(flushIpc(disc));

    // Dispatch MountVolume -> WriteBytes -> ReadBytes -> Shutdown loopback.
    SmpServerDispatcher disp { };
    DecodedIpcRequest mountReq { };
    mountReq.opcode = IronDukeOp::MountVolume;
    DecodedIpcRequest readReq { };
    readReq.opcode = IronDukeOp::ReadBytes;
    DecodedIpcRequest writeReq { };
    writeReq.opcode = IronDukeOp::WriteBytes;
    DecodedIpcRequest stopReq { };
    stopReq.opcode = IronDukeOp::Shutdown;

    EXPECT_EQ(dispatchRequest(disp, 0U, readReq), DispatchStatus::NotMounted);
    EXPECT_EQ(dispatchRequest(disp, kMaxWorkers, mountReq), DispatchStatus::InvalidArgs);
    ASSERT_EQ(dispatchRequest(disp, 0U, mountReq), DispatchStatus::Ok);
    EXPECT_TRUE(disp.volumeMounted);
    ASSERT_EQ(dispatchRequest(disp, 1U, writeReq), DispatchStatus::Ok);
    ASSERT_EQ(dispatchRequest(disp, 2U, readReq), DispatchStatus::Ok);
    EXPECT_EQ(disp.workers[1].commitsCompleted, 1ULL);
    EXPECT_EQ(disp.workers[2].readsCompleted, 1ULL);
    ASSERT_EQ(dispatchRequest(disp, 0U, stopReq), DispatchStatus::Ok);
    EXPECT_FALSE(disp.volumeMounted);
}

TEST(Phase011System, SupervisedRestartRemountsLatestCheckpoint)
{
    MockBlkBackend backend(256ULL);
    BlkIpcAdapter adapter = makeAdapter(backend, true);
    SuperblockHeader sb1 { };
    sb1.generation        = 1ULL;
    sb1.totalBlocks       = 256ULL;
    sb1.subvolumeTreeRoot = 18ULL;
    ASSERT_EQ(ironduke::disk::commitCheckpoint(adapter, 0ULL, sb1, nullptr, 0U).status, CommitStatus::Ok);

    ServerLifecycle life { };
    ASSERT_EQ(startAndRecover(life, adapter), LifecycleStatus::Ok);
    EXPECT_EQ(life.state, ServerState::Mounted);
    EXPECT_EQ(life.mountedGeneration, 1ULL);
    ASSERT_EQ(commitLiveCheckpoint(life, adapter, 22ULL, nullptr, 0U), LifecycleStatus::Ok);
    EXPECT_EQ(life.mountedGeneration, 2ULL);
    ASSERT_EQ(shutdownCleanly(life, adapter, 25ULL), LifecycleStatus::Ok);
    EXPECT_EQ(life.state, ServerState::Stopped);

    // Simulate supervised restart recovering generation 3 cleanly.
    ServerLifecycle restarted { };
    ASSERT_EQ(startAndRecover(restarted, adapter), LifecycleStatus::Ok);
    EXPECT_EQ(restarted.mountedGeneration, 3ULL);
    EXPECT_EQ(restarted.rootTreeBlock, 25ULL);
}

TEST(Phase011Perf, FourWorkerConcurrentReadsAndLockOrder)
{
    SmpServerDispatcher disp { };
    disp.volumeMounted = true;
    for (size_t w = 0U; w < kMaxWorkers; ++w) {
        ASSERT_EQ(acquireLockOrdered(disp, w, LockRank::ReadShared), DispatchStatus::Ok);
    }
    EXPECT_EQ(disp.activeReaders, kMaxWorkers);
    // Writer waits while readers hold shared locks.
    EXPECT_EQ(acquireLockOrdered(disp, 0U, LockRank::CommitExclusive), DispatchStatus::Busy);
    // Lock rank inversion rejected.
    EXPECT_EQ(acquireLockOrdered(disp, 0U, LockRank::ReadShared), DispatchStatus::LockOrderViolation);
    EXPECT_EQ(releaseLockOrdered(disp, 0U, LockRank::CommitExclusive), DispatchStatus::LockOrderViolation);
    for (size_t w = 0U; w < kMaxWorkers; ++w) {
        ASSERT_EQ(releaseLockOrdered(disp, w, LockRank::ReadShared), DispatchStatus::Ok);
    }
    EXPECT_EQ(disp.activeReaders, 0U);
    ASSERT_EQ(acquireLockOrdered(disp, 0U, LockRank::CommitExclusive), DispatchStatus::Ok);
    EXPECT_EQ(acquireLockOrdered(disp, 1U, LockRank::ReadShared), DispatchStatus::Busy);
    ASSERT_EQ(acquireLockOrdered(disp, 0U, LockRank::CheckpointFlush), DispatchStatus::Ok);
    ASSERT_EQ(acquireLockOrdered(disp, 1U, LockRank::CheckpointFlush), DispatchStatus::Busy);
    ASSERT_EQ(releaseLockOrdered(disp, 0U, LockRank::CheckpointFlush), DispatchStatus::Ok);
    ASSERT_EQ(releaseLockOrdered(disp, 0U, LockRank::CommitExclusive), DispatchStatus::Ok);
    EXPECT_EQ(acquireLockOrdered(disp, kMaxWorkers, LockRank::ReadShared), DispatchStatus::InvalidArgs);
    EXPECT_EQ(releaseLockOrdered(disp, kMaxWorkers, LockRank::ReadShared), DispatchStatus::InvalidArgs);
}

TEST(Phase011Security, TamperedCredentialTailFailsClosed)
{
    Digest256 key { };
    key.bytes[0] = 0x55U;
    DecodedIpcRequest req { };
    req.opcode  = IronDukeOp::MutateNamespace;
    req.pathLen = 4U;
    std::memcpy(req.path, "/tmp", 4U);
    req.tail.uid = 1000U;
    auto frame   = std::make_unique<SharedIpcFrame>();
    ASSERT_EQ(encodeFrame(key, req, nullptr, *frame), FrameStatus::Ok);
    // Tamper uid in credential tail without updating keyed BLAKE3 tag.
    const size_t tOff       = kPathBytes + kPayloadBytes;
    frame->bytes[tOff]      = 0U;
    frame->bytes[tOff + 1U] = 0U;
    DecodedIpcRequest out { };
    EXPECT_EQ(decodeFrame(key, *frame, out), FrameStatus::InvalidCredsTail);
}

TEST(Phase011Fault, BlkDisconnectAndFlushFailureAbortCommit)
{
    MockBlkBackend backend(256ULL);
    BlkIpcAdapter adapter = makeAdapter(backend, true);
    ServerLifecycle emptyLife { };
    EXPECT_EQ(startAndRecover(emptyLife, adapter), LifecycleStatus::NoValidSuperblock);
    EXPECT_EQ(emptyLife.state, ServerState::Faulted);

    SuperblockHeader sb1 { };
    sb1.generation        = 1ULL;
    sb1.totalBlocks       = 256ULL;
    sb1.subvolumeTreeRoot = 18ULL;
    ASSERT_EQ(ironduke::disk::commitCheckpoint(adapter, 0ULL, sb1, nullptr, 0U).status, CommitStatus::Ok);

    ServerLifecycle life { };
    EXPECT_EQ(commitLiveCheckpoint(life, adapter, 19ULL, nullptr, 0U), LifecycleStatus::InvalidState);
    ASSERT_EQ(startAndRecover(life, adapter), LifecycleStatus::Ok);

    // Flush failure aborts commit and preserves previous mounted generation.
    backend.failFlush = true;
    EXPECT_FALSE(flushIpc(adapter));
    EXPECT_EQ(commitLiveCheckpoint(life, adapter, 30ULL, nullptr, 0U), LifecycleStatus::CheckpointFailed);
    EXPECT_EQ(life.mountedGeneration, 1ULL);
    EXPECT_EQ(life.rootTreeBlock, 18ULL);

    // Shutdown with failing flush enters Faulted state.
    EXPECT_EQ(shutdownCleanly(life, adapter, 30ULL), LifecycleStatus::CheckpointFailed);
    EXPECT_EQ(life.state, ServerState::Faulted);

    // Disconnected adapter returns DeviceError cleanly.
    BlkIpcAdapter disc = makeAdapter(backend, false);
    EXPECT_EQ(startAndRecover(life, disc), LifecycleStatus::DeviceError);
}

TEST(Phase011Security, CheckpointFlushMutualExclusionAndFieldPreservation)
{
    SmpServerDispatcher disp { };
    ASSERT_EQ(acquireLockOrdered(disp, 0U, LockRank::CommitExclusive), DispatchStatus::Ok);
    EXPECT_EQ(acquireLockOrdered(disp, 1U, LockRank::CheckpointFlush), DispatchStatus::Busy);
    ASSERT_EQ(acquireLockOrdered(disp, 0U, LockRank::CheckpointFlush), DispatchStatus::Ok);
    EXPECT_EQ(acquireLockOrdered(disp, 1U, LockRank::ReadShared), DispatchStatus::Busy);

    SmpServerDispatcher disp2 { };
    ASSERT_EQ(acquireLockOrdered(disp2, 0U, LockRank::ReadShared), DispatchStatus::Ok);
    EXPECT_EQ(acquireLockOrdered(disp2, 0U, LockRank::CommitExclusive), DispatchStatus::Ok);

    MockBlkBackend backend(256ULL);
    BlkIpcAdapter adapter = makeAdapter(backend, true);
    SuperblockHeader sb { };
    sb.generation         = 1ULL;
    sb.totalBlocks        = 256ULL;
    sb.flags              = 0x5AU;
    sb.subvolumeTreeRoot  = 18ULL;
    sb.extentTreeRoot     = 19ULL;
    sb.casTreeRoot        = 20ULL;
    sb.activeBootSubvolId = 7ULL;
    ASSERT_EQ(commitCheckpoint(adapter, 0ULL, sb, nullptr, 0U).status, CommitStatus::Ok);
    ServerLifecycle lc { };
    ASSERT_EQ(startAndRecover(lc, adapter), LifecycleStatus::Ok);
    ASSERT_EQ(shutdownCleanly(lc, adapter, 21ULL), LifecycleStatus::Ok);
    const ironduke::disk::RecoveryChoice rec = ironduke::disk::selectLatestValidSuperblock(adapter);
    ASSERT_EQ(rec.status, ironduke::disk::RecoveryStatus::Ok);
    EXPECT_EQ(rec.header.flags, 0x5AU);
    EXPECT_EQ(rec.header.extentTreeRoot, 19ULL);
    EXPECT_EQ(rec.header.casTreeRoot, 20ULL);
    EXPECT_EQ(rec.header.activeBootSubvolId, 7ULL);
    EXPECT_EQ(rec.header.subvolumeTreeRoot, 21ULL);
}

} // namespace
