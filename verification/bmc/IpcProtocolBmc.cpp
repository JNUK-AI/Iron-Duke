// @esbmc-extra-flags: --unwind 16
#include "ironduke/ipc/BlkIpcAdapter.hpp"
#include "ironduke/ipc/IronDukeProtocol.hpp"
#include "ironduke/ipc/SharedBufferCodec.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned long long __VERIFIER_nondet_ulonglong(void);
extern "C" unsigned int __VERIFIER_nondet_uint(void);

using ironduke::ipc::BlkIpcAdapter;
using ironduke::ipc::DecodedIpcRequest;
using ironduke::ipc::encodeFrame;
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
using ironduke::ipc::kPathBytes;
using ironduke::ipc::kPayloadBytes;
using ironduke::ipc::SharedIpcFrame;

int main()
{
    // 1. Opcode validity stays strictly within [0x701, 0x7FF].
    const uint64_t rawOp = __VERIFIER_nondet_ulonglong();
    if (isValidIronDukeOp(rawOp)) {
        assert(rawOp >= kIronDukeOpMin);
        assert(rawOp <= kIronDukeOpMax);
    }
    assert(isMutatingIronDukeOp(IronDukeOp::WriteBytes));
    assert(!isMutatingIronDukeOp(IronDukeOp::ReadBytes));
    assert(isValidIronDukeOp(static_cast<uint64_t>(IronDukeOp::Shutdown)));

    // 2. SharedIpcFrame constants sum strictly to 8192 B.
    assert((kPathBytes + kPayloadBytes + kCredsTailBytes) == kFrameBytes);
    assert(kFrameBytes == 8192U);
    assert(kCredsTailBytes == 88U);

    // 3. Disconnected BlkIpcAdapter rejects reads, writes, and flushes fail-closed.
    BlkIpcAdapter adapter { };
    ironduke::disk::BlockBuffer buf { };
    assert(!adapter.isInitialised());
    assert(ironduke::ipc::readBlockIpc(adapter, { 0ULL }, buf) == ironduke::disk::TransferStatus::InvalidDevice);
    assert(ironduke::ipc::writeBlockIpc(adapter, { 0ULL }, buf) == ironduke::disk::TransferStatus::InvalidDevice);
    assert(!ironduke::ipc::flushIpc(adapter));
    uint8_t secBuf[512] { };
    assert(adapter.readSectors(0ULL, 1U, secBuf, sizeof(secBuf)) == 0U);
    assert(kBlkTransferSectors == 8U);
    assert(kBlkMaxTransferBytes == 7680U);

    // 4. SharedBufferCodec encodeFrame rejects invalid opcode fail-closed.
    ironduke::security::Digest256 authKey { };
    DecodedIpcRequest req { };
    req.opcode = static_cast<IronDukeOp>(0U);
    SharedIpcFrame frame { };
    assert(encodeFrame(authKey, req, nullptr, frame) == FrameStatus::InvalidOpcode);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
