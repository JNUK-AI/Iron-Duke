#include "ironduke/ipc/IronDukeProtocol.hpp"
#include "ironduke/ipc/SharedBufferCodec.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ironduke::ipc::SharedIpcFrame frame { };
    const size_t copyLen = (size < ironduke::ipc::kFrameBytes) ? size : ironduke::ipc::kFrameBytes;
    for (size_t i = 0U; i < copyLen; ++i) {
        frame.bytes[i] = data[i];
    }
    ironduke::security::Digest256 key { };
    key.bytes[0] = 0x71U;
    ironduke::ipc::DecodedIpcRequest req { };
    const ironduke::ipc::FrameStatus rc = ironduke::ipc::decodeFrame(key, frame, req);
    if (rc == ironduke::ipc::FrameStatus::Ok) {
        assert(ironduke::ipc::isValidIronDukeOp(static_cast<uint64_t>(req.opcode)));
        assert(req.pathLen < ironduke::ipc::kPathBytes);
        assert(req.payloadLength <= ironduke::ipc::kPayloadBytes);
    }

    if (size >= 8U) {
        uint64_t rawOp = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            rawOp = rawOp | (static_cast<uint64_t>(data[b]) << (b * 8U));
        }
        if (ironduke::ipc::isValidIronDukeOp(rawOp)) {
            assert((rawOp >= ironduke::ipc::kIronDukeOpMin) && (rawOp <= ironduke::ipc::kIronDukeOpMax));
        }
    }
    return 0;
}
