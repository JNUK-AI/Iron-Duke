#include "ironduke/workspace/SnapshotSendReceive.hpp"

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
    authKey.bytes[0]  = 0x4DU;
    size_t deltaCount = 0U;
    (void)ironduke::workspace::validateStreamPacket(authKey, pkt, deltaCount);
    return 0;
}
