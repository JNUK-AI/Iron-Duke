#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/disk/SuperblockRing.hpp"
#include "ironduke/disk/SuperblockWire.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

/// @brief Bounded libFuzzer entry point exercising geometry, ring, and superblock decoders.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size >= ironduke::disk::kEncodedBlockIndexBytes) {
        ironduke::disk::EncodedLe64 encoded { };
        std::memcpy(encoded.bytes, data, ironduke::disk::kEncodedBlockIndexBytes);
        ironduke::disk::BlockIndex outIndex { };
        (void)ironduke::disk::decodeBlockIndexLe64(encoded, { 1024ULL }, outIndex);
        ironduke::disk::BlockIndex slotBlock { };
        (void)ironduke::disk::slotBlockIndex({ 1024ULL }, static_cast<uint32_t>(data[0] & 0x07U), slotBlock);
    }
    if (size >= static_cast<size_t>(ironduke::disk::kBlockBytes)) {
        ironduke::disk::BlockBuffer raw { };
        std::memcpy(raw.bytes, data, static_cast<size_t>(ironduke::disk::kBlockBytes));
        ironduke::disk::SuperblockHeader decoded { };
        if (ironduke::disk::decodeSuperblock(raw, decoded)) {
            ironduke::disk::BlockBuffer roundTrip { };
            (void)ironduke::disk::encodeSuperblock(decoded, roundTrip);
        }
    }
    return 0;
}
