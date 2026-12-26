#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/disk/SuperblockRing.hpp"
#include "ironduke/disk/SuperblockWire.hpp"

#include <assert.h>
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
        if (ironduke::disk::decodeBlockIndexLe64(encoded, { 1024ULL }, outIndex)) {
            assert(outIndex.value < 1024ULL);
        }
        ironduke::disk::BlockIndex slotBlock { };
        const uint32_t slot = static_cast<uint32_t>(data[0] & 0x07U);
        if (ironduke::disk::slotBlockIndex({ 1024ULL }, slot, slotBlock)) {
            assert(slot < ironduke::disk::kRingSlotCount);
            assert(slotBlock.value >= ironduke::disk::kBootPadBlocks);
            assert(slotBlock.value < 1024ULL);
        }
    }
    if (size >= static_cast<size_t>(ironduke::disk::kBlockBytes)) {
        ironduke::disk::BlockBuffer raw { };
        std::memcpy(raw.bytes, data, static_cast<size_t>(ironduke::disk::kBlockBytes));
        ironduke::disk::SuperblockHeader decoded { };
        if (ironduke::disk::decodeSuperblock(raw, decoded)) {
            assert(decoded.generation >= 1ULL);
            assert(decoded.formatVersion == ironduke::disk::kFormatVersion);
            assert(decoded.totalBlocks >= ironduke::disk::kMinVolumeBlocks);
            ironduke::disk::BlockBuffer roundTrip { };
            assert(ironduke::disk::encodeSuperblock(decoded, roundTrip));
            ironduke::disk::SuperblockHeader decoded2 { };
            assert(ironduke::disk::decodeSuperblock(roundTrip, decoded2));
            assert(decoded2.generation == decoded.generation);
            assert(decoded2.totalBlocks == decoded.totalBlocks);
        }
    }
    return 0;
}
