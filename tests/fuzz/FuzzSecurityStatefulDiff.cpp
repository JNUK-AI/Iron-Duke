#include "ironduke/security/OnlineScrubber.hpp"
#include "ironduke/security/SubvolumeKeyStore.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

namespace {

constexpr size_t kTrackedSubs = 4U;

struct RefSlot {
    bool active { false };
    bool shredded { false };
    uint64_t lastGen { 0ULL };
    ironduke::security::AeadKey key { };
};

struct FuzzScrubDevice {
    bool isInitialised() const noexcept
    {
        return true;
    }
    uint64_t sectorCount() const noexcept
    {
        return 2048ULL;
    }
    uint32_t sectorBytes() const noexcept
    {
        return 512U;
    }
    uint32_t readSectors(uint64_t, uint32_t count, uint8_t* dst, size_t len) const noexcept
    {
        if ((dst == nullptr) || (len < (static_cast<size_t>(count) * 512U))) {
            return 0U;
        }
        return count;
    }
    uint32_t writeSectors(uint64_t, uint32_t, const uint8_t*, size_t) noexcept
    {
        return 0U;
    }
    bool flush() noexcept
    {
        return true;
    }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < 4U)) {
        return 0;
    }
    ironduke::security::SubvolumeKeyStore store { };
    RefSlot ref[kTrackedSubs] { };
    uint64_t refNextGen = 1ULL;
    ironduke::security::AeadKey master { };
    master.bytes[0] = data[0];
    master.bytes[1] = 0x42U;

    size_t pos = 1U;
    while ((pos + 3U) <= size) {
        const uint8_t op   = data[pos] % 4U;
        const size_t idx   = static_cast<size_t>(data[pos + 1U] % kTrackedSubs);
        const uint64_t sub = static_cast<uint64_t>(idx + 1U);
        const uint8_t seed = data[pos + 2U];
        pos += 3U;

        if (op == 0U) {
            ironduke::security::AeadKey k { };
            k.bytes[0]    = seed;
            k.bytes[1]    = static_cast<uint8_t>(sub);
            const auto st = ironduke::security::storeSubvolumeKey(store, master, sub, k);
            if (ref[idx].shredded) {
                assert(st == ironduke::security::KeySlotStatus::Shredded);
            } else {
                assert(st == ironduke::security::KeySlotStatus::Ok);
                assert(store.nextWrapGeneration > refNextGen);
                assert(ref[idx].lastGen < store.nextWrapGeneration);
                ref[idx].active  = true;
                ref[idx].lastGen = store.nextWrapGeneration - 1ULL;
                ref[idx].key     = k;
                refNextGen       = store.nextWrapGeneration;
            }
        } else if (op == 1U) {
            ironduke::security::AeadKey out { };
            const auto st = ironduke::security::loadSubvolumeKey(store, master, sub, out);
            if (ref[idx].shredded) {
                assert(st == ironduke::security::KeySlotStatus::Shredded);
            } else if (ref[idx].active) {
                assert(st == ironduke::security::KeySlotStatus::Ok);
                for (size_t b = 0U; b < ironduke::security::kAeadKeyBytes; ++b) {
                    assert(out.bytes[b] == ref[idx].key.bytes[b]);
                }
            } else {
                assert(st == ironduke::security::KeySlotStatus::NotFound);
            }
        } else if (op == 2U) {
            const auto st = ironduke::security::shredKeySlot(store, sub);
            if (ref[idx].active || ref[idx].shredded) {
                assert(st == ironduke::security::KeySlotStatus::Ok);
                ref[idx].active   = false;
                ref[idx].shredded = true;
            } else {
                assert(st == ironduke::security::KeySlotStatus::NotFound);
            }
        } else {
            const auto st = ironduke::security::reclaimShreddedSlot(store, sub);
            if (ref[idx].shredded) {
                assert(st == ironduke::security::KeySlotStatus::Ok);
                ref[idx].shredded = false;
                ref[idx].active   = false;
            } else if (ref[idx].active) {
                assert(st == ironduke::security::KeySlotStatus::InvalidInput);
            } else {
                assert(st == ironduke::security::KeySlotStatus::NotFound);
            }
        }
    }
    // Verify OnlineScrubber refuses writes targeting protected boot-pad or superblock-ring blocks.
    FuzzScrubDevice scrubDev { };
    ironduke::disk::BlockBuffer blk { };
    ironduke::security::ScrubStripeDescriptor desc { };
    desc.parityConfig          = { 1U, 0U };
    desc.blocks.dataBlocks[0]  = &blk;
    desc.blocks.dataPresent[0] = true;
    desc.dataPhysicalBlocks[0] = static_cast<uint64_t>(data[0] % 18U);
    ironduke::security::ScrubBatchReport report { };
    assert(ironduke::security::scrubBatchOnDevice(scrubDev, &desc, 1U, report)
        == ironduke::security::ScrubOutcome::InvalidBatch);
    return 0;
}
