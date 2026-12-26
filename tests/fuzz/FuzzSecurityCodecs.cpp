#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/ChaChaPolyAead.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/OnlineScrubber.hpp"
#include "ironduke/security/ReedSolomonParity.hpp"
#include "ironduke/security/SubvolumeKeyStore.hpp"
#include "ironduke/security/VolatileZeroiser.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    using ironduke::disk::BlockBuffer;
    using ironduke::security::AeadKey;
    using ironduke::security::AeadTag;
    using ironduke::security::BlockIdentity;
    using ironduke::security::computeBlockMerkleDigest;
    using ironduke::security::Digest256;
    using ironduke::security::encodeParity;
    using ironduke::security::hashBytes;
    using ironduke::security::kAeadKeyBytes;
    using ironduke::security::openBlock;
    using ironduke::security::ParentPointer;
    using ironduke::security::ParityConfig;
    using ironduke::security::reconstructShards;
    using ironduke::security::sealBlock;
    using ironduke::security::shredKeySlot;
    using ironduke::security::storeSubvolumeKey;
    using ironduke::security::StripeView;
    using ironduke::security::SubvolumeKeyStore;
    using ironduke::security::verifyBlock;
    using ironduke::security::volatileZero;

    const Digest256 digest = hashBytes(data, size);
    static_cast<void>(digest);

    if (size < 64U) {
        return 0;
    }

    AeadKey key { };
    for (size_t i = 0U; i < kAeadKeyBytes; ++i) {
        key.bytes[i] = data[i];
    }
    const BlockIdentity id {
        static_cast<uint64_t>(data[32] & 0x7FU) + 1ULL,
        static_cast<uint64_t>(data[33]),
        static_cast<uint64_t>(data[34] & 0x7FU) + 1ULL,
    };
    BlockBuffer plain { };
    const size_t copyLen = (size > sizeof(plain.bytes)) ? sizeof(plain.bytes) : size;
    for (size_t i = 0U; i < copyLen; ++i) {
        plain.bytes[i] = data[i];
    }
    BlockBuffer cipher { };
    BlockBuffer decoded { };
    AeadTag tag { };
    if (sealBlock(key, id, plain, cipher, tag)) {
        const bool ok = openBlock(key, id, cipher, tag, decoded);
        assert(ok);
        for (size_t i = 0U; i < 64U; ++i) {
            assert(decoded.bytes[i] == plain.bytes[i]);
        }
        AeadTag badTag = tag;
        badTag.bytes[data[36] % sizeof(badTag.bytes)] ^= 0xFFU;
        assert(!openBlock(key, id, cipher, badTag, decoded));
    }

    const ParentPointer ptr { id, computeBlockMerkleDigest(plain, id) };
    static_cast<void>(verifyBlock(cipher, ptr, id, decoded));

    BlockBuffer d0 = plain;
    BlockBuffer d1 = cipher;
    BlockBuffer p0 { };
    BlockBuffer p1 { };
    const ParityConfig cfg { 2U, 2U };
    StripeView view { };
    view.dataBlocks[0]    = &d0;
    view.dataBlocks[1]    = &d1;
    view.parityBlocks[0]  = &p0;
    view.parityBlocks[1]  = &p1;
    view.dataPresent[0]   = true;
    view.dataPresent[1]   = true;
    view.parityPresent[0] = false;
    view.parityPresent[1] = false;
    if (encodeParity(cfg, view, 64U) == ironduke::security::ParityStatus::Ok) {
        const BlockBuffer orig0 = d0;
        d0                      = BlockBuffer { };
        view.dataPresent[0]     = false;
        if ((data[37] & 2U) != 0U) {
            view.parityPresent[1] = false;
        }
        assert(reconstructShards(cfg, view, 64U) == ironduke::security::ParityStatus::Ok);
        for (size_t i = 0U; i < 64U; ++i) {
            assert(d0.bytes[i] == orig0.bytes[i]);
        }
    }

    SubvolumeKeyStore store { };
    static_cast<void>(storeSubvolumeKey(store, key, id.subvolumeId, key));
    static_cast<void>(shredKeySlot(store, id.subvolumeId));
    volatileZero(key.bytes, sizeof(key.bytes));
    return 0;
}
