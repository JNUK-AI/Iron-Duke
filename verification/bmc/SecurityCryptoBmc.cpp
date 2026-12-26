// @esbmc-extra-flags: --unwind 36
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/ChaChaPolyAead.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/ReedSolomonParity.hpp"
#include "ironduke/security/VolatileZeroiser.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned long long __VERIFIER_nondet_ulonglong(void);
extern "C" unsigned int __VERIFIER_nondet_uint(void);
extern "C" unsigned char __VERIFIER_nondet_uchar(void);

using ironduke::disk::BlockBuffer;
using ironduke::disk::kMaxVolumeBlocks;
using ironduke::security::AeadNonce;
using ironduke::security::AeadTag;
using ironduke::security::accumulateScaledBlock;
using ironduke::security::BlockIdentity;
using ironduke::security::compressWords;
using ironduke::security::constantTimeDigestEqual;
using ironduke::security::deriveBlockNonce;
using ironduke::security::Digest256;
using ironduke::security::encodeParity;
using ironduke::security::gfMul;
using ironduke::security::isValidBlockIdentity;
using ironduke::security::kAeadTagBytes;
using ironduke::security::kBlake3BlockWords;
using ironduke::security::kBlake3CvWords;
using ironduke::security::kBlake3Iv;
using ironduke::security::kBlake3KeyedHash;
using ironduke::security::kBlake3Root;
using ironduke::security::kMaxAeadGeneration;
using ironduke::security::kMaxAeadSubvolumeId;
using ironduke::security::kMaxDataShards;
using ironduke::security::kMaxParityShards;
using ironduke::security::kMaxPoolShards;
using ironduke::security::ParentPointer;
using ironduke::security::ParityConfig;
using ironduke::security::ParityStatus;
using ironduke::security::reconstructShards;
using ironduke::security::ScrubbedBuffer;
using ironduke::security::StripeView;
using ironduke::security::validateParityConfig;
using ironduke::security::verifyIdentityAndDigest;
using ironduke::security::VerifyStatus;
using ironduke::security::verifyTagConstantTime;
using ironduke::security::zeroSpan;

int main()
{
    // 1. BLAKE3 compression determinism under identical symbolic word inputs.
    uint32_t msgWords[kBlake3BlockWords] { };
    msgWords[0] = __VERIFIER_nondet_uint();
    uint32_t cvA[kBlake3CvWords] { };
    uint32_t cvB[kBlake3CvWords] { };
    const uint32_t metaRoot[4] = { 0U, 0U, 4U, kBlake3Root };
    compressWords(kBlake3Iv, msgWords, metaRoot, cvA);
    compressWords(kBlake3Iv, msgWords, metaRoot, cvB);
    assert(cvA[0] == cvB[0]);
    assert(cvA[7] == cvB[7]);

    // 2. MerkleVerifier exact identity and digest gate.
    const BlockIdentity pId {
        __VERIFIER_nondet_ulonglong(),
        __VERIFIER_nondet_ulonglong(),
        __VERIFIER_nondet_ulonglong(),
    };
    const BlockIdentity aId {
        __VERIFIER_nondet_ulonglong(),
        __VERIFIER_nondet_ulonglong(),
        __VERIFIER_nondet_ulonglong(),
    };
    Digest256 pDig { };
    Digest256 aDig { };
    pDig.bytes[0] = __VERIFIER_nondet_uchar();
    aDig.bytes[0] = __VERIFIER_nondet_uchar();
    const ParentPointer ptr { pId, pDig };
    if (verifyIdentityAndDigest(ptr, aId, aDig) == VerifyStatus::Ok) {
        assert(isValidBlockIdentity(pId));
        assert(isValidBlockIdentity(aId));
        assert(pId.subvolumeId == aId.subvolumeId);
        assert(pId.blockIdx == aId.blockIdx);
        assert(pId.generation == aId.generation);
        assert(constantTimeDigestEqual(pDig, aDig));
    }

    // 3. ChaCha20-Poly1305 deterministic nonce derivation and tag rejection.
    AeadNonce nonce { };
    AeadNonce nonceRepeat { };
    if (deriveBlockNonce(pId, nonce)) {
        assert(pId.blockIdx < kMaxVolumeBlocks);
        assert(pId.generation >= 1ULL);
        assert(deriveBlockNonce(pId, nonceRepeat));
        assert(nonce.bytes[0] == nonceRepeat.bytes[0]);
        assert(nonce.bytes[11] == nonceRepeat.bytes[11]);
    }
    AeadTag t0 { };
    AeadTag t1 { };
    t0.bytes[0] = __VERIFIER_nondet_uchar();
    t1.bytes[0] = __VERIFIER_nondet_uchar();
    if (verifyTagConstantTime(t0, t1)) {
        assert(t0.bytes[0] == t1.bytes[0]);
    }
    static_assert(kAeadTagBytes == 16U);

    // 4. VolatileZeroiser scrubs all bytes unconditionally.
    ScrubbedBuffer<8> secret { };
    const uint8_t symByte = __VERIFIER_nondet_uchar();
    secret.bytes[0]       = symByte;
    secret.bytes[7]       = symByte;
    secret.scrub();
    assert(secret.bytes[0] == 0U);
    assert(secret.bytes[7] == 0U);
    uint8_t rawSpan[4] = { symByte, 1U, 2U, 3U };
    zeroSpan(rawSpan, sizeof(rawSpan));
    assert(rawSpan[0] == 0U);
    assert(rawSpan[3] == 0U);

    // 5. Reed-Solomon GF(256) algebra and 1-byte erasure recovery.
    const ParityConfig cfg { __VERIFIER_nondet_uchar(), __VERIFIER_nondet_uchar() };
    if (validateParityConfig(cfg)) {
        assert((cfg.dataShards >= 1U) && (cfg.dataShards <= kMaxDataShards));
        assert((cfg.parityShards >= 1U) && (cfg.parityShards <= kMaxParityShards));
        assert((static_cast<size_t>(cfg.dataShards) + static_cast<size_t>(cfg.parityShards)) <= kMaxPoolShards);
    }
    const uint8_t gx = __VERIFIER_nondet_uchar();
    const uint8_t gy = __VERIFIER_nondet_uchar();
    assert(gfMul(gx, 0U) == 0U);
    assert(gfMul(gx, 1U) == gx);
    assert(gfMul(gx, gy) == gfMul(gy, gx));
    uint8_t accDst[1] = { 0U };
    uint8_t accSrc[1] = { gx };
    accumulateScaledBlock(accDst, accSrc, gy, 1U);
    assert(accDst[0] == gfMul(gx, gy));

    BlockBuffer d0 { };
    BlockBuffer d1 { };
    BlockBuffer p0 { };
    d0.bytes[0] = gx;
    d1.bytes[0] = gy;
    const ParityConfig rsCfg { 2U, 1U };
    StripeView stripe { };
    stripe.dataBlocks[0]    = &d0;
    stripe.dataBlocks[1]    = &d1;
    stripe.parityBlocks[0]  = &p0;
    stripe.dataPresent[0]   = true;
    stripe.dataPresent[1]   = true;
    stripe.parityPresent[0] = false;
    assert(encodeParity(rsCfg, stripe, 1U) == ParityStatus::Ok);
    d0.bytes[0]           = 0U;
    stripe.dataPresent[0] = false;
    assert(reconstructShards(rsCfg, stripe, 1U) == ParityStatus::Ok);
    assert(d0.bytes[0] == gx);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
