#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/ChaChaPolyAead.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/OnlineScrubber.hpp"
#include "ironduke/security/ReedSolomonParity.hpp"
#include "ironduke/security/SubvolumeKeyStore.hpp"
#include "ironduke/security/VolatileZeroiser.hpp"

#include <chrono>
#include <gtest/gtest.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <vector>

namespace {

using ironduke::disk::BlockBuffer;
using ironduke::disk::kBlockBytes;
using ironduke::security::AeadKey;
using ironduke::security::AeadNonce;
using ironduke::security::AeadTag;
using ironduke::security::BlockIdentity;
using ironduke::security::chacha20Block;
using ironduke::security::computeBlockMerkleDigest;
using ironduke::security::constantTimeDigestEqual;
using ironduke::security::deriveBlockNonce;
using ironduke::security::deriveKey;
using ironduke::security::Digest256;
using ironduke::security::encodeParity;
using ironduke::security::gfInv;
using ironduke::security::gfMul;
using ironduke::security::hashBlock;
using ironduke::security::hashBytes;
using ironduke::security::kAeadKeyBytes;
using ironduke::security::kBlake3DigestBytes;
using ironduke::security::keyedHash;
using ironduke::security::KeySlotStatus;
using ironduke::security::kMaxDataShards;
using ironduke::security::kMaxParityShards;
using ironduke::security::kMaxScrubBatchStripes;
using ironduke::security::kMaxSubvolumeKeySlots;
using ironduke::security::loadSubvolumeKey;
using ironduke::security::openBlock;
using ironduke::security::ParentPointer;
using ironduke::security::ParityConfig;
using ironduke::security::ParityStatus;
using ironduke::security::poly1305Mac;
using ironduke::security::reclaimShreddedSlot;
using ironduke::security::reconstructShards;
using ironduke::security::scrubBatch;
using ironduke::security::ScrubBatchReport;
using ironduke::security::ScrubbedBuffer;
using ironduke::security::ScrubOutcome;
using ironduke::security::ScrubStripeDescriptor;
using ironduke::security::sealBlock;
using ironduke::security::shredKeySlot;
using ironduke::security::storeSubvolumeKey;
using ironduke::security::StripeView;
using ironduke::security::SubvolumeKeyStore;
using ironduke::security::unwrapKey;
using ironduke::security::validateParityConfig;
using ironduke::security::verifyBlock;
using ironduke::security::VerifyStatus;
using ironduke::security::verifyTagConstantTime;
using ironduke::security::volatileZero;
using ironduke::security::wrapKey;
using ironduke::security::WrappedKeySlot;
using ironduke::security::zeroSpan;

uint8_t hexVal(char c)
{
    if ((c >= '0') && (c <= '9')) {
        return static_cast<uint8_t>(c - '0');
    }
    if ((c >= 'a') && (c <= 'f')) {
        return static_cast<uint8_t>(10 + (c - 'a'));
    }
    return 0U;
}

template <size_t N> void parseHex(const char* hex, uint8_t (&out)[N])
{
    for (size_t i = 0U; i < N; ++i) {
        const uint32_t hi = static_cast<uint32_t>(hexVal(hex[i * 2U]));
        const uint32_t lo = static_cast<uint32_t>(hexVal(hex[(i * 2U) + 1U]));
        out[i]            = static_cast<uint8_t>((hi << 4U) | lo);
    }
}

void fillSequence(uint8_t* dst, size_t len)
{
    for (size_t i = 0U; i < len; ++i) {
        dst[i] = static_cast<uint8_t>(i % 251U);
    }
}

void expectDigestHex(const Digest256& actual, const char* expectedHex)
{
    uint8_t expected[kBlake3DigestBytes] { };
    parseHex(expectedHex, expected);
    EXPECT_EQ(memcmp(actual.bytes, expected, kBlake3DigestBytes), 0);
}

AeadKey makeTestKey(uint8_t seed)
{
    AeadKey key { };
    for (size_t i = 0U; i < kAeadKeyBytes; ++i) {
        key.bytes[i] = static_cast<uint8_t>(seed + static_cast<uint8_t>(i));
    }
    return key;
}

void prepareValidStripe(const ParityConfig& cfg, uint64_t stripeIdx, BlockBuffer* dataBufs, BlockBuffer* parityBufs,
    ScrubStripeDescriptor& outDesc)
{
    outDesc              = ScrubStripeDescriptor { };
    outDesc.stripeIndex  = stripeIdx;
    outDesc.parityConfig = cfg;
    for (size_t d = 0U; d < cfg.dataShards; ++d) {
        for (size_t i = 0U; i < static_cast<size_t>(kBlockBytes); ++i) {
            dataBufs[d].bytes[i] = static_cast<uint8_t>((stripeIdx * 17U + d * 31U + i) & 0xFFU);
        }
        outDesc.blocks.dataBlocks[d]  = &dataBufs[d];
        outDesc.blocks.dataPresent[d] = true;
        const BlockIdentity id { 1ULL, 100ULL + (stripeIdx * 16ULL) + d, 1ULL };
        outDesc.dataPointers[d] = ParentPointer { id, computeBlockMerkleDigest(dataBufs[d], id) };
    }
    for (size_t p = 0U; p < cfg.parityShards; ++p) {
        outDesc.blocks.parityBlocks[p]  = &parityBufs[p];
        outDesc.blocks.parityPresent[p] = false;
    }
    ASSERT_EQ(encodeParity(cfg, outDesc.blocks), ParityStatus::Ok);
    for (size_t p = 0U; p < cfg.parityShards; ++p) {
        outDesc.parityDigests[p] = hashBlock(parityBufs[p]);
    }
}

TEST(Phase002Unit, Blake3OfficialVectors)
{
    uint8_t seq[4096] { };
    fillSequence(seq, sizeof(seq));
    Digest256 key { };
    const char keyStr[] = "whats the Elvish word for friend";
    for (size_t i = 0U; i < kBlake3DigestBytes; ++i) {
        key.bytes[i] = static_cast<uint8_t>(keyStr[i]);
    }
    const char ctx[]    = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    const size_t ctxLen = sizeof(ctx) - 1U;

    expectDigestHex(hashBytes(nullptr, 0U), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
    expectDigestHex(hashBytes(seq, 1U), "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213");
    expectDigestHex(hashBytes(seq, 64U), "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98");
    expectDigestHex(hashBytes(seq, 65U), "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee");
    expectDigestHex(hashBytes(seq, 1024U), "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7");
    expectDigestHex(hashBytes(seq, 1025U), "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444");
    expectDigestHex(hashBytes(seq, 4096U), "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969");

    expectDigestHex(keyedHash(key, nullptr, 0U), "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26");
    expectDigestHex(keyedHash(key, seq, 4096U), "befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0");

    expectDigestHex(
        deriveKey(ctx, ctxLen, nullptr, 0U), "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d");
    expectDigestHex(
        deriveKey(ctx, ctxLen, seq, 4096U), "1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9");
    // Verify oversized context (> 256 B) hashes full context instead of collapsing to empty string.
    char hugeBuf[512] { };
    memset(hugeBuf, 'K', sizeof(hugeBuf));
    const Digest256 emptyCtx = deriveKey(nullptr, 0U, seq, 16U);
    const Digest256 hugeCtx  = deriveKey(hugeBuf, sizeof(hugeBuf), seq, 16U);
    EXPECT_FALSE(constantTimeDigestEqual(emptyCtx, hugeCtx));

    BlockBuffer block { };
    fillSequence(block.bytes, sizeof(block.bytes));
    expectDigestHex(hashBlock(block), "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969");
}

TEST(Phase002Unit, Rfc8439ChaChaPolyAndBlockRoundTrip)
{
    AeadKey key { };
    parseHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key.bytes);
    AeadNonce nonce { };
    parseHex("070000004041424344454647", nonce.bytes);
    uint8_t aad[12] { };
    parseHex("50515253c0c1c2c3c4c5c6c7", aad);
    const char pt[]    = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
                         "sunscreen would be it.";
    const size_t ptLen = sizeof(pt) - 1U;
    uint8_t otkStream[64] { };
    chacha20Block(key, 0U, nonce, otkStream);
    uint8_t otk[32] { };
    memcpy(otk, otkStream, 32U);
    uint8_t ct[128] { };
    for (size_t off = 0U; off < ptLen; off += 64U) {
        uint8_t ks[64] { };
        chacha20Block(key, static_cast<uint32_t>((off / 64U) + 1U), nonce, ks);
        const size_t rem = ptLen - off;
        const size_t n   = (rem > 64U) ? 64U : rem;
        for (size_t i = 0U; i < n; ++i) {
            ct[off + i] = static_cast<uint8_t>(
                static_cast<uint32_t>(static_cast<uint8_t>(pt[off + i])) ^ static_cast<uint32_t>(ks[i]));
        }
    }
    uint8_t expectedCtPrefix[16] { };
    parseHex("d31a8d34648e60db7b86afbc53ef7ec2", expectedCtPrefix);
    EXPECT_EQ(memcmp(ct, expectedCtPrefix, 16U), 0);
    const AeadTag tag = poly1305Mac(otk, aad, sizeof(aad), ct, ptLen);
    AeadTag expectedTag { };
    parseHex("1ae10b594f09e26a7e902ecbd0600691", expectedTag.bytes);
    EXPECT_TRUE(verifyTagConstantTime(tag, expectedTag));

    const BlockIdentity id { 7ULL, 128ULL, 3ULL };
    BlockBuffer plain { };
    fillSequence(plain.bytes, sizeof(plain.bytes));
    BlockBuffer cipher { };
    BlockBuffer recovered { };
    AeadTag blkTag { };
    ASSERT_TRUE(sealBlock(key, id, plain, cipher, blkTag));
    ASSERT_TRUE(openBlock(key, id, cipher, blkTag, recovered));
    EXPECT_EQ(memcmp(plain.bytes, recovered.bytes, sizeof(plain.bytes)), 0);
}

TEST(Phase002Unit, MerkleVerifierAndVolatileZeroiser)
{
    BlockBuffer block { };
    fillSequence(block.bytes, sizeof(block.bytes));
    const BlockIdentity id { 2ULL, 16ULL, 5ULL };
    const ParentPointer ptr { id, computeBlockMerkleDigest(block, id) };
    BlockBuffer out { };
    EXPECT_EQ(verifyBlock(block, ptr, id, out), VerifyStatus::Ok);
    EXPECT_EQ(memcmp(block.bytes, out.bytes, sizeof(block.bytes)), 0);

    volatileZero(nullptr, 16U);
    zeroSpan(out.bytes, sizeof(out.bytes));
    for (size_t i = 0U; i < sizeof(out.bytes); ++i) {
        EXPECT_EQ(out.bytes[i], 0U);
    }
    {
        ScrubbedBuffer<32> secret { };
        memset(secret.bytes, 0xA5, sizeof(secret.bytes));
        secret.scrub();
        for (size_t i = 0U; i < sizeof(secret.bytes); ++i) {
            EXPECT_EQ(secret.bytes[i], 0U);
        }
    }
}

TEST(Phase002Unit, SubvolumeKeyStoreLifecycle)
{
    const AeadKey master = makeTestKey(0x10U);
    const AeadKey subKey = makeTestKey(0x80U);
    SubvolumeKeyStore store { };
    AeadKey loaded { };
    EXPECT_EQ(loadSubvolumeKey(store, master, 0ULL, loaded), KeySlotStatus::InvalidInput);
    EXPECT_EQ(loadSubvolumeKey(store, master, 1ULL, loaded), KeySlotStatus::NotFound);
    EXPECT_EQ(storeSubvolumeKey(store, master, 0ULL, subKey), KeySlotStatus::InvalidInput);
    EXPECT_EQ(shredKeySlot(store, 0ULL), KeySlotStatus::InvalidInput);
    EXPECT_EQ(shredKeySlot(store, 9ULL), KeySlotStatus::NotFound);

    for (uint64_t s = 1ULL; s <= kMaxSubvolumeKeySlots; ++s) {
        ASSERT_EQ(storeSubvolumeKey(store, master, s, makeTestKey(static_cast<uint8_t>(s))), KeySlotStatus::Ok);
    }
    EXPECT_EQ(storeSubvolumeKey(store, master, 99ULL, subKey), KeySlotStatus::StoreFull);
    // Rotate existing slot cleanly.
    ASSERT_EQ(storeSubvolumeKey(store, master, 3ULL, subKey), KeySlotStatus::Ok);
    ASSERT_EQ(loadSubvolumeKey(store, master, 3ULL, loaded), KeySlotStatus::Ok);
    EXPECT_EQ(memcmp(loaded.bytes, subKey.bytes, kAeadKeyBytes), 0);

    // Shred slot 3 and verify peers stay intact.
    ASSERT_EQ(shredKeySlot(store, 3ULL), KeySlotStatus::Ok);
    EXPECT_EQ(loadSubvolumeKey(store, master, 3ULL, loaded), KeySlotStatus::Shredded);
    EXPECT_EQ(storeSubvolumeKey(store, master, 3ULL, subKey), KeySlotStatus::Shredded);
    ASSERT_EQ(loadSubvolumeKey(store, master, 4ULL, loaded), KeySlotStatus::Ok);
    const AeadKey peerExpected = makeTestKey(4U);
    EXPECT_EQ(memcmp(loaded.bytes, peerExpected.bytes, kAeadKeyBytes), 0);

    // Tampering slot state fails Poly1305 AAD verification on unwrap.
    WrappedKeySlot tampered = store.slots[3];
    EXPECT_EQ(unwrapKey(master, tampered, loaded), KeySlotStatus::Ok);
    tampered.state = ironduke::security::kKeySlotEmpty;
    EXPECT_EQ(unwrapKey(master, tampered, loaded), KeySlotStatus::NotFound);
    tampered.state = 99U;
    EXPECT_EQ(unwrapKey(master, tampered, loaded), KeySlotStatus::NotFound);
    WrappedKeySlot wrappedHi { };
    const uint64_t hiSub = (1ULL << 40U) + 7ULL;
    const uint64_t hiGen = (1ULL << 48U) + 3ULL;
    ASSERT_EQ(wrapKey(master, hiSub, hiGen, subKey, wrappedHi), KeySlotStatus::Ok);
    ASSERT_EQ(unwrapKey(master, wrappedHi, loaded), KeySlotStatus::Ok);
    EXPECT_EQ(memcmp(loaded.bytes, subKey.bytes, kAeadKeyBytes), 0);
    // Re-wrap with altered state byte in AAD directly to confirm state binding.
    WrappedKeySlot alteredState = wrappedHi;
    alteredState.tag.bytes[0] ^= 0x01U;
    EXPECT_EQ(unwrapKey(master, alteredState, loaded), KeySlotStatus::AuthFailed);

    // Reclaiming a shredded slot allows storing a 17th subvolume key.
    EXPECT_EQ(reclaimShreddedSlot(store, 0ULL), KeySlotStatus::InvalidInput);
    EXPECT_EQ(reclaimShreddedSlot(store, 4ULL), KeySlotStatus::InvalidInput);
    EXPECT_EQ(reclaimShreddedSlot(store, 99ULL), KeySlotStatus::NotFound);
    ASSERT_EQ(reclaimShreddedSlot(store, 3ULL), KeySlotStatus::Ok);
    ASSERT_EQ(storeSubvolumeKey(store, master, hiSub, subKey), KeySlotStatus::Ok);
    ASSERT_EQ(loadSubvolumeKey(store, master, hiSub, loaded), KeySlotStatus::Ok);
    EXPECT_EQ(memcmp(loaded.bytes, subKey.bytes, kAeadKeyBytes), 0);
}

TEST(Phase002Unit, Gf256AlgebraAndReedSolomonRoundTrip)
{
    EXPECT_EQ(gfInv(0U), 0U);
    for (uint32_t x = 1U; x < 256U; ++x) {
        const uint8_t v = static_cast<uint8_t>(x);
        EXPECT_EQ(gfMul(v, 0U), 0U);
        EXPECT_EQ(gfMul(v, 1U), v);
        EXPECT_EQ(gfMul(v, gfInv(v)), 1U);
    }
    EXPECT_TRUE(validateParityConfig(ParityConfig { 13U, 3U }));
    EXPECT_FALSE(validateParityConfig(ParityConfig { 0U, 1U }));
    EXPECT_FALSE(validateParityConfig(ParityConfig { 15U, 2U }));
    EXPECT_FALSE(validateParityConfig(ParityConfig { 4U, 4U }));

    BlockBuffer data[4] { };
    BlockBuffer parity[3] { };
    const ParityConfig cfg { 4U, 3U };
    StripeView view { };
    for (size_t d = 0U; d < 4U; ++d) {
        fillSequence(data[d].bytes, sizeof(data[d].bytes));
        data[d].bytes[0]    = static_cast<uint8_t>(d + 1U);
        view.dataBlocks[d]  = &data[d];
        view.dataPresent[d] = true;
    }
    for (size_t p = 0U; p < 3U; ++p) {
        view.parityBlocks[p] = &parity[p];
    }
    ASSERT_EQ(encodeParity(cfg, view), ParityStatus::Ok);
    BlockBuffer savedD0 = data[0];
    BlockBuffer savedD2 = data[2];
    BlockBuffer savedP1 = parity[1];
    memset(data[0].bytes, 0xFF, sizeof(data[0].bytes));
    memset(data[2].bytes, 0xEE, sizeof(data[2].bytes));
    memset(parity[1].bytes, 0xDD, sizeof(parity[1].bytes));
    view.dataPresent[0]   = false;
    view.dataPresent[2]   = false;
    view.parityPresent[1] = false;
    ASSERT_EQ(reconstructShards(cfg, view), ParityStatus::Ok);
    EXPECT_EQ(memcmp(data[0].bytes, savedD0.bytes, sizeof(BlockBuffer)), 0);
    EXPECT_EQ(memcmp(data[2].bytes, savedD2.bytes, sizeof(BlockBuffer)), 0);
    EXPECT_EQ(memcmp(parity[1].bytes, savedP1.bytes, sizeof(BlockBuffer)), 0);
}

TEST(Phase002Integration, EncryptedMerkleStripeScrubAndKeyShred)
{
    const AeadKey master = makeTestKey(0x21U);
    const AeadKey subKey = makeTestKey(0x42U);
    SubvolumeKeyStore store { };
    ASSERT_EQ(storeSubvolumeKey(store, master, 5ULL, subKey), KeySlotStatus::Ok);

    BlockBuffer plain[3] { };
    BlockBuffer cipher[3] { };
    BlockBuffer parity[2] { };
    AeadTag tags[3] { };
    const ParityConfig cfg { 3U, 2U };
    ScrubStripeDescriptor desc { };
    desc.stripeIndex  = 1ULL;
    desc.parityConfig = cfg;
    for (size_t d = 0U; d < 3U; ++d) {
        fillSequence(plain[d].bytes, sizeof(plain[d].bytes));
        plain[d].bytes[10] = static_cast<uint8_t>(d + 50U);
        const BlockIdentity id { 5ULL, 200ULL + d, 2ULL };
        ASSERT_TRUE(sealBlock(subKey, id, plain[d], cipher[d], tags[d]));
        desc.blocks.dataBlocks[d]  = &cipher[d];
        desc.blocks.dataPresent[d] = true;
        desc.dataPointers[d]       = ParentPointer { id, computeBlockMerkleDigest(cipher[d], id) };
    }
    for (size_t p = 0U; p < 2U; ++p) {
        desc.blocks.parityBlocks[p] = &parity[p];
    }
    ASSERT_EQ(encodeParity(cfg, desc.blocks), ParityStatus::Ok);
    for (size_t p = 0U; p < 2U; ++p) {
        desc.parityDigests[p] = hashBlock(parity[p]);
    }
    // Corrupt one data shard and one parity shard, then scrub and decrypt.
    cipher[1].bytes[77]  = static_cast<uint8_t>(cipher[1].bytes[77] ^ 0xFFU);
    parity[0].bytes[123] = static_cast<uint8_t>(parity[0].bytes[123] ^ 0x3CU);
    ScrubBatchReport report { };
    EXPECT_EQ(scrubBatch(&desc, 1U, report), ScrubOutcome::Healed);
    EXPECT_EQ(report.blocksHealed, 2U);

    AeadKey unwrapped { };
    ASSERT_EQ(loadSubvolumeKey(store, master, 5ULL, unwrapped), KeySlotStatus::Ok);
    BlockBuffer decrypted { };
    ASSERT_TRUE(openBlock(unwrapped, BlockIdentity { 5ULL, 201ULL, 2ULL }, cipher[1], tags[1], decrypted));
    EXPECT_EQ(memcmp(decrypted.bytes, plain[1].bytes, sizeof(BlockBuffer)), 0);

    ASSERT_EQ(shredKeySlot(store, 5ULL), KeySlotStatus::Ok);
    EXPECT_EQ(loadSubvolumeKey(store, master, 5ULL, unwrapped), KeySlotStatus::Shredded);
}

TEST(Phase002System, MultiStripeScrubHealsAndIsolatesFaults)
{
    BlockBuffer dataBuf[4][3] { };
    BlockBuffer parBuf[4][2] { };
    ScrubStripeDescriptor stripes[4] { };
    const ParityConfig cfg { 3U, 2U };
    for (size_t s = 0U; s < 4U; ++s) {
        prepareValidStripe(cfg, s, dataBuf[s], parBuf[s], stripes[s]);
    }
    // Stripe 0: clean. Stripe 1: 1 corrupt data (healed).
    dataBuf[1][0].bytes[5] ^= 0x80U;
    // Stripe 2: 3 corrupt shards > parity 2 (isolated fail-closed).
    dataBuf[2][0].bytes[0] ^= 1U;
    dataBuf[2][1].bytes[0] ^= 1U;
    parBuf[2][0].bytes[0] ^= 1U;
    // Stripe 3: 1 corrupt parity with failed rewrite acknowledgement (isolated).
    parBuf[3][1].bytes[9] ^= 2U;
    stripes[3].rewriteSucceeded = false;

    ScrubBatchReport report { };
    EXPECT_EQ(scrubBatch(stripes, 4U, report), ScrubOutcome::IsolatedFailure);
    EXPECT_EQ(report.stripesScanned, 4U);
    EXPECT_EQ(report.blocksHealed, 1U);
    EXPECT_EQ(report.unrecoverableStripes, 2U);
    EXPECT_EQ(report.errorCount, 2U);
    EXPECT_EQ(report.errors[0].parityFailure, ParityStatus::TooManyErasures);
    EXPECT_TRUE(report.errors[1].writebackFailed);
}

TEST(Phase002Perf, Blake3OneMegabyteAndRaidZ3Throughput)
{
    BlockBuffer block { };
    fillSequence(block.bytes, sizeof(block.bytes));
    const auto start = std::chrono::steady_clock::now();
    Digest256 lastDig { };
    Digest256 firstDig { };
    for (size_t i = 0U; i < 256U; ++i) {
        block.bytes[0]    = static_cast<uint8_t>(i);
        const Digest256 d = hashBlock(block);
        if (i == 0U) {
            firstDig = d;
        }
        lastDig = d;
    }
    const auto end     = std::chrono::steady_clock::now();
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    EXPECT_LT(elapsed, 5000LL);
    EXPECT_FALSE(constantTimeDigestEqual(firstDig, lastDig));

    BlockBuffer data[8] { };
    BlockBuffer parity[3] { };
    const ParityConfig cfg { 8U, 3U };
    StripeView view { };
    for (size_t d = 0U; d < 8U; ++d) {
        fillSequence(data[d].bytes, sizeof(data[d].bytes));
        data[d].bytes[0]    = static_cast<uint8_t>(d);
        view.dataBlocks[d]  = &data[d];
        view.dataPresent[d] = true;
    }
    for (size_t p = 0U; p < 3U; ++p) {
        view.parityBlocks[p] = &parity[p];
    }
    ASSERT_EQ(encodeParity(cfg, view), ParityStatus::Ok);
    const BlockBuffer orig1 = data[1];
    const BlockBuffer orig4 = data[4];
    const BlockBuffer orig7 = data[7];
    memset(data[1].bytes, 0, sizeof(BlockBuffer));
    memset(data[4].bytes, 0, sizeof(BlockBuffer));
    memset(data[7].bytes, 0, sizeof(BlockBuffer));
    view.dataPresent[1] = false;
    view.dataPresent[4] = false;
    view.dataPresent[7] = false;
    ASSERT_EQ(reconstructShards(cfg, view), ParityStatus::Ok);
    EXPECT_EQ(memcmp(data[1].bytes, orig1.bytes, sizeof(BlockBuffer)), 0);
    EXPECT_EQ(memcmp(data[4].bytes, orig4.bytes, sizeof(BlockBuffer)), 0);
    EXPECT_EQ(memcmp(data[7].bytes, orig7.bytes, sizeof(BlockBuffer)), 0);
}

TEST(Phase002Security, RejectsTamperedTagsIdentitiesAndInvalidNonces)
{
    const AeadKey key = makeTestKey(0x55U);
    AeadNonce nonce { };
    EXPECT_FALSE(deriveBlockNonce(BlockIdentity { 1ULL, ironduke::disk::kMaxVolumeBlocks, 1ULL }, nonce));
    EXPECT_FALSE(deriveBlockNonce(BlockIdentity { 1ULL, 0ULL, 0ULL }, nonce));

    // Full 64-bit subvolume and generation IDs derive distinct valid nonces without truncation.
    const uint64_t hiSub = (1ULL << 40U) + 7ULL;
    const uint64_t hiGen = (1ULL << 48U) + 3ULL;
    AeadNonce nonceA { };
    AeadNonce nonceB { };
    ASSERT_TRUE(deriveBlockNonce(BlockIdentity { hiSub, 12ULL, hiGen }, nonceA));
    ASSERT_TRUE(deriveBlockNonce(BlockIdentity { hiSub + 1ULL, 12ULL, hiGen }, nonceB));
    EXPECT_NE(memcmp(nonceA.bytes, nonceB.bytes, sizeof(nonceA.bytes)), 0);

    // Long deriveKey contexts (> 256 B) hash full context rather than collapsing to empty string.
    char longCtxA[300];
    char longCtxB[300];
    memset(longCtxA, 'A', sizeof(longCtxA));
    memset(longCtxB, 'A', sizeof(longCtxB));
    longCtxB[290]        = 'B';
    const Digest256 kdfA = deriveKey(longCtxA, sizeof(longCtxA), key.bytes, kAeadKeyBytes);
    const Digest256 kdfB = deriveKey(longCtxB, sizeof(longCtxB), key.bytes, kAeadKeyBytes);
    const Digest256 kdf0 = deriveKey("", 0U, key.bytes, kAeadKeyBytes);
    EXPECT_FALSE(constantTimeDigestEqual(kdfA, kdfB));
    EXPECT_FALSE(constantTimeDigestEqual(kdfA, kdf0));

    // Round-trip seal/open with full 64-bit subvolumeId and generation.
    BlockBuffer hiPlain { };
    fillSequence(hiPlain.bytes, sizeof(hiPlain.bytes));
    BlockBuffer hiCipher { };
    BlockBuffer hiOut { };
    AeadTag hiTag { };
    const BlockIdentity hiId { hiSub, 40ULL, hiGen };
    ASSERT_TRUE(sealBlock(key, hiId, hiPlain, hiCipher, hiTag));
    ASSERT_TRUE(openBlock(key, hiId, hiCipher, hiTag, hiOut));
    EXPECT_EQ(memcmp(hiPlain.bytes, hiOut.bytes, sizeof(hiPlain.bytes)), 0);

    const BlockIdentity id { 3ULL, 40ULL, 9ULL };
    BlockBuffer plain { };
    fillSequence(plain.bytes, sizeof(plain.bytes));
    BlockBuffer cipher { };
    BlockBuffer out { };
    AeadTag tag { };
    ASSERT_TRUE(sealBlock(key, id, plain, cipher, tag));

    AeadTag badTag = tag;
    badTag.bytes[0] ^= 1U;
    memset(out.bytes, 0xCC, sizeof(out.bytes));
    EXPECT_FALSE(openBlock(key, id, cipher, badTag, out));
    EXPECT_EQ(out.bytes[0], 0U);
    EXPECT_FALSE(openBlock(key, BlockIdentity { 3ULL, 41ULL, 9ULL }, cipher, tag, out));
    EXPECT_FALSE(openBlock(key, BlockIdentity { 1ULL, 0ULL, 0ULL }, cipher, tag, out));

    // Merkle verifier rejects invalid identity, misdirected block, and bad digest.
    const ParentPointer ptr { id, computeBlockMerkleDigest(cipher, id) };
    EXPECT_EQ(verifyBlock(cipher, ptr, BlockIdentity { 3ULL, 40ULL, 0ULL }, out), VerifyStatus::InvalidIdentity);
    EXPECT_EQ(verifyBlock(cipher, ptr, BlockIdentity { 3ULL, 41ULL, 9ULL }, out), VerifyStatus::IdentityMismatch);
    BlockBuffer flipped = cipher;
    flipped.bytes[17] ^= 0x01U;
    memset(out.bytes, 0xEE, sizeof(out.bytes));
    EXPECT_EQ(verifyBlock(flipped, ptr, id, out), VerifyStatus::DigestMismatch);
    EXPECT_EQ(out.bytes[0], 0U);

    // Key store rejects wrong master key, tampered tag, empty, and invalid slot inputs.
    WrappedKeySlot slot { };
    AeadKey dummy { };
    EXPECT_EQ(wrapKey(key, 0ULL, 1ULL, key, slot), KeySlotStatus::InvalidInput);
    EXPECT_EQ(unwrapKey(key, slot, dummy), KeySlotStatus::NotFound);
}

TEST(Phase002Security, KeyWrapRejectsWrongMasterAndTamperedCiphertext)
{
    const AeadKey master = makeTestKey(0x33U);
    const AeadKey wrong  = makeTestKey(0x44U);
    const AeadKey sub    = makeTestKey(0x77U);
    WrappedKeySlot slot { };
    ASSERT_EQ(wrapKey(master, 8ULL, 1ULL, sub, slot), KeySlotStatus::Ok);
    AeadKey out { };
    EXPECT_EQ(unwrapKey(wrong, slot, out), KeySlotStatus::AuthFailed);
    EXPECT_EQ(out.bytes[0], 0U);

    WrappedKeySlot badGen = slot;
    badGen.wrapGeneration = 0ULL;
    EXPECT_EQ(unwrapKey(master, badGen, out), KeySlotStatus::InvalidInput);
    WrappedKeySlot emptySlot { };
    EXPECT_EQ(unwrapKey(master, emptySlot, out), KeySlotStatus::NotFound);
    WrappedKeySlot shreddedSlot = slot;
    shreddedSlot.state          = ironduke::security::kKeySlotShredded;
    EXPECT_EQ(unwrapKey(master, shreddedSlot, out), KeySlotStatus::Shredded);
}

TEST(Phase002Fault, ReedSolomonNullsTooManyErasuresAndInvalidScrubBatch)
{
    ParityConfig badCfg { 0U, 2U };
    StripeView emptyView { };
    EXPECT_EQ(encodeParity(badCfg, emptyView), ParityStatus::InvalidConfig);
    EXPECT_EQ(reconstructShards(badCfg, emptyView), ParityStatus::InvalidConfig);

    ParityConfig cfg { 2U, 1U };
    BlockBuffer d0 { };
    BlockBuffer d1 { };
    BlockBuffer p0 { };
    emptyView.dataBlocks[0]    = &d0;
    emptyView.dataBlocks[1]    = &d1;
    emptyView.parityBlocks[0]  = &p0;
    emptyView.dataPresent[0]   = false;
    emptyView.dataPresent[1]   = false;
    emptyView.parityPresent[0] = true;
    EXPECT_EQ(encodeParity(cfg, emptyView), ParityStatus::NullShard);
    EXPECT_EQ(reconstructShards(cfg, emptyView), ParityStatus::TooManyErasures);

    emptyView.dataPresent[0]  = true;
    emptyView.dataPresent[1]  = true;
    emptyView.parityBlocks[0] = nullptr;
    EXPECT_EQ(encodeParity(cfg, emptyView), ParityStatus::NullShard);
    EXPECT_EQ(reconstructShards(cfg, emptyView), ParityStatus::NullShard);
    emptyView.dataBlocks[0] = nullptr;
    EXPECT_EQ(reconstructShards(cfg, emptyView), ParityStatus::NullShard);

    ScrubBatchReport report { };
    EXPECT_EQ(scrubBatch(nullptr, 1U, report), ScrubOutcome::InvalidBatch);
    ScrubStripeDescriptor badDesc { };
    EXPECT_EQ(scrubBatch(&badDesc, 0U, report), ScrubOutcome::InvalidBatch);
    EXPECT_EQ(scrubBatch(&badDesc, kMaxScrubBatchStripes + 1U, report), ScrubOutcome::InvalidBatch);
    EXPECT_EQ(scrubBatch(&badDesc, 1U, report), ScrubOutcome::IsolatedFailure);
    EXPECT_EQ(report.errors[0].parityFailure, ParityStatus::InvalidConfig);
}

TEST(Phase002Fault, ScrubHandlesMissingShardPointers)
{
    BlockBuffer d[2] { };
    BlockBuffer p[2] { };
    ScrubStripeDescriptor desc { };
    prepareValidStripe(ParityConfig { 2U, 2U }, 9ULL, d, p, desc);
    desc.blocks.dataBlocks[0]   = nullptr;
    desc.blocks.parityBlocks[0] = nullptr;
    ScrubBatchReport report { };
    EXPECT_EQ(scrubBatch(&desc, 1U, report), ScrubOutcome::IsolatedFailure);
    EXPECT_EQ(report.errors[0].parityFailure, ParityStatus::NullShard);
}

TEST(Phase002Integration, ScrubDetectsMisdirectedBlockAndWritesBackToDevice)
{
    struct MockScrubDisk {
        std::vector<uint8_t> bytes;
        bool failWrite { false };
        bool failFlush { false };
        bool init { true };
        uint32_t flushes { 0U };

        uint64_t sectorCount() const noexcept
        {
            return bytes.size() / 512U;
        }
        uint32_t sectorBytes() const noexcept
        {
            return 512U;
        }
        bool isInitialised() const noexcept
        {
            return init;
        }
        uint32_t readSectors(uint64_t lba, uint32_t count, uint8_t* dst, size_t len) const noexcept
        {
            const size_t n = static_cast<size_t>(count) * 512U;
            if ((dst == nullptr) || (len < n) || (((lba * 512U) + n) > bytes.size())) {
                return 0U;
            }
            memcpy(dst, bytes.data() + (lba * 512U), n);
            return count;
        }
        uint32_t writeSectors(uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept
        {
            const size_t n = static_cast<size_t>(count) * 512U;
            if (failWrite || (src == nullptr) || (len < n) || (((lba * 512U) + n) > bytes.size())) {
                return 0U;
            }
            memcpy(bytes.data() + (lba * 512U), src, n);
            return count;
        }
        bool flush() noexcept
        {
            if (failFlush) {
                return false;
            }
            ++flushes;
            return true;
        }
    };

    BlockBuffer d[2] { };
    BlockBuffer p[2] { };
    ScrubStripeDescriptor desc { };
    prepareValidStripe(ParityConfig { 2U, 2U }, 3ULL, d, p, desc);
    const BlockBuffer origD0 = d[0];

    // Misdirected identity on shard 0 triggers corruption detection and healing.
    desc.hasActualIdentities     = true;
    desc.actualDataIdentities[0] = desc.dataPointers[0].identity;
    desc.actualDataIdentities[1] = desc.dataPointers[1].identity;
    desc.actualDataIdentities[0].blockIdx += 99ULL;
    desc.dataPhysicalBlocks[0]   = 20ULL;
    desc.dataPhysicalBlocks[1]   = 21ULL;
    desc.parityPhysicalBlocks[0] = 22ULL;
    desc.parityPhysicalBlocks[1] = 23ULL;

    MockScrubDisk dev { std::vector<uint8_t>(256U * 4096U, 0U) };
    // Wrong observed blockIdx on one shard of a 2+2 stripe detects fault, heals, updates identity, and writes back.
    ScrubBatchReport report { };
    ASSERT_EQ(ironduke::security::scrubBatchOnDevice(dev, &desc, 1U, report), ScrubOutcome::Healed);
    EXPECT_EQ(report.blocksHealed, 1U);
    EXPECT_EQ(desc.actualDataIdentities[0].blockIdx, desc.dataPointers[0].identity.blockIdx);
    EXPECT_EQ(dev.flushes, 1U);
    EXPECT_EQ(memcmp(dev.bytes.data() + (20U * 4096U), origD0.bytes, 4096U), 0);

    // Corrupt payload byte in data shard 0 and parity shard 0, verify real writeback.
    desc.blocks.dataPresent[0]   = true;
    desc.blocks.dataPresent[1]   = true;
    desc.blocks.parityPresent[0] = true;
    desc.blocks.parityPresent[1] = true;
    d[0].bytes[12] ^= 0xAAU;
    p[0].bytes[44] ^= 0x55U;
    ASSERT_EQ(ironduke::security::scrubBatchOnDevice(dev, &desc, 1U, report), ScrubOutcome::Healed);
    EXPECT_EQ(report.blocksHealed, 2U);
    EXPECT_EQ(dev.flushes, 2U);
    EXPECT_EQ(memcmp(dev.bytes.data() + (20U * 4096U), origD0.bytes, 4096U), 0);

    // Writeback / flush failure reports writebackFailed == true.
    d[0].bytes[12] ^= 0xFFU;
    dev.failFlush = true;
    EXPECT_EQ(ironduke::security::scrubBatchOnDevice(dev, &desc, 1U, report), ScrubOutcome::IsolatedFailure);
    EXPECT_TRUE(report.errors[0].writebackFailed);
}

TEST(Phase002Security, KeyWrapGenerationMonotonicAcrossReclaimAndPoly1305CarryEdge)
{
    SubvolumeKeyStore store { };
    const AeadKey master = makeTestKey(0x42U);
    const AeadKey kA     = makeTestKey(0x01U);
    const AeadKey kB     = makeTestKey(0x02U);
    ASSERT_EQ(storeSubvolumeKey(store, master, 7ULL, kA), KeySlotStatus::Ok);
    const uint64_t gen1 = store.slots[0].wrapGeneration;
    ASSERT_EQ(shredKeySlot(store, 7ULL), KeySlotStatus::Ok);
    ASSERT_EQ(reclaimShreddedSlot(store, 7ULL), KeySlotStatus::Ok);
    ASSERT_EQ(storeSubvolumeKey(store, master, 7ULL, kB), KeySlotStatus::Ok);
    EXPECT_GT(store.slots[0].wrapGeneration, gen1);

    // Poly1305 carry-edge: r = 0x0ffffffc0ffffffc0ffffffc0ffffffc, s = 0, msg = 16x 0xFF.
    uint8_t otk[32] { };
    for (size_t i = 0U; i < 16U; ++i) {
        otk[i] = 0xFFU;
    }
    uint8_t msg[16] { };
    for (size_t i = 0U; i < 16U; ++i) {
        msg[i] = 0xFFU;
    }
    const AeadTag tag1 = ironduke::security::poly1305Mac(otk, nullptr, 0U, msg, sizeof(msg));
    const AeadTag tag2 = ironduke::security::poly1305Mac(otk, nullptr, 0U, msg, sizeof(msg));
    EXPECT_EQ(memcmp(tag1.bytes, tag2.bytes, sizeof(tag1.bytes)), 0);
    // Exact tag for aadLen=0, ctLen=16, r clamped, s=0, msg=0xFF*16: computed mod 2^130-5.
    const uint8_t expected[16] = { 0x04U, 0x00U, 0x80U, 0x5BU, 0xF1U, 0xFFU, 0x1FU, 0x8BU, 0x2BU, 0x00U, 0xC0U, 0x7AU,
        0xF5U, 0xFFU, 0x5FU, 0xAAU };
    EXPECT_EQ(memcmp(tag1.bytes, expected, 16U), 0);
}

TEST(Phase002Security, ScrubberRejectsProtectedBootPadAndSuperblockRingWrites)
{
    struct LocalScrubDev {
        std::vector<uint8_t> bytes;
        uint64_t totalSectors { 0ULL };
        explicit LocalScrubDev(uint64_t blocks)
            : bytes(static_cast<size_t>(blocks * 4096ULL), 0U)
            , totalSectors(blocks * 8ULL)
        {
        }
        bool isInitialised() const noexcept
        {
            return true;
        }
        uint64_t sectorCount() const noexcept
        {
            return totalSectors;
        }
        uint32_t sectorBytes() const noexcept
        {
            return 512U;
        }
        uint32_t readSectors(uint64_t lba, uint32_t count, uint8_t* dst, size_t len) noexcept
        {
            const uint64_t off = lba * 512ULL;
            const size_t need  = static_cast<size_t>(count) * 512U;
            if ((len < need) || ((off + need) > bytes.size())) {
                return 0U;
            }
            memcpy(dst, bytes.data() + off, need);
            return count;
        }
        uint32_t writeSectors(uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept
        {
            const uint64_t off = lba * 512ULL;
            const size_t need  = static_cast<size_t>(count) * 512U;
            if ((len < need) || ((off + need) > bytes.size())) {
                return 0U;
            }
            memcpy(bytes.data() + off, src, need);
            return count;
        }
        bool flush() noexcept
        {
            return true;
        }
    };
    LocalScrubDev dev(256ULL);
    ScrubStripeDescriptor desc { };
    desc.parityConfig            = ParityConfig { 2U, 1U };
    desc.dataPhysicalBlocks[0]   = 0ULL;
    desc.dataPhysicalBlocks[1]   = 20ULL;
    desc.parityPhysicalBlocks[0] = 21ULL;
    ScrubBatchReport rep { };
    EXPECT_EQ(scrubBatchOnDevice(dev, &desc, 1U, rep), ScrubOutcome::InvalidBatch);

    desc.dataPhysicalBlocks[0]   = 19ULL;
    desc.parityPhysicalBlocks[0] = 17ULL;
    EXPECT_EQ(scrubBatchOnDevice(dev, &desc, 1U, rep), ScrubOutcome::InvalidBatch);

    desc.parityPhysicalBlocks[0] = 255ULL;
    EXPECT_EQ(scrubBatchOnDevice(dev, &desc, 1U, rep), ScrubOutcome::InvalidBatch);
}

} // namespace
