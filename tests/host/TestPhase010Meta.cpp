#include "ironduke/meta/AttributeNamespaceGuard.hpp"
#include "ironduke/meta/ProvenanceLedger.hpp"
#include "ironduke/meta/ProvenanceRecordWire.hpp"
#include "ironduke/meta/TypedAttributeCodec.hpp"
#include "ironduke/meta/VectorQuantiser.hpp"
#include "ironduke/meta/VectorSimilarityIndex.hpp"

#include <gtest/gtest.h>

#include <cstring>
#include <limits>
#include <memory>
#include <stdint.h>
#include <vector>

namespace {

using ironduke::access::CallerCreds;
using ironduke::access::kRightAdminSecurity;
using ironduke::access::kRightRead;
using ironduke::access::kRightWrite;
using ironduke::meta::appendRecord;
using ironduke::meta::AttrAuthStatus;
using ironduke::meta::AttrKind;
using ironduke::meta::AttrNamespace;
using ironduke::meta::AttrStatus;
using ironduke::meta::authoriseAttrRead;
using ironduke::meta::authoriseAttrWrite;
using ironduke::meta::classifyNamespace;
using ironduke::meta::decodeAttribute;
using ironduke::meta::decodeProvenance;
using ironduke::meta::digestProvenance;
using ironduke::meta::dotProductQ15;
using ironduke::meta::encodeAttribute;
using ironduke::meta::encodeProvenance;
using ironduke::meta::initLedger;
using ironduke::meta::insertVector;
using ironduke::meta::isFiniteFloat64;
using ironduke::meta::isValidUtf8;
using ironduke::meta::kMaxAttrNameBytes;
using ironduke::meta::kMaxCentroidBuckets;
using ironduke::meta::kMaxInlineAttrBytes;
using ironduke::meta::kMaxProvenanceRecords;
using ironduke::meta::kMaxSpilledAttrBytes;
using ironduke::meta::kMaxTopKResults;
using ironduke::meta::kMaxVectorDims;
using ironduke::meta::kMaxVectorsPerBucket;
using ironduke::meta::kMinVectorDims;
using ironduke::meta::kProvenanceWireBytes;
using ironduke::meta::LedgerVerifyStatus;
using ironduke::meta::ProvenanceLedger;
using ironduke::meta::ProvenanceRecord;
using ironduke::meta::ProvenanceStatus;
using ironduke::meta::ProvenanceWire;
using ironduke::meta::Q15Vector;
using ironduke::meta::quantiseNormalised;
using ironduke::meta::QuantStatus;
using ironduke::meta::queryTopK;
using ironduke::meta::registerCentroid;
using ironduke::meta::TypedAttribute;
using ironduke::meta::VectorHit;
using ironduke::meta::VectorIndexStatus;
using ironduke::meta::VectorSimilarityIndex;
using ironduke::security::Digest256;

Digest256 makeDigest(uint8_t seed)
{
    Digest256 d { };
    for (size_t i = 0U; i < 32U; ++i) {
        d.bytes[i] = static_cast<uint8_t>(seed + i);
    }
    return d;
}

TEST(Phase010Unit, ProvenanceRecordWireRoundTripAndValidation)
{
    ProvenanceRecord rec { };
    rec.subvolumeId      = 3ULL;
    rec.runId            = 77ULL;
    rec.sequence         = 1ULL;
    rec.timestampSec     = 1700000000ULL;
    rec.prevDigest       = makeDigest(0x01U);
    rec.actorBadgeDigest = makeDigest(0x11U);
    rec.modelDigest      = makeDigest(0x21U);
    rec.inputDigest      = makeDigest(0x31U);
    rec.outputDigest     = makeDigest(0x41U);

    ProvenanceWire wire { };
    ASSERT_EQ(encodeProvenance(rec, wire), ProvenanceStatus::Ok);
    EXPECT_EQ(sizeof(wire.bytes), kProvenanceWireBytes);

    ProvenanceRecord decoded { };
    ASSERT_EQ(decodeProvenance(wire, decoded), ProvenanceStatus::Ok);
    EXPECT_EQ(decoded.subvolumeId, 3ULL);
    EXPECT_EQ(decoded.runId, 77ULL);
    EXPECT_EQ(decoded.sequence, 1ULL);
    EXPECT_EQ(decoded.timestampSec, 1700000000ULL);
    EXPECT_EQ(std::memcmp(decoded.modelDigest.bytes, rec.modelDigest.bytes, 32U), 0);
    EXPECT_EQ(std::memcmp(decoded.outputDigest.bytes, rec.outputDigest.bytes, 32U), 0);

    ProvenanceRecord bad = rec;
    bad.subvolumeId      = 0ULL;
    EXPECT_EQ(encodeProvenance(bad, wire), ProvenanceStatus::InvalidArgs);

    ProvenanceWire corrupt = wire;
    corrupt.bytes[0]       = 0U;
    EXPECT_EQ(decodeProvenance(corrupt, decoded), ProvenanceStatus::CorruptWire);
    corrupt          = wire;
    corrupt.bytes[8] = 0U;
    EXPECT_EQ(decodeProvenance(corrupt, decoded), ProvenanceStatus::CorruptWire);
}

TEST(Phase010Unit, TypedAttributeCodecUtf8AndFiniteFloat)
{
    EXPECT_TRUE(isFiniteFloat64(3.14159));
    EXPECT_FALSE(isFiniteFloat64(std::numeric_limits<double>::quiet_NaN()));
    EXPECT_FALSE(isFiniteFloat64(std::numeric_limits<double>::infinity()));
    EXPECT_FALSE(isFiniteFloat64(-std::numeric_limits<double>::infinity()));

    // Valid ASCII + 2-byte + 3-byte + 4-byte UTF-8.
    const uint8_t validUtf8[] = { 'a', 0xC3U, 0xA9U, 0xE2U, 0x82U, 0xACU, 0xF0U, 0x9FU, 0x98U, 0x80U };
    EXPECT_TRUE(isValidUtf8(validUtf8, sizeof(validUtf8)));
    EXPECT_FALSE(isValidUtf8(nullptr, 1U));
    EXPECT_TRUE(isValidUtf8(nullptr, 0U));
    // Invalid continuation, overlong, surrogate, and > U+10FFFF.
    const uint8_t bad1[]  = { 0xC2U };
    const uint8_t bad2[]  = { 0xE0U, 0x80U, 0x80U };
    const uint8_t bad3[]  = { 0xEDU, 0xA0U, 0x80U };
    const uint8_t bad4[]  = { 0xF0U, 0x80U, 0x80U, 0x80U };
    const uint8_t bad5[]  = { 0xF4U, 0x90U, 0x80U, 0x80U };
    const uint8_t bad6[]  = { 0xF8U, 0x80U, 0x80U, 0x80U };
    const uint8_t bad7[]  = { 0xE2U, 0x82U };
    const uint8_t bad8[]  = { 0xF0U, 0x9FU, 0x98U };
    const uint8_t bad9[]  = { 0xE2U, 0x20U, 0x80U };
    const uint8_t bad10[] = { 0xF0U, 0x9FU, 0x20U, 0x80U };
    EXPECT_FALSE(isValidUtf8(bad1, sizeof(bad1)));
    EXPECT_FALSE(isValidUtf8(bad2, sizeof(bad2)));
    EXPECT_FALSE(isValidUtf8(bad3, sizeof(bad3)));
    EXPECT_FALSE(isValidUtf8(bad4, sizeof(bad4)));
    EXPECT_FALSE(isValidUtf8(bad5, sizeof(bad5)));
    EXPECT_FALSE(isValidUtf8(bad6, sizeof(bad6)));
    EXPECT_FALSE(isValidUtf8(bad7, sizeof(bad7)));
    EXPECT_FALSE(isValidUtf8(bad8, sizeof(bad8)));
    EXPECT_FALSE(isValidUtf8(bad9, sizeof(bad9)));
    EXPECT_FALSE(isValidUtf8(bad10, sizeof(bad10)));

    // Encode/decode inline UTF-8 attribute.
    TypedAttribute attr { };
    attr.kind     = AttrKind::Utf8;
    attr.nameLen  = 7U;
    attr.valueLen = 4U;
    std::memcpy(attr.name, "ai.note", 7U);
    std::memcpy(attr.inlineValue, "test", 4U);
    uint8_t buf[512] { };
    ASSERT_EQ(encodeAttribute(attr, buf, sizeof(buf)), AttrStatus::Ok);
    EXPECT_EQ(encodeAttribute(attr, buf, 4U), AttrStatus::CorruptWire);
    TypedAttribute out { };
    ASSERT_EQ(decodeAttribute(buf, sizeof(buf), out), AttrStatus::Ok);
    EXPECT_EQ(out.kind, AttrKind::Utf8);
    EXPECT_EQ(out.valueLen, 4U);
    EXPECT_EQ(std::memcmp(out.inlineValue, "test", 4U), 0);

    // Reject bad UTF-8 and non-finite Float64 on both encode and decode.
    attr.inlineValue[0] = 0xFFU;
    EXPECT_EQ(encodeAttribute(attr, buf, sizeof(buf)), AttrStatus::InvalidUtf8);
    buf[8U + 7U] = 0xFFU;
    EXPECT_EQ(decodeAttribute(buf, sizeof(buf), out), AttrStatus::InvalidUtf8);

    TypedAttribute flt { };
    flt.kind     = AttrKind::Float64;
    flt.nameLen  = 6U;
    flt.valueLen = 8U;
    std::memcpy(flt.name, "ai.val", 6U);
    const double nanVal = std::numeric_limits<double>::quiet_NaN();
    std::memcpy(flt.inlineValue, &nanVal, 8U);
    EXPECT_EQ(encodeAttribute(flt, buf, sizeof(buf)), AttrStatus::NonFiniteFloat);
    const double goodVal = 2.5;
    std::memcpy(flt.inlineValue, &goodVal, 8U);
    ASSERT_EQ(encodeAttribute(flt, buf, sizeof(buf)), AttrStatus::Ok);
    ASSERT_EQ(decodeAttribute(buf, sizeof(buf), out), AttrStatus::Ok);
    buf[8U + 6U + 6U] = 0xF0U;
    buf[8U + 6U + 7U] = 0x7FU;
    EXPECT_EQ(decodeAttribute(buf, sizeof(buf), out), AttrStatus::NonFiniteFloat);

    // Spilled attribute metadata round-trip (up to 64 kB).
    TypedAttribute sp { };
    sp.kind     = AttrKind::Bytes;
    sp.spilled  = true;
    sp.nameLen  = 9U;
    sp.valueLen = static_cast<uint32_t>(kMaxSpilledAttrBytes);
    std::memcpy(sp.name, "user.blob", 9U);
    ASSERT_EQ(encodeAttribute(sp, buf, sizeof(buf)), AttrStatus::Ok);
    ASSERT_EQ(decodeAttribute(buf, 17U, out), AttrStatus::Ok);
    EXPECT_TRUE(out.spilled);
    EXPECT_EQ(out.valueLen, kMaxSpilledAttrBytes);

    // Invalid bounds.
    TypedAttribute bad { };
    bad.kind     = AttrKind::Int64;
    bad.nameLen  = 1U;
    bad.valueLen = 4U;
    EXPECT_EQ(encodeAttribute(bad, buf, sizeof(buf)), AttrStatus::InvalidArgs);
    bad.kind     = AttrKind::Digest256;
    bad.valueLen = 16U;
    EXPECT_EQ(encodeAttribute(bad, buf, sizeof(buf)), AttrStatus::InvalidArgs);
    bad.kind     = AttrKind::Float64;
    bad.valueLen = 4U;
    EXPECT_EQ(encodeAttribute(bad, buf, sizeof(buf)), AttrStatus::InvalidArgs);
    bad.kind     = AttrKind::Bytes;
    bad.valueLen = static_cast<uint32_t>(kMaxInlineAttrBytes + 1U);
    EXPECT_EQ(encodeAttribute(bad, buf, sizeof(buf)), AttrStatus::InvalidArgs);
    bad.valueLen = static_cast<uint32_t>(kMaxSpilledAttrBytes + 1U);
    EXPECT_EQ(encodeAttribute(bad, buf, sizeof(buf)), AttrStatus::InvalidArgs);
    EXPECT_EQ(encodeAttribute(bad, nullptr, 16U), AttrStatus::InvalidArgs);
    EXPECT_EQ(decodeAttribute(nullptr, 0U, out), AttrStatus::CorruptWire);
    buf[0] = 99U;
    EXPECT_EQ(decodeAttribute(buf, sizeof(buf), out), AttrStatus::CorruptWire);
    EXPECT_EQ(kMaxAttrNameBytes, 128U);
}

TEST(Phase010Unit, VectorQuantiserNormalisationAndDotProduct)
{
    std::vector<double> emb(kMinVectorDims, 1.0);
    auto q1 = std::make_unique<Q15Vector>();
    ASSERT_EQ(quantiseNormalised(emb.data(), kMinVectorDims, *q1), QuantStatus::Ok);
    EXPECT_EQ(q1->dims, kMinVectorDims);
    const int64_t selfDot = dotProductQ15(*q1, *q1);
    EXPECT_GT(selfDot, 1000000000LL);

    // Reject out-of-range dims, NaN, Inf, and zero-norm input.
    EXPECT_EQ(quantiseNormalised(emb.data(), kMinVectorDims - 1U, *q1), QuantStatus::InvalidDimensions);
    EXPECT_EQ(quantiseNormalised(emb.data(), kMaxVectorDims + 1U, *q1), QuantStatus::InvalidDimensions);
    EXPECT_EQ(quantiseNormalised(nullptr, kMinVectorDims, *q1), QuantStatus::InvalidDimensions);

    std::vector<double> zeros(kMinVectorDims, 0.0);
    EXPECT_EQ(quantiseNormalised(zeros.data(), kMinVectorDims, *q1), QuantStatus::ZeroNorm);
    emb[3] = std::numeric_limits<double>::quiet_NaN();
    EXPECT_EQ(quantiseNormalised(emb.data(), kMinVectorDims, *q1), QuantStatus::NonFiniteInput);

    // Mismatched dimensions yield zero dot product.
    auto q2  = std::make_unique<Q15Vector>();
    q2->dims = 128U;
    EXPECT_EQ(dotProductQ15(*q1, *q2), 0LL);
}

TEST(Phase010Integration, ProvenanceLedgerChainAndVectorIndexPersistence)
{
    auto ledger = std::make_unique<ProvenanceLedger>();
    EXPECT_EQ(initLedger(*ledger, 0ULL), LedgerVerifyStatus::InvalidArgs);
    ASSERT_EQ(initLedger(*ledger, 5ULL), LedgerVerifyStatus::Ok);
    Digest256 prev { };
    for (uint64_t seq = 1ULL; seq <= 4ULL; ++seq) {
        ProvenanceRecord r { };
        r.subvolumeId      = 5ULL;
        r.runId            = 100ULL + seq;
        r.sequence         = seq;
        r.prevDigest       = prev;
        r.actorBadgeDigest = makeDigest(0x10U);
        r.modelDigest      = makeDigest(0x20U);
        r.inputDigest      = makeDigest(static_cast<uint8_t>(seq));
        r.outputDigest     = makeDigest(static_cast<uint8_t>(0x50U + seq));
        ASSERT_EQ(appendRecord(*ledger, r, prev), LedgerVerifyStatus::Ok);
    }
    size_t failedIdx = 99U;
    EXPECT_EQ(verifyChain(*ledger, failedIdx), LedgerVerifyStatus::Ok);
    EXPECT_EQ(ledger->cursor.headSequence, 4ULL);
    EXPECT_EQ(std::memcmp(ledger->cursor.headDigest.bytes, digestProvenance(ledger->records[3]).bytes, 32U), 0);

    // Build centroid vector index and verify bucket routing.
    auto idx = std::make_unique<VectorSimilarityIndex>();
    auto c0  = std::make_unique<Q15Vector>();
    auto c1  = std::make_unique<Q15Vector>();
    std::vector<double> e0(kMinVectorDims, 0.0);
    std::vector<double> e1(kMinVectorDims, 0.0);
    e0[0] = 1.0;
    e1[1] = 1.0;
    ASSERT_EQ(quantiseNormalised(e0.data(), kMinVectorDims, *c0), QuantStatus::Ok);
    ASSERT_EQ(quantiseNormalised(e1.data(), kMinVectorDims, *c1), QuantStatus::Ok);
    size_t b0 = 99U;
    size_t b1 = 99U;
    EXPECT_EQ(insertVector(*idx, 1ULL, *c0), VectorIndexStatus::InvalidArgs);
    ASSERT_EQ(registerCentroid(*idx, *c0, b0), VectorIndexStatus::Ok);
    ASSERT_EQ(registerCentroid(*idx, *c1, b1), VectorIndexStatus::Ok);
    EXPECT_EQ(b0, 0U);
    EXPECT_EQ(b1, 1U);
    ASSERT_EQ(insertVector(*idx, 10ULL, *c0), VectorIndexStatus::Ok);
    ASSERT_EQ(insertVector(*idx, 20ULL, *c1), VectorIndexStatus::Ok);
    ASSERT_EQ(insertVector(*idx, 5ULL, *c0), VectorIndexStatus::Ok);

    VectorHit hits[kMaxTopKResults] { };
    size_t hitCount = 0U;
    ASSERT_EQ(queryTopK(*idx, *c0, 3U, hits, hitCount), VectorIndexStatus::Ok);
    ASSERT_EQ(hitCount, 3U);
    // Exact tie between inode 5 and inode 10 must order ascending by inodeId.
    EXPECT_EQ(hits[0].inodeId, 5ULL);
    EXPECT_EQ(hits[1].inodeId, 10ULL);
    EXPECT_EQ(hits[2].inodeId, 20ULL);
    EXPECT_GT(hits[0].score, hits[2].score);
}

TEST(Phase010System, DeterministicSemanticTopKRetrieval)
{
    auto idx = std::make_unique<VectorSimilarityIndex>();
    std::vector<double> base(kMinVectorDims, 0.0);
    base[0] = 1.0;
    auto c  = std::make_unique<Q15Vector>();
    ASSERT_EQ(quantiseNormalised(base.data(), kMinVectorDims, *c), QuantStatus::Ok);
    size_t b = 0U;
    ASSERT_EQ(registerCentroid(*idx, *c, b), VectorIndexStatus::Ok);
    for (size_t i = 0U; i < 6U; ++i) {
        std::vector<double> v(kMinVectorDims, 0.0);
        v[0]    = 1.0;
        v[1]    = static_cast<double>(i) * 0.25;
        auto qv = std::make_unique<Q15Vector>();
        ASSERT_EQ(quantiseNormalised(v.data(), kMinVectorDims, *qv), QuantStatus::Ok);
        ASSERT_EQ(insertVector(*idx, 100ULL + i, *qv), VectorIndexStatus::Ok);
    }
    VectorHit h1[kMaxTopKResults] { };
    VectorHit h2[kMaxTopKResults] { };
    size_t n1 = 0U;
    size_t n2 = 0U;
    ASSERT_EQ(queryTopK(*idx, *c, 4U, h1, n1), VectorIndexStatus::Ok);
    ASSERT_EQ(queryTopK(*idx, *c, 4U, h2, n2), VectorIndexStatus::Ok);
    ASSERT_EQ(n1, 4U);
    ASSERT_EQ(n2, 4U);
    EXPECT_EQ(h1[0].inodeId, 100ULL);
    for (size_t i = 0U; i < n1; ++i) {
        EXPECT_EQ(h1[i].inodeId, h2[i].inodeId);
        EXPECT_EQ(h1[i].score, h2[i].score);
    }
}

TEST(Phase010Perf, VectorTopKQueryWithinBudget)
{
    auto idx = std::make_unique<VectorSimilarityIndex>();
    std::vector<double> cRaw(kMinVectorDims, 0.0);
    cRaw[0] = 1.0;
    auto c  = std::make_unique<Q15Vector>();
    ASSERT_EQ(quantiseNormalised(cRaw.data(), kMinVectorDims, *c), QuantStatus::Ok);
    for (size_t b = 0U; b < kMaxCentroidBuckets; ++b) {
        size_t slot = 0U;
        ASSERT_EQ(registerCentroid(*idx, *c, slot), VectorIndexStatus::Ok);
    }
    size_t extra = 0U;
    EXPECT_EQ(registerCentroid(*idx, *c, extra), VectorIndexStatus::IndexFull);
    for (size_t i = 0U; i < kMaxVectorsPerBucket; ++i) {
        ASSERT_EQ(insertVector(*idx, 1ULL + i, *c), VectorIndexStatus::Ok);
    }
    EXPECT_EQ(insertVector(*idx, 999ULL, *c), VectorIndexStatus::IndexFull);
    VectorHit hits[kMaxTopKResults] { };
    size_t count = 0U;
    ASSERT_EQ(queryTopK(*idx, *c, kMaxTopKResults, hits, count), VectorIndexStatus::Ok);
    EXPECT_EQ(count, kMaxTopKResults);
}

TEST(Phase010Security, NamespaceGuardDeniesUnprivilegedSecurityWrites)
{
    EXPECT_EQ(classifyNamespace("user.tag", 8U), AttrNamespace::User);
    EXPECT_EQ(classifyNamespace("ai.model", 8U), AttrNamespace::Ai);
    EXPECT_EQ(classifyNamespace("security.mac", 12U), AttrNamespace::Security);
    EXPECT_EQ(classifyNamespace("system.x", 8U), AttrNamespace::Unknown);
    EXPECT_EQ(classifyNamespace("user.", 5U), AttrNamespace::Unknown);
    EXPECT_EQ(classifyNamespace(nullptr, 5U), AttrNamespace::Unknown);

    CallerCreds unpriv { 1000U, 1000U, 0U, { } };
    CallerCreds root { 0U, 0U, 0U, { } };
    EXPECT_EQ(authoriseAttrWrite("user.tag", 8U, unpriv, kRightWrite), AttrAuthStatus::Allowed);
    EXPECT_EQ(authoriseAttrWrite("user.tag", 8U, unpriv, kRightRead), AttrAuthStatus::Denied);
    EXPECT_EQ(authoriseAttrWrite("ai.model", 8U, unpriv, kRightWrite), AttrAuthStatus::Allowed);
    EXPECT_EQ(
        authoriseAttrWrite("security.mac", 12U, unpriv, kRightWrite | kRightAdminSecurity), AttrAuthStatus::Denied);
    EXPECT_EQ(authoriseAttrWrite("security.mac", 12U, root, kRightWrite), AttrAuthStatus::Denied);
    EXPECT_EQ(authoriseAttrWrite("security.mac", 12U, root, kRightAdminSecurity), AttrAuthStatus::Allowed);
    EXPECT_EQ(authoriseAttrWrite("bad.key", 7U, root, kRightAdminSecurity), AttrAuthStatus::InvalidNamespace);
    EXPECT_EQ(authoriseAttrRead("ai.model", 8U, kRightRead), AttrAuthStatus::Allowed);
    EXPECT_EQ(authoriseAttrRead("ai.model", 8U, kRightWrite), AttrAuthStatus::Denied);
    EXPECT_EQ(authoriseAttrRead("bad.key", 7U, kRightRead), AttrAuthStatus::InvalidNamespace);
}

TEST(Phase010Fault, TruncatedOrTamperedProvenanceChainFailsAtExactIndex)
{
    auto ledger = std::make_unique<ProvenanceLedger>();
    ASSERT_EQ(initLedger(*ledger, 2ULL), LedgerVerifyStatus::Ok);
    Digest256 prev { };
    for (uint64_t seq = 1ULL; seq <= 3ULL; ++seq) {
        ProvenanceRecord r { };
        r.subvolumeId = 2ULL;
        r.runId       = 10ULL;
        r.sequence    = seq;
        r.prevDigest  = prev;
        ASSERT_EQ(appendRecord(*ledger, r, prev), LedgerVerifyStatus::Ok);
    }

    // Wrong sequence and wrong prev digest rejected cleanly.
    ProvenanceRecord badSeq { };
    badSeq.subvolumeId = 2ULL;
    badSeq.runId       = 10ULL;
    badSeq.sequence    = 5ULL;
    badSeq.prevDigest  = prev;
    Digest256 dummy { };
    EXPECT_EQ(appendRecord(*ledger, badSeq, dummy), LedgerVerifyStatus::SequenceMismatch);
    badSeq.sequence = 4ULL;
    badSeq.prevDigest.bytes[0] ^= 0xFFU;
    EXPECT_EQ(appendRecord(*ledger, badSeq, dummy), LedgerVerifyStatus::ChainBroken);

    // Tamper record 1 and verify chain reports exact failing index 2 (prev mismatch).
    ledger->records[1].bytes[192U] ^= 0x5AU;
    size_t failedIdx = 0U;
    EXPECT_EQ(verifyChain(*ledger, failedIdx), LedgerVerifyStatus::ChainBroken);
    EXPECT_EQ(failedIdx, 2U);

    // Corrupt magic in record 0 reports exact failing index 0.
    ledger->records[0].bytes[0] = 0U;
    EXPECT_EQ(verifyChain(*ledger, failedIdx), LedgerVerifyStatus::CorruptRecord);
    EXPECT_EQ(failedIdx, 0U);

    // Ledger full rejection.
    auto full = std::make_unique<ProvenanceLedger>();
    ASSERT_EQ(initLedger(*full, 9ULL), LedgerVerifyStatus::Ok);
    prev = Digest256 { };
    for (uint64_t seq = 1ULL; seq <= static_cast<uint64_t>(kMaxProvenanceRecords); ++seq) {
        ProvenanceRecord r { };
        r.subvolumeId = 9ULL;
        r.runId       = 1ULL;
        r.sequence    = seq;
        r.prevDigest  = prev;
        ASSERT_EQ(appendRecord(*full, r, prev), LedgerVerifyStatus::Ok);
    }
    ProvenanceRecord overflow { };
    overflow.subvolumeId = 9ULL;
    overflow.runId       = 1ULL;
    overflow.sequence    = static_cast<uint64_t>(kMaxProvenanceRecords) + 1ULL;
    overflow.prevDigest  = prev;
    EXPECT_EQ(appendRecord(*full, overflow, dummy), LedgerVerifyStatus::LedgerFull);
}

TEST(Phase010Security, TypedAttributeLengthAndVectorScaling)
{
    uint8_t wireInt[16] { };
    wireInt[0] = static_cast<uint8_t>(AttrKind::Int64);
    wireInt[2] = 1U;
    wireInt[8] = 'k';
    TypedAttribute out { };
    EXPECT_EQ(decodeAttribute(wireInt, 9U, out), AttrStatus::CorruptWire);
    uint8_t nullNameWire[16] { };
    nullNameWire[0] = static_cast<uint8_t>(AttrKind::Bytes);
    nullNameWire[2] = 6U;
    std::memcpy(nullNameWire + 8U, "user\0x", 6U);
    EXPECT_EQ(decodeAttribute(nullNameWire, sizeof(nullNameWire), out), AttrStatus::CorruptWire);
    EXPECT_EQ(classifyNamespace("user\0x", 6U), AttrNamespace::Unknown);

    uint8_t wireDig[16] { };
    wireDig[0] = static_cast<uint8_t>(AttrKind::Digest256);
    wireDig[2] = 1U;
    wireDig[4] = 1U;
    wireDig[8] = 'd';
    EXPECT_EQ(decodeAttribute(wireDig, 10U, out), AttrStatus::CorruptWire);

    TypedAttribute badSpill { };
    badSpill.kind     = AttrKind::Float64;
    badSpill.spilled  = true;
    badSpill.nameLen  = 1U;
    badSpill.name[0]  = 'f';
    badSpill.valueLen = 8U;
    uint8_t buf[32] { };
    EXPECT_EQ(encodeAttribute(badSpill, buf, sizeof(buf)), AttrStatus::InvalidArgs);

    double bigVec[kMinVectorDims] { };
    bigVec[0] = 1.0e20;
    Q15Vector q { };
    ASSERT_EQ(quantiseNormalised(bigVec, kMinVectorDims, q), QuantStatus::Ok);
    EXPECT_EQ(q.values[0], 32767);
}

TEST(Phase010Security, AuditAttrEncodeValidationAndVectorBlockCodec)
{
    TypedAttribute badKind { };
    badKind.kind     = static_cast<AttrKind>(99U);
    badKind.nameLen  = 6U;
    badKind.valueLen = 1U;
    std::memcpy(badKind.name, "user.x", 6U);
    uint8_t wire[32] { };
    EXPECT_EQ(encodeAttribute(badKind, wire, sizeof(wire)), AttrStatus::InvalidArgs);

    uint8_t spilled[300] { };
    spilled[0] = 0x80U;
    EXPECT_EQ(validateSpilledPayload(AttrKind::Utf8, spilled, sizeof(spilled)), AttrStatus::InvalidUtf8);
    spilled[0] = 'a';
    for (size_t i = 1U; i < sizeof(spilled); ++i) {
        spilled[i] = 'a';
    }
    EXPECT_EQ(validateSpilledPayload(AttrKind::Utf8, spilled, sizeof(spilled)), AttrStatus::Ok);

    auto idx = std::make_unique<VectorSimilarityIndex>();
    double raw[kMinVectorDims] { };
    raw[0] = 1.0;
    auto q = std::make_unique<Q15Vector>();
    ASSERT_EQ(quantiseNormalised(raw, kMinVectorDims, *q), QuantStatus::Ok);
    size_t bIdx = 0U;
    ASSERT_EQ(registerCentroid(*idx, *q, bIdx), VectorIndexStatus::Ok);
    ASSERT_EQ(insertVector(*idx, 42ULL, *q), VectorIndexStatus::Ok);
    uint8_t block[ironduke::meta::kVectorBlockBytes] { };
    ASSERT_EQ(encodeCentroidBucketBlock(idx->buckets[0], kMinVectorDims, block), VectorIndexStatus::Ok);
    auto dec    = std::make_unique<ironduke::meta::CentroidBucket>();
    uint16_t dm = 0U;
    ASSERT_EQ(decodeCentroidBucketBlock(block, dm, *dec), VectorIndexStatus::Ok);
    EXPECT_EQ(dm, kMinVectorDims);
    EXPECT_EQ(dec->count, 1U);
    EXPECT_EQ(dec->inodeIds[0], 42ULL);
    VectorHit hits[kMaxTopKResults] { };
    size_t hitCnt = 0U;
    ASSERT_EQ(queryTopKPruned(*idx, *q, 4U, 1U, hits, hitCnt), VectorIndexStatus::Ok);
    EXPECT_EQ(hitCnt, 1U);
    EXPECT_EQ(hits[0].inodeId, 42ULL);
}

} // namespace
