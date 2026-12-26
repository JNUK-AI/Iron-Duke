// @esbmc-extra-flags: --unwind 205
#include "ironduke/meta/AttributeNamespaceGuard.hpp"
#include "ironduke/meta/ProvenanceRecordWire.hpp"
#include "ironduke/meta/TypedAttributeCodec.hpp"
#include "ironduke/meta/VectorQuantiser.hpp"
#include "ironduke/meta/VectorSimilarityIndex.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned long long __VERIFIER_nondet_ulonglong(void);
extern "C" unsigned char __VERIFIER_nondet_uchar(void);

using ironduke::meta::AttrAuthStatus;
using ironduke::meta::AttrNamespace;
using ironduke::meta::AttrStatus;
using ironduke::meta::authoriseAttrWrite;
using ironduke::meta::classifyNamespace;
using ironduke::meta::decodeProvenance;
using ironduke::meta::encodeAttribute;
using ironduke::meta::encodeProvenance;
using ironduke::meta::isValidUtf8;
using ironduke::meta::kMaxAttrNameBytes;
using ironduke::meta::kMaxInlineAttrBytes;
using ironduke::meta::kMaxSpilledAttrBytes;
using ironduke::meta::kMaxVectorDims;
using ironduke::meta::kMinVectorDims;
using ironduke::meta::kProvenanceWireBytes;
using ironduke::meta::ProvenanceRecord;
using ironduke::meta::ProvenanceStatus;
using ironduke::meta::ProvenanceWire;
using ironduke::meta::Q15Vector;
using ironduke::meta::quantiseNormalised;
using ironduke::meta::QuantStatus;
using ironduke::meta::registerCentroid;
using ironduke::meta::TypedAttribute;
using ironduke::meta::VectorIndexStatus;
using ironduke::meta::VectorSimilarityIndex;

int main()
{
    // 1. Provenance record wire round-trip and invalid zero ID rejection.
    ProvenanceRecord rec { };
    rec.subvolumeId = __VERIFIER_nondet_ulonglong();
    rec.runId       = 1ULL;
    rec.sequence    = 1ULL;
    ProvenanceWire wire { };
    if (rec.subvolumeId == 0ULL) {
        assert(encodeProvenance(rec, wire) == ProvenanceStatus::InvalidArgs);
    } else {
        assert(encodeProvenance(rec, wire) == ProvenanceStatus::Ok);
        ProvenanceRecord out { };
        assert(decodeProvenance(wire, out) == ProvenanceStatus::Ok);
        assert(out.subvolumeId == rec.subvolumeId);
        assert(out.sequence == 1ULL);
    }
    assert(kProvenanceWireBytes == 200U);

    // 2. UTF-8 validator rejects lone continuation bytes and validates ASCII.
    const uint8_t badUtf8[1] = { 0x80U };
    assert(!isValidUtf8(badUtf8, 1U));
    const uint8_t ascii[2] = { 'o', 'k' };
    assert(isValidUtf8(ascii, 2U));
    assert(kMaxInlineAttrBytes == 256U);
    assert(kMaxSpilledAttrBytes == 65536U);
    assert(kMaxAttrNameBytes == 128U);

    // 3. Security namespace rejects unprivileged caller.
    assert(classifyNamespace("security.label", 14U) == AttrNamespace::Security);
    ironduke::access::CallerCreds userCreds { };
    userCreds.effectiveUid = 1000U;
    assert(
        authoriseAttrWrite("security.label", 14U, userCreds, ironduke::access::kRightWrite) == AttrAuthStatus::Denied);

    // 4. Vector quantiser rejects out-of-range dimensions and keeps bounds.
    Q15Vector qv { };
    assert(quantiseNormalised(nullptr, kMinVectorDims - 1U, qv) == QuantStatus::InvalidDimensions);
    assert(kMaxVectorDims == 1536U);
    assert(static_cast<uint8_t>(AttrStatus::Ok) == 0U);
    assert(static_cast<uint8_t>(VectorIndexStatus::Ok) == 0U);

    // 5. Mutator coverage for TypedAttributeCodec and VectorSimilarityIndex.
    TypedAttribute attr { };
    attr.nameLen = 1U;
    attr.name[0] = 'k';
    uint8_t attrBuf[8] { };
    assert(encodeAttribute(attr, attrBuf, sizeof(attrBuf)) == AttrStatus::CorruptWire
        || encodeAttribute(attr, attrBuf, sizeof(attrBuf)) == AttrStatus::InvalidArgs);
    VectorSimilarityIndex vIdx { };
    size_t outBucket = 0U;
    assert(registerCentroid(vIdx, qv, outBucket) == VectorIndexStatus::InvalidArgs
        || registerCentroid(vIdx, qv, outBucket) == VectorIndexStatus::Ok);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
