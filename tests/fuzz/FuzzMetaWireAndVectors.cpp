#include "ironduke/meta/ProvenanceRecordWire.hpp"
#include "ironduke/meta/TypedAttributeCodec.hpp"
#include "ironduke/meta/VectorQuantiser.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ironduke::meta::ProvenanceWire pw { };
    const size_t pCopy = (size < ironduke::meta::kProvenanceWireBytes) ? size : ironduke::meta::kProvenanceWireBytes;
    for (size_t i = 0U; i < pCopy; ++i) {
        pw.bytes[i] = data[i];
    }
    ironduke::meta::ProvenanceRecord rec { };
    const ironduke::meta::ProvenanceStatus pRc = ironduke::meta::decodeProvenance(pw, rec);
    if (pRc == ironduke::meta::ProvenanceStatus::Ok) {
        assert(rec.subvolumeId != 0ULL);
        assert(rec.runId != 0ULL);
        assert(rec.sequence != 0ULL);
    }

    ironduke::meta::TypedAttribute attr { };
    const ironduke::meta::AttrStatus aRc = ironduke::meta::decodeAttribute(data, size, attr);
    if (aRc == ironduke::meta::AttrStatus::Ok) {
        assert(attr.nameLen > 0U);
        assert(attr.nameLen <= ironduke::meta::kMaxAttrNameBytes);
        assert(attr.valueLen <= ironduke::meta::kMaxSpilledAttrBytes);
        if (!attr.spilled && (attr.kind == ironduke::meta::AttrKind::Utf8)) {
            assert(ironduke::meta::isValidUtf8(attr.inlineValue, attr.valueLen));
        }
    }

    (void)ironduke::meta::isValidUtf8(data, size);

    if (size >= ironduke::meta::kMinVectorDims) {
        double emb[ironduke::meta::kMinVectorDims] { };
        for (size_t i = 0U; i < ironduke::meta::kMinVectorDims; ++i) {
            emb[i] = static_cast<double>(static_cast<int8_t>(data[i]));
        }
        ironduke::meta::Q15Vector qv { };
        const ironduke::meta::QuantStatus qRc
            = ironduke::meta::quantiseNormalised(emb, ironduke::meta::kMinVectorDims, qv);
        if (qRc == ironduke::meta::QuantStatus::Ok) {
            assert(qv.dims == ironduke::meta::kMinVectorDims);
            for (size_t i = 0U; i < ironduke::meta::kMinVectorDims; ++i) {
                assert((qv.values[i] >= -ironduke::meta::kQ15Scale) && (qv.values[i] <= ironduke::meta::kQ15Scale));
            }
        }
    }
    return 0;
}
