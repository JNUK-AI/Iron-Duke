#include "ironduke/cas/CasDigestIndex.hpp"
#include "ironduke/cas/TensorExtentAligner.hpp"
#include "ironduke/cas/TensorSharedWindow.hpp"

#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ironduke::cas::CasEntryWire entryWire { };
    const size_t entryCopy = (size < sizeof(entryWire.bytes)) ? size : sizeof(entryWire.bytes);
    for (size_t i = 0U; i < entryCopy; ++i) {
        entryWire.bytes[i] = data[i];
    }
    ironduke::cas::CasEntry entry { };
    (void)ironduke::cas::decodeCasEntryWire(entryWire, entry);

    ironduke::cas::GgufHeaderPrefixWire ggufWire { };
    const size_t ggufCopy = (size < sizeof(ggufWire.bytes)) ? size : sizeof(ggufWire.bytes);
    for (size_t i = 0U; i < ggufCopy; ++i) {
        ggufWire.bytes[i] = data[i];
    }
    uint64_t tensorCount = 0ULL;
    (void)ironduke::cas::validateGgufPrefix(ggufWire, tensorCount);

    uint64_t offsetHint = 0ULL;
    uint64_t sliceLen   = 0ULL;
    if (size >= 16U) {
        for (size_t b = 0U; b < 8U; ++b) {
            offsetHint = offsetHint | (static_cast<uint64_t>(data[b]) << (b * 8U));
            sliceLen   = sliceLen | (static_cast<uint64_t>(data[8U + b]) << (b * 8U));
        }
    }
    uint64_t aligned = 0ULL;
    (void)ironduke::cas::alignUpToBlockBoundary(offsetHint, aligned);

    ironduke::cow::ExtentAllocator alloc { };
    if (ironduke::cow::initExtentAllocator(alloc, 256ULL, 0ULL) == ironduke::cow::AllocStatus::Ok) {
        const ironduke::cas::TensorSliceSpec spec { 1ULL, offsetHint, sliceLen };
        ironduke::cas::AlignedExtentPlan plan { };
        (void)ironduke::cas::planGgufTensorLayout(128ULL, &spec, 1U, alloc, plan);
    }

    ironduke::cas::TensorExportRequest req { };
    req.clientId           = 1ULL;
    req.subvolumeId        = 1ULL;
    req.alignedFileOffset  = offsetHint;
    req.extent             = { 18ULL, (size % 8U) + 1U };
    req.byteLength         = static_cast<size_t>(sliceLen & 0x7FFFFFULL);
    req.requestedProtFlags = (size > 0U) ? static_cast<uint32_t>(data[0] & 0x07U) : 0U;
    (void)ironduke::cas::validateWindowRequest(req);
    return 0;
}
