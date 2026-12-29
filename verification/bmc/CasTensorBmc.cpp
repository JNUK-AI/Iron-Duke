// @esbmc-extra-flags: --unwind 70
#include "ironduke/cas/CasDigestIndex.hpp"
#include "ironduke/cas/ImmutableExtentPin.hpp"
#include "ironduke/cas/TensorExtentAligner.hpp"
#include "ironduke/cas/TensorSharedWindow.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned long long __VERIFIER_nondet_ulonglong(void);
extern "C" unsigned int __VERIFIER_nondet_uint(void);

using ironduke::cas::AlignedTensorPlacement;
using ironduke::cas::AlignStatus;
using ironduke::cas::CasEntry;
using ironduke::cas::CasEntryWire;
using ironduke::cas::CasIndexStatus;
using ironduke::cas::decodeCasEntryWire;
using ironduke::cas::encodeCasEntryWire;
using ironduke::cas::exportWindow;
using ironduke::cas::ImmutableExtentPinTable;
using ironduke::cas::isExtentPinned;
using ironduke::cas::isValidCasExtent;
using ironduke::cas::kMaxCasBlocks;
using ironduke::cas::kMaxCasBytes;
using ironduke::cas::kMaxWindowBytes;
using ironduke::cas::kMaxWindowPages;
using ironduke::cas::kMinCasBytes;
using ironduke::cas::kWindowProtReadOnly;
using ironduke::cas::planAlignedTensor;
using ironduke::cas::releaseWindow;
using ironduke::cas::SharedWindowDesc;
using ironduke::cas::TensorExportRequest;
using ironduke::cas::TensorSliceSpec;
using ironduke::cas::TensorWindowMapper;
using ironduke::cas::WindowStatus;
using ironduke::cow::ExtentAllocator;
using ironduke::security::Digest256;

int main()
{
    // 1. CAS index entry validation and 56 B wire round-trip bounds.
    const uint64_t rawStart = __VERIFIER_nondet_ulonglong();
    const uint64_t rawBlks  = __VERIFIER_nondet_ulonglong();
    const uint64_t rawBytes = __VERIFIER_nondet_ulonglong();
    if (rawBytes <= static_cast<uint64_t>(kMaxCasBytes)) {
        CasEntry entry { };
        entry.extent.startBlock = rawStart;
        entry.extent.blockCount = rawBlks;
        entry.byteLength        = static_cast<size_t>(rawBytes);
        if (isValidCasExtent(entry)) {
            assert(entry.byteLength >= kMinCasBytes);
            assert(entry.byteLength <= kMaxCasBytes);
            assert((entry.byteLength % 4096U) == 0U);
            assert((entry.extent.blockCount >= 1ULL) && (entry.extent.blockCount <= kMaxCasBlocks));
        }
    }
    const CasEntry fixedEntry { { }, { 20ULL, 4ULL }, 16384U };
    CasEntryWire wire { };
    encodeCasEntryWire(fixedEntry, wire);
    CasEntry decoded { };
    assert(decodeCasEntryWire(wire, decoded) == CasIndexStatus::Ok);
    assert(decoded.extent.startBlock == 20ULL);
    assert(decoded.extent.blockCount == 4ULL);
    assert(decoded.byteLength == 16384U);

    // 2. Tensor extent alignment places GGUF slices on 4096 B boundaries.
    ExtentAllocator alloc { 18ULL, 4096ULL, 18ULL, 1ULL, 0U, { } };
    const uint64_t cursor   = __VERIFIER_nondet_ulonglong();
    const uint64_t sliceLen = __VERIFIER_nondet_ulonglong();
    TensorSliceSpec spec { 7ULL, cursor, sliceLen };
    AlignedTensorPlacement placed { };
    if (planAlignedTensor(cursor, spec, alloc, placed) == AlignStatus::Ok) {
        assert((placed.alignedFileOffset % 4096ULL) == 0ULL);
        assert(placed.alignedFileOffset >= cursor);
        assert(placed.leadingPadBytes < 4096ULL);
    }

    // 3. Shared tensor window validation rejects writable/executable and oversized requests.
    TensorExportRequest req { };
    req.clientId           = 1ULL;
    req.subvolumeId        = 1ULL;
    req.alignedFileOffset  = 4096ULL;
    req.extent             = { 18ULL, 1ULL };
    req.byteLength         = static_cast<size_t>(__VERIFIER_nondet_uint());
    req.requestedProtFlags = __VERIFIER_nondet_uint();
    if (ironduke::cas::validateWindowRequest(req) == WindowStatus::Ok) {
        assert(req.requestedProtFlags == kWindowProtReadOnly);
        assert((req.byteLength >= 1U) && (req.byteLength <= kMaxWindowBytes));
    }

    // 4. Verified export pins the extent and release clears the pin.
    TensorWindowMapper mapper { };
    ImmutableExtentPinTable pins { };
    Digest256 digest { };
    digest.bytes[0]                   = 0x42U;
    req.byteLength                    = 4096U;
    req.requestedProtFlags            = kWindowProtReadOnly;
    req.expectedParent.identity       = { 1ULL, 18ULL, 1ULL };
    req.expectedParent.expectedDigest = digest;
    req.observedDigest                = digest;
    req.observedGeneration            = 1ULL;
    SharedWindowDesc win { };
    assert(exportWindow(mapper, pins, req, win) == WindowStatus::Ok);
    assert(win.protFlags == kWindowProtReadOnly);
    assert(isExtentPinned(pins, 1ULL, req.extent));
    assert(releaseWindow(mapper, pins, win.windowId) == WindowStatus::Ok);
    assert(!isExtentPinned(pins, 1ULL, req.extent));
    uint64_t alignedOut = 0ULL;
    assert(ironduke::cas::alignUpToBlockBoundary(1ULL, alignedOut) && (alignedOut == 4096ULL));
    ironduke::cas::GgufHeaderPrefixWire gguf { };
    uint64_t tensorCount = 0ULL;
    assert(ironduke::cas::validateGgufPrefix(gguf, tensorCount) == AlignStatus::InvalidHeader);
    uint64_t totalBlks = 0ULL;
    assert(ironduke::cas::prevalidateTensorPlan(4096ULL, nullptr, 0U, totalBlks) == AlignStatus::Ok);
    size_t clientWins = 0U;
    assert(ironduke::cas::clientMappedBytes(mapper, 1ULL, clientWins) == 0ULL);
    ironduke::access::AuthorityContext authCtx { };
    ironduke::access::CapabilityBadge badge { };
    ironduke::access::CallerCreds creds { };
    ironduke::posix::InodeRecord targetInode { };
    ironduke::access::DacRequest dacReq { };
    assert(!ironduke::access::authoriseOperation(authCtx, badge, creds, targetInode, dacReq).granted);
    ironduke::cow::ShadowBlockStore emptyStore { };
    ironduke::cow::ShadowTreeRoot emptyRoot { };
    ironduke::cow::BTreeChildPtr outChild { };
    assert(ironduke::cow::lookup(emptyStore, emptyRoot, { 0ULL, 0ULL }, outChild) == ironduke::cow::TreeStatus::NotFound);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
