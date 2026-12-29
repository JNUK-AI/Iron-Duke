// @esbmc-extra-flags: --unwind 162
#include "ironduke/disk/CheckedArithmetic.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/disk/SuperblockWire.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned long long __VERIFIER_nondet_ulonglong(void);
extern "C" unsigned int __VERIFIER_nondet_uint(void);

using ironduke::disk::BlockBuffer;
using ironduke::disk::BlockIndex;
using ironduke::disk::computeBlockStartLba;
using ironduke::disk::decodeBlockIndexLe64;
using ironduke::disk::decodeSuperblock;
using ironduke::disk::decodeSuperblockHeader;
using ironduke::disk::encodeBlockIndexLe64;
using ironduke::disk::EncodedLe64;
using ironduke::disk::encodeSuperblock;
using ironduke::disk::encodeSuperblockHeader;
using ironduke::disk::kBlockBytes;
using ironduke::disk::kFormatVersion;
using ironduke::disk::kMaxVolumeBlocks;
using ironduke::disk::kMinVolumeBlocks;
using ironduke::disk::kSectorsPerBlockU64;
using ironduke::disk::kSuperblockHeaderBytes;
using ironduke::disk::kSuperblockMagic;
using ironduke::disk::SuperblockHeader;
using ironduke::disk::TransferStatus;
using ironduke::disk::validateBlockIndex;
using ironduke::disk::validateSuperblockFields;
using ironduke::disk::VolumeGeometry;

int main()
{
    const uint64_t totalBlocks = __VERIFIER_nondet_ulonglong();
    const uint64_t idxValue    = __VERIFIER_nondet_ulonglong();
    const VolumeGeometry geom { totalBlocks };
    const BlockIndex idx { idxValue };

    if (validateBlockIndex(geom, idx)) {
        assert(totalBlocks >= kMinVolumeBlocks);
        assert(totalBlocks <= kMaxVolumeBlocks);
        assert(idxValue < totalBlocks);

        const EncodedLe64 encoded = encodeBlockIndexLe64(idx);
        BlockIndex decoded { };
        assert(decodeBlockIndexLe64(encoded, geom, decoded));
        assert(decoded.value == idxValue);

        uint64_t startLba = 0ULL;
        assert(computeBlockStartLba(geom, idx, startLba) == TransferStatus::Ok);
        assert(startLba == idxValue * kSectorsPerBlockU64);
    }

    SuperblockHeader header { };
    header.magic              = kSuperblockMagic;
    header.formatVersion      = kFormatVersion;
    header.flags              = __VERIFIER_nondet_uint();
    header.generation         = __VERIFIER_nondet_ulonglong();
    header.totalBlocks        = totalBlocks;
    header.subvolumeTreeRoot  = __VERIFIER_nondet_ulonglong();
    header.extentTreeRoot     = __VERIFIER_nondet_ulonglong();
    header.casTreeRoot        = __VERIFIER_nondet_ulonglong();
    header.activeBootSubvolId = __VERIFIER_nondet_ulonglong();

    if (validateSuperblockFields(header)) {
        assert(header.generation >= 1ULL);
        assert(header.totalBlocks >= kMinVolumeBlocks);
        assert(header.totalBlocks <= kMaxVolumeBlocks);

        SuperblockHeader wireHdr { };
        wireHdr.magic                      = kSuperblockMagic;
        wireHdr.formatVersion              = kFormatVersion;
        wireHdr.flags                      = 1U;
        wireHdr.generation                 = 7ULL;
        wireHdr.totalBlocks                = 256ULL;
        wireHdr.subvolumeTreeRoot          = 18ULL;
        wireHdr.extentTreeRoot             = 19ULL;
        wireHdr.casTreeRoot                = 20ULL;
        wireHdr.activeBootSubvolId         = 1ULL;
        wireHdr.subvolumeTreeRootDigest[0] = 0xABU;
        wireHdr.extentTreeRootDigest[0]    = 0xCDU;
        wireHdr.casTreeRootDigest[0]       = 0xEFU;

        uint8_t wire[kSuperblockHeaderBytes] { };
        assert(encodeSuperblockHeader(wireHdr, wire));
        SuperblockHeader decodedHeader { };
        assert(decodeSuperblockHeader(wire, decodedHeader));
        assert(decodedHeader.magic == wireHdr.magic);
        assert(decodedHeader.formatVersion == wireHdr.formatVersion);
        assert(decodedHeader.flags == wireHdr.flags);
        assert(decodedHeader.generation == wireHdr.generation);
        assert(decodedHeader.totalBlocks == wireHdr.totalBlocks);
        assert(decodedHeader.subvolumeTreeRoot == wireHdr.subvolumeTreeRoot);
        assert(decodedHeader.extentTreeRoot == wireHdr.extentTreeRoot);
        assert(decodedHeader.casTreeRoot == wireHdr.casTreeRoot);
        assert(decodedHeader.activeBootSubvolId == wireHdr.activeBootSubvolId);
        assert(decodedHeader.subvolumeTreeRootDigest[0] == 0xABU);
        assert(decodedHeader.extentTreeRootDigest[0] == 0xCDU);
        assert(decodedHeader.casTreeRootDigest[0] == 0xEFU);

        SuperblockHeader badSb { };
        BlockBuffer sbBuf { };
        assert(!encodeSuperblock(badSb, sbBuf));
        SuperblockHeader decodedSb { };
        assert(!decodeSuperblock(sbBuf, decodedSb));
    }

    static_assert(sizeof(BlockBuffer) == kBlockBytes);

    // Checked unsigned arithmetic overflow and equivalence probes.
    const uint64_t lhs  = __VERIFIER_nondet_ulonglong();
    const uint64_t rhs  = __VERIFIER_nondet_ulonglong();
    uint64_t checkedOut = 0ULL;
    if (ironduke::disk::checkedAdd(lhs, rhs, checkedOut)) {
        assert(checkedOut >= lhs);
        assert(checkedOut >= rhs);
    }
    if (ironduke::disk::checkedMultiply(kBlockBytes, lhs, checkedOut)) {
        assert((checkedOut / kBlockBytes) == lhs);
    }
    assert(!ironduke::disk::checkedMultiply(UINT64_MAX, 2ULL, checkedOut));
    assert(ironduke::disk::checkedMultiply(0ULL, UINT64_MAX, checkedOut) && (checkedOut == 0ULL));
    if (ironduke::disk::isValidRange(lhs, rhs, kMaxVolumeBlocks)) {
        assert((lhs + rhs) <= kMaxVolumeBlocks);
    }
    if (ironduke::disk::checkedAlignUp(lhs, kBlockBytes, checkedOut)) {
        assert((checkedOut % kBlockBytes) == 0ULL);
        assert(checkedOut >= lhs);
    }
    if (ironduke::disk::checkedCeilDiv(lhs, kBlockBytes, checkedOut)) {
        assert(checkedOut == ((lhs / kBlockBytes) + (((lhs % kBlockBytes) != 0ULL) ? 1ULL : 0ULL)));
    }
    if (ironduke::disk::checkedInclusiveSpan(lhs, rhs, checkedOut)) {
        assert(lhs <= rhs);
        assert(checkedOut >= 1ULL);
    }

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
