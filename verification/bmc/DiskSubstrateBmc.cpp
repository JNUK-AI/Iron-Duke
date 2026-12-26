// @esbmc-extra-flags: --unwind 66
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
using ironduke::disk::encodeSuperblock;
using ironduke::disk::encodeSuperblockHeader;
using ironduke::disk::EncodedLe64;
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
        BlockIndex decoded {};
        assert(decodeBlockIndexLe64(encoded, geom, decoded));
        assert(decoded.value == idxValue);

        uint64_t startLba = 0ULL;
        assert(computeBlockStartLba(geom, idx, startLba) == TransferStatus::Ok);
        assert(startLba == idxValue * kSectorsPerBlockU64);
    }

    SuperblockHeader header {};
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

        uint8_t wire[kSuperblockHeaderBytes] {};
        assert(encodeSuperblockHeader(header, wire));
        SuperblockHeader decodedHeader {};
        assert(decodeSuperblockHeader(wire, decodedHeader));
        assert(decodedHeader.magic == header.magic);
        assert(decodedHeader.formatVersion == header.formatVersion);
        assert(decodedHeader.flags == header.flags);
        assert(decodedHeader.generation == header.generation);
        assert(decodedHeader.totalBlocks == header.totalBlocks);
        assert(decodedHeader.subvolumeTreeRoot == header.subvolumeTreeRoot);
        assert(decodedHeader.extentTreeRoot == header.extentTreeRoot);
        assert(decodedHeader.casTreeRoot == header.casTreeRoot);
        assert(decodedHeader.activeBootSubvolId == header.activeBootSubvolId);

        SuperblockHeader badSb { };
        BlockBuffer sbBuf { };
        assert(!encodeSuperblock(badSb, sbBuf));
        SuperblockHeader decodedSb { };
        assert(!decodeSuperblock(sbBuf, decodedSb));
    }

    static_assert(sizeof(BlockBuffer) == kBlockBytes);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
