// @esbmc-extra-flags: --unwind 20
#include "ironduke/boot/GptPartitionLocator.hpp"
#include "ironduke/boot/RootfsHandoffWire.hpp"
#include "ironduke/boot/UefiBlockAdapter.hpp"
#include "ironduke/boot/VerifiedBootLoader.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned long long __VERIFIER_nondet_ulonglong(void);
extern "C" unsigned int __VERIFIER_nondet_uint(void);
extern "C" unsigned char __VERIFIER_nondet_uchar(void);

using ironduke::boot::BootArtefactKind;
using ironduke::boot::BootArtefactSpec;
using ironduke::boot::BootSlotRole;
using ironduke::boot::computeCrc32;
using ironduke::boot::FirmwareMediaDescriptor;
using ironduke::boot::GptGuid;
using ironduke::boot::guidsEqual;
using ironduke::boot::ironDukeTypeGuid;
using ironduke::boot::isNonZeroGuid;
using ironduke::boot::isValidBootArtefactSpec;
using ironduke::boot::isValidHandoffDescriptor;
using ironduke::boot::kBootModuleBytes;
using ironduke::boot::kBootModuleNameBytes;
using ironduke::boot::kUefiSector4096Bytes;
using ironduke::boot::kUefiSector512Bytes;
using ironduke::boot::RootfsHandoffDescriptor;
using ironduke::boot::stampCanonicalBootModuleName;
using ironduke::boot::translateFilesystemBlockToLba;
using ironduke::boot::UefiReadStatus;
using ironduke::cow::SubvolumeId;

int main()
{
    // 1. GPT GUID equality and IEEE CRC32 determinism.
    const GptGuid canon = ironDukeTypeGuid();
    assert(isNonZeroGuid(canon));
    assert(guidsEqual(canon, canon));
    const uint8_t sample[2] = { __VERIFIER_nondet_uchar(), __VERIFIER_nondet_uchar() };
    assert(computeCrc32(sample, 2U) == computeCrc32(sample, 2U));

    // 2. UEFI read-only block translation bounds for 512 B and 4096 B media.
    const uint32_t blkSz = __VERIFIER_nondet_uint();
    const uint64_t fsIdx = __VERIFIER_nondet_ulonglong();
    const FirmwareMediaDescriptor med { blkSz, 34ULL, 4096ULL, true };
    uint64_t startLba  = 0ULL;
    size_t sectorCount = 0U;
    if (translateFilesystemBlockToLba(med, fsIdx, startLba, sectorCount) == UefiReadStatus::Ok) {
        assert((blkSz == kUefiSector512Bytes) || (blkSz == kUefiSector4096Bytes));
        assert((sectorCount == 8U) || (sectorCount == 1U));
        assert(startLba >= med.partitionFirstLba);
        assert((startLba + static_cast<uint64_t>(sectorCount) - 1ULL) <= med.partitionLastLba);
    }

    // 3. Verified boot artefact specification coverage invariant.
    BootArtefactSpec spec { };
    spec.kind        = BootArtefactKind::KernelElf;
    spec.subvolumeId = __VERIFIER_nondet_ulonglong();
    spec.byteLength  = __VERIFIER_nondet_ulonglong();
    spec.blockCount  = __VERIFIER_nondet_uint();
    if (isValidBootArtefactSpec(spec)) {
        assert(spec.subvolumeId >= 1ULL);
        assert((spec.blockCount >= 1U) && (spec.blockCount <= ironduke::boot::kMaxBootArtefactBlocks));
        assert(spec.byteLength >= 1ULL);
    }

    // 4. Rootfs BootModule handoff descriptor validation and canonical tag.
    RootfsHandoffDescriptor desc { };
    desc.partitionGuid     = canon;
    desc.selectedSubvolume = SubvolumeId { __VERIFIER_nondet_ulonglong() };
    desc.generation        = __VERIFIER_nondet_ulonglong();
    desc.selectedRole      = static_cast<BootSlotRole>(__VERIFIER_nondet_uchar());
    if (isValidHandoffDescriptor(desc)) {
        assert(desc.selectedSubvolume.value >= 1ULL);
        assert(desc.generation >= 1ULL);
        assert((static_cast<uint32_t>(desc.selectedRole) >= 1U) && (static_cast<uint32_t>(desc.selectedRole) <= 3U));
    }
    char tag[kBootModuleNameBytes] { };
    stampCanonicalBootModuleName(tag);
    assert(tag[0] == 'i');
    assert(tag[12] == 't');
    assert(tag[13] == '\0');
    assert(kBootModuleBytes == 4096U);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
