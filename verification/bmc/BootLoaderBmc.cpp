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

    // 5. Direct linkage checks for GPT locator, handoff decode, and verified loader fail-closed paths.
    uint8_t shortGpt[ironduke::boot::kGptHeaderBytes] { };
    shortGpt[0] = __VERIFIER_nondet_uchar();
    ironduke::boot::GptPartitionSpan foundSpan { };
    if (shortGpt[0] != 'E') {
        assert(ironduke::boot::locateIronDukePartition(shortGpt, nullptr, 0U, nullptr, foundSpan, sizeof(shortGpt))
            != ironduke::boot::GptLocatorStatus::Ok);
    }
    ironduke::boot::BootModuleWire badWire { };
    badWire.bytes[ironduke::boot::kBootHandoffPayloadBytes] = 0xFFU;
    RootfsHandoffDescriptor badDesc { };
    assert(ironduke::boot::decodeHandoff(badWire, badDesc) != ironduke::boot::HandoffStatus::Ok);
    struct NullReader {
        bool isPresent() const noexcept
        {
            return false;
        }
        uint32_t blockBytes() const noexcept
        {
            return kUefiSector512Bytes;
        }
        bool readFirmwareBlocks(uint64_t, size_t, uint8_t*) const noexcept
        {
            return false;
        }
    } nullReader { };
    BootArtefactSpec invalidSpec { };
    uint8_t imgOut[4] { 0xAAU, 0xAAU, 0xAAU, 0xAAU };
    const ironduke::boot::LoadedArtefactSummary sum
        = ironduke::boot::loadVerifiedArtefact(nullReader, med, invalidSpec, imgOut, sizeof(imgOut));
    assert(sum.status == ironduke::boot::BootLoadStatus::InvalidSpec);
    assert(!sum.executableReady);
    assert(sum.bytesLoaded == 0U);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
