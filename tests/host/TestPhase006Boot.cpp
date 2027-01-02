#include "ironduke/boot/BootEnvironmentSelector.hpp"
#include "ironduke/boot/GptPartitionLocator.hpp"
#include "ironduke/boot/RootfsHandoffWire.hpp"
#include "ironduke/boot/UefiBlockAdapter.hpp"
#include "ironduke/boot/VerifiedBootLoader.hpp"

#include <gtest/gtest.h>

#include <cstring>
#include <stdint.h>
#include <vector>

namespace {

using ironduke::boot::BootArtefactKind;
using ironduke::boot::BootArtefactSpec;
using ironduke::boot::BootEnvPins;
using ironduke::boot::BootLoadStatus;
using ironduke::boot::BootModuleWire;
using ironduke::boot::BootSelection;
using ironduke::boot::BootSelectStatus;
using ironduke::boot::BootSlotRole;
using ironduke::boot::buildGptTableWire;
using ironduke::boot::computeCrc32;
using ironduke::boot::decodeHandoff;
using ironduke::boot::encodeHandoff;
using ironduke::boot::FirmwareBlockReader;
using ironduke::boot::FirmwareMediaDescriptor;
using ironduke::boot::GptGuid;
using ironduke::boot::GptLocatorStatus;
using ironduke::boot::GptPartitionSpan;
using ironduke::boot::guidsEqual;
using ironduke::boot::HandoffStatus;
using ironduke::boot::ironDukeTypeGuid;
using ironduke::boot::isNonZeroGuid;
using ironduke::boot::isRoleHealthy;
using ironduke::boot::isValidBootArtefactSpec;
using ironduke::boot::isValidBootEnvPins;
using ironduke::boot::isValidHandoffDescriptor;
using ironduke::boot::kBootHandoffDigestOffset;
using ironduke::boot::kBootHandoffPayloadBytes;
using ironduke::boot::kGptEntryBytes;
using ironduke::boot::kGptHeaderBytes;
using ironduke::boot::kGptSectorBytes;
using ironduke::boot::kUefiSector4096Bytes;
using ironduke::boot::kUefiSector512Bytes;
using ironduke::boot::LoadedArtefactSummary;
using ironduke::boot::loadVerifiedArtefact;
using ironduke::boot::locateIronDukePartition;
using ironduke::boot::readMirroredPartitionBlock;
using ironduke::boot::readPartitionBlock;
using ironduke::boot::readRaidZ1StripeDataBlock;
using ironduke::boot::RootfsHandoffDescriptor;
using ironduke::boot::selectBootSubvolume;
using ironduke::boot::stampCanonicalBootModuleName;
using ironduke::boot::translateFilesystemBlockToLba;
using ironduke::boot::UefiReadStatus;
using ironduke::boot::validateUefiPartitionMedia;
using ironduke::boot::verifyGptHeaderCrc;
using ironduke::cow::SubvolumeId;
using ironduke::cow::SubvolumeRootEntry;
using ironduke::cow::SubvolumeRootTree;
using ironduke::cow::SubvolumeStatus;
using ironduke::cow::upsertRoot;
using ironduke::disk::BlockBuffer;
using ironduke::security::BlockIdentity;
using ironduke::security::computeBlockMerkleDigest;
using ironduke::security::Digest256;
using ironduke::security::encodeParity;
using ironduke::security::hashBlock;
using ironduke::security::hashBytes;
using ironduke::security::ParityConfig;
using ironduke::security::ParityStatus;
using ironduke::security::StripeView;

struct MockFirmwareDisk {
    uint32_t sectorBytes { 512U };
    bool present { true };
    bool failIo { false };
    std::vector<uint8_t> data { };

    [[nodiscard]] uint32_t blockBytes() const noexcept
    {
        return sectorBytes;
    }
    [[nodiscard]] bool isPresent() const noexcept
    {
        return present;
    }
    [[nodiscard]] bool readFirmwareBlocks(uint64_t startLba, size_t blockCount, uint8_t* outBytes) const noexcept
    {
        if (failIo || !present || (outBytes == nullptr)) {
            return false;
        }
        const size_t offset = static_cast<size_t>(startLba) * static_cast<size_t>(sectorBytes);
        const size_t nBytes = blockCount * static_cast<size_t>(sectorBytes);
        if ((offset + nBytes) > data.size()) {
            return false;
        }
        std::memcpy(outBytes, data.data() + offset, nBytes);
        return true;
    }
};

static_assert(FirmwareBlockReader<MockFirmwareDisk>, "MockFirmwareDisk satisfies FirmwareBlockReader");

GptGuid makeUniqueGuid(uint8_t seed)
{
    GptGuid g { };
    for (size_t i = 0U; i < 16U; ++i) {
        g.bytes[i] = static_cast<uint8_t>(seed + i);
    }
    return g;
}

TEST(Phase006Unit, GptCrc32AndPartitionDiscovery)
{
    // IEEE 802.3 CRC32 standard check vector: CRC32("123456789") == 0xCBF43926.
    const uint8_t vec[] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };
    EXPECT_EQ(computeCrc32(vec, 9U), 0xCBF43926U);
    EXPECT_EQ(computeCrc32(nullptr, 0U), 0U);

    const GptGuid idType = ironDukeTypeGuid();
    const GptGuid u0     = makeUniqueGuid(0x10U);
    const GptGuid u1     = makeUniqueGuid(0x30U);
    EXPECT_TRUE(isNonZeroGuid(idType));
    EXPECT_FALSE(isNonZeroGuid({ }));

    GptPartitionSpan spans[2] { };
    spans[0].typeGuid   = makeUniqueGuid(0xAAU); // unrelated partition
    spans[0].uniqueGuid = u0;
    spans[0].firstLba   = 34ULL;
    spans[0].lastLba    = 100ULL;
    spans[1].typeGuid   = idType;
    spans[1].uniqueGuid = u1;
    spans[1].firstLba   = 128ULL;
    spans[1].lastLba    = 2500ULL;
    spans[1].attributes = 0x55ULL;

    uint8_t hdr[kGptSectorBytes] { };
    uint8_t entries[2U * kGptEntryBytes] { };
    buildGptTableWire(spans, 2U, 4096ULL, hdr, entries);

    GptPartitionSpan found { };
    ASSERT_EQ(locateIronDukePartition(hdr, entries, sizeof(entries), nullptr, found), GptLocatorStatus::Ok);
    EXPECT_EQ(found.entryIndex, 1U);
    EXPECT_EQ(found.firstLba, 128ULL);
    EXPECT_EQ(found.lastLba, 2500ULL);
    EXPECT_TRUE(guidsEqual(found.uniqueGuid, u1));
    EXPECT_EQ(locateIronDukePartition(hdr, entries, sizeof(entries), &u1, found), GptLocatorStatus::Ok);
    EXPECT_EQ(locateIronDukePartition(hdr, entries, sizeof(entries), &u0, found), GptLocatorStatus::PartitionNotFound);

    // Reject bad header args, signature, header CRC32, array CRC32, and out-of-range LBA span.
    uint64_t meta[5] { };
    EXPECT_EQ(verifyGptHeaderCrc(nullptr, 0U, meta), GptLocatorStatus::InvalidArgs);
    uint8_t badHdr[kGptSectorBytes] { };
    std::memcpy(badHdr, hdr, kGptSectorBytes);
    badHdr[0] ^= 0xFFU;
    EXPECT_EQ(
        locateIronDukePartition(badHdr, entries, sizeof(entries), nullptr, found), GptLocatorStatus::BadSignature);
    std::memcpy(badHdr, hdr, kGptSectorBytes);
    badHdr[40] ^= 0x01U;
    EXPECT_EQ(
        locateIronDukePartition(badHdr, entries, sizeof(entries), nullptr, found), GptLocatorStatus::HeaderCrcMismatch);

    uint8_t badEntries[2U * kGptEntryBytes] { };
    std::memcpy(badEntries, entries, sizeof(entries));
    badEntries[0] ^= 0x01U;
    EXPECT_EQ(locateIronDukePartition(hdr, badEntries, sizeof(badEntries), nullptr, found),
        GptLocatorStatus::EntryArrayCrcMismatch);
    EXPECT_EQ(locateIronDukePartition(hdr, entries, 16U, nullptr, found), GptLocatorStatus::InvalidArgs);

    spans[1].lastLba = 9000ULL;
    buildGptTableWire(spans, 2U, 4096ULL, hdr, entries);
    EXPECT_EQ(locateIronDukePartition(hdr, entries, sizeof(entries), nullptr, found),
        GptLocatorStatus::InvalidPartitionBounds);

    // Standard 128-entry UEFI GPT table with Iron Duke partition at slot 127.
    std::vector<GptPartitionSpan> full128(128U);
    full128[127].typeGuid   = ironDukeTypeGuid();
    full128[127].uniqueGuid = u1;
    full128[127].firstLba   = 34ULL;
    full128[127].lastLba    = 2081ULL;
    uint8_t hdr128[kGptSectorBytes] { };
    std::vector<uint8_t> entries128(128U * kGptEntryBytes, 0U);
    buildGptTableWire(full128.data(), full128.size(), 4096ULL, hdr128, entries128.data());
    ASSERT_EQ(locateIronDukePartition(hdr128, entries128.data(), entries128.size(), &u1, found, sizeof(hdr128)),
        GptLocatorStatus::Ok);
    EXPECT_EQ(found.entryIndex, 127U);
    EXPECT_EQ(locateIronDukePartition(hdr128, entries128.data(), entries128.size(), &u1, found, 16U),
        GptLocatorStatus::InvalidArgs);
}

TEST(Phase006Unit, UefiBlockAdapter512And4096ReadOnlyTranslation)
{
    FirmwareMediaDescriptor m512 { static_cast<uint32_t>(kUefiSector512Bytes), 34ULL, 34ULL + 2048ULL - 1ULL, true };
    ASSERT_EQ(validateUefiPartitionMedia(m512), UefiReadStatus::Ok);
    EXPECT_EQ(validateUefiPartitionMedia({ 1024U, 0ULL, 4096ULL, true }), UefiReadStatus::UnsupportedBlockSize);
    EXPECT_EQ(validateUefiPartitionMedia({ 512U, 0ULL, 100ULL, true }), UefiReadStatus::InvalidMedia);
    EXPECT_EQ(validateUefiPartitionMedia({ 512U, 0ULL, 4096ULL, false }), UefiReadStatus::InvalidMedia);

    uint64_t lba = 0ULL;
    size_t cnt   = 0U;
    ASSERT_EQ(translateFilesystemBlockToLba(m512, 2ULL, lba, cnt), UefiReadStatus::Ok);
    EXPECT_EQ(lba, 34ULL + 16ULL);
    EXPECT_EQ(cnt, 8U);
    EXPECT_EQ(translateFilesystemBlockToLba(m512, 256ULL, lba, cnt), UefiReadStatus::OutOfPartitionBounds);

    FirmwareMediaDescriptor m4k { static_cast<uint32_t>(kUefiSector4096Bytes), 10ULL, 10ULL + 256ULL - 1ULL, true };
    ASSERT_EQ(translateFilesystemBlockToLba(m4k, 5ULL, lba, cnt), UefiReadStatus::Ok);
    EXPECT_EQ(lba, 15ULL);
    EXPECT_EQ(cnt, 1U);

    MockFirmwareDisk disk512 { 512U, true, false, std::vector<uint8_t>((34U + 2048U) * 512U, 0x5AU) };
    BlockBuffer out { };
    ASSERT_EQ(readPartitionBlock(disk512, m512, 0ULL, out), UefiReadStatus::Ok);
    EXPECT_EQ(out.bytes[0], 0x5AU);
    EXPECT_EQ(out.bytes[4095], 0x5AU);

    disk512.failIo = true;
    EXPECT_EQ(readPartitionBlock(disk512, m512, 0ULL, out), UefiReadStatus::FirmwareIoError);
    disk512.present = false;
    EXPECT_EQ(readPartitionBlock(disk512, m512, 0ULL, out), UefiReadStatus::InvalidMedia);
}

TEST(Phase006Unit, BootEnvironmentSelectorPriorityAndDeduplication)
{
    SubvolumeRootTree tree { };
    auto addRoot = [&](uint64_t id, uint64_t gen, uint8_t tag) {
        SubvolumeRootEntry e { };
        e.id                  = SubvolumeId { id };
        e.rootBlockIdx        = 20ULL + id;
        e.generation          = gen;
        e.rootDigest.bytes[0] = tag;
        ASSERT_EQ(upsertRoot(tree, e), SubvolumeStatus::Ok);
    };
    addRoot(10ULL, 5ULL, 0xAAU); // active
    addRoot(11ULL, 6ULL, 0xBBU); // trial
    addRoot(9ULL, 4ULL, 0xCCU); // fallback

    BootEnvPins badPins { };
    EXPECT_FALSE(isValidBootEnvPins(badPins));
    EXPECT_EQ(selectBootSubvolume(tree, badPins, true, true, true).status, BootSelectStatus::InvalidPins);
    badPins.activeSubvolume = SubvolumeId { 10ULL };
    badPins.trialArmed      = true;
    EXPECT_FALSE(isValidBootEnvPins(badPins));
    EXPECT_FALSE(isRoleHealthy(BootSlotRole::None, true, true, true));

    // Armed healthy trial wins and disarms itself.
    BootEnvPins pins { SubvolumeId { 11ULL }, SubvolumeId { 10ULL }, SubvolumeId { 9ULL }, true };
    BootSelection s1 = selectBootSubvolume(tree, pins, true, true, true);
    ASSERT_EQ(s1.status, BootSelectStatus::Selected);
    EXPECT_EQ(s1.chosenRole, BootSlotRole::Trial);
    EXPECT_EQ(s1.subvolumeId.value, 11ULL);
    EXPECT_TRUE(s1.trialConsumed);
    EXPECT_FALSE(pins.trialArmed);

    // Disarmed skips trial and boots active.
    BootSelection s2 = selectBootSubvolume(tree, pins, true, true, true);
    ASSERT_EQ(s2.status, BootSelectStatus::Selected);
    EXPECT_EQ(s2.chosenRole, BootSlotRole::Active);
    EXPECT_EQ(s2.subvolumeId.value, 10ULL);

    // Duplicate fallback == active is deduplicated cleanly.
    BootEnvPins dupPins { SubvolumeId { 0ULL }, SubvolumeId { 10ULL }, SubvolumeId { 10ULL }, false };
    BootSelection s3 = selectBootSubvolume(tree, dupPins, false, false, true);
    EXPECT_EQ(s3.status, BootSelectStatus::AllEnvironmentsFailed);
    EXPECT_EQ(s3.attemptsTried, 1U);
}

TEST(Phase006Unit, RootfsHandoffWire4096RoundTripAndTamper)
{
    RootfsHandoffDescriptor desc { };
    desc.partitionGuid       = makeUniqueGuid(0x70U);
    desc.selectedSubvolume   = SubvolumeId { 10ULL };
    desc.generation          = 42ULL;
    desc.selectedRole        = BootSlotRole::Fallback;
    desc.degradedBoot        = true;
    desc.rootDigest.bytes[0] = 0x99U;
    stampCanonicalBootModuleName(desc.moduleName);
    ASSERT_TRUE(isValidHandoffDescriptor(desc));

    BootModuleWire wire { };
    ASSERT_EQ(encodeHandoff(desc, wire), HandoffStatus::Ok);
    RootfsHandoffDescriptor decoded { };
    ASSERT_EQ(decodeHandoff(wire, decoded), HandoffStatus::Ok);
    EXPECT_STREQ(decoded.moduleName, "ironduke.boot");
    EXPECT_TRUE(guidsEqual(decoded.partitionGuid, desc.partitionGuid));
    EXPECT_EQ(decoded.selectedSubvolume.value, 10ULL);
    EXPECT_EQ(decoded.generation, 42ULL);
    EXPECT_EQ(decoded.selectedRole, BootSlotRole::Fallback);
    EXPECT_TRUE(decoded.degradedBoot);
    EXPECT_EQ(decoded.rootDigest.bytes[0], 0x99U);

    // Reject corrupt digest, non-zero pad, bad magic, bad module name, and invalid descriptor.
    BootModuleWire bad = wire;
    bad.bytes[kBootHandoffDigestOffset] ^= 0x11U;
    EXPECT_EQ(decodeHandoff(bad, decoded), HandoffStatus::CorruptWire);
    bad                                 = wire;
    bad.bytes[kBootHandoffPayloadBytes] = 0x01U;
    EXPECT_EQ(decodeHandoff(bad, decoded), HandoffStatus::CorruptWire);
    bad          = wire;
    bad.bytes[0] = 0x00U;
    auto d       = hashBytes(bad.bytes, kBootHandoffDigestOffset);
    std::memcpy(bad.bytes + kBootHandoffDigestOffset, d.bytes, 32U);
    EXPECT_EQ(decodeHandoff(bad, decoded), HandoffStatus::CorruptWire);
    bad           = wire;
    bad.bytes[16] = 'x';
    d             = hashBytes(bad.bytes, kBootHandoffDigestOffset);
    std::memcpy(bad.bytes + kBootHandoffDigestOffset, d.bytes, 32U);
    EXPECT_EQ(decodeHandoff(bad, decoded), HandoffStatus::CorruptWire);

    RootfsHandoffDescriptor invalid { };
    EXPECT_EQ(encodeHandoff(invalid, wire), HandoffStatus::InvalidDescriptor);
}

TEST(Phase006Integration, DegradedRaid1AndRaidZ1VerifiedKernelLoad)
{
    const FirmwareMediaDescriptor m4k { 4096U, 0ULL, 255ULL, true };
    const size_t totalBytes = 256U * 4096U;
    BlockBuffer d0 { };
    BlockBuffer d1 { };
    BlockBuffer p0 { };
    std::memset(d0.bytes, 0x33, 4096U);
    std::memset(d1.bytes, 0x77, 4096U);
    StripeView sv { };
    sv.dataBlocks[0]    = &d0;
    sv.dataBlocks[1]    = &d1;
    sv.parityBlocks[0]  = &p0;
    sv.dataPresent[0]   = true;
    sv.dataPresent[1]   = true;
    sv.parityPresent[0] = false;
    ASSERT_EQ(encodeParity(ParityConfig { 2U, 1U }, sv, 4096U), ParityStatus::Ok);

    // Degraded RAID-1: drive 0 offline, drive 1 matches expected BLAKE3 digest.
    MockFirmwareDisk r1a { 4096U, false, false, std::vector<uint8_t>(totalBytes, 0U) };
    MockFirmwareDisk r1b { 4096U, true, false, std::vector<uint8_t>(totalBytes, 0U) };
    std::memcpy(r1b.data.data(), d0.bytes, 4096U);
    const MockFirmwareDisk* mirrorPair[2] = { &r1a, &r1b };
    const Digest256 rawDig                = hashBlock(d0);
    BlockBuffer healed { };
    ASSERT_EQ(readMirroredPartitionBlock(mirrorPair, m4k, 0ULL, rawDig, healed), UefiReadStatus::Ok);
    EXPECT_EQ(std::memcmp(healed.bytes, d0.bytes, 4096U), 0);

    // Degraded RAID-Z1: data shard 0 failed, reconstruct from data shard 1 + parity 0.
    MockFirmwareDisk z0 { 4096U, false, false, std::vector<uint8_t>(totalBytes, 0U) };
    MockFirmwareDisk z1 { 4096U, true, false, std::vector<uint8_t>(totalBytes, 0U) };
    MockFirmwareDisk zp { 4096U, true, false, std::vector<uint8_t>(totalBytes, 0U) };
    std::memcpy(z1.data.data(), d1.bytes, 4096U);
    std::memcpy(zp.data.data(), p0.bytes, 4096U);
    const MockFirmwareDisk* zStripe[3] = { &z0, &z1, &zp };
    const ironduke::boot::RaidZ1ReadRequest zReq0 { 0ULL, 0U, rawDig };
    BlockBuffer rebuilt { };
    ASSERT_EQ(readRaidZ1StripeDataBlock(zStripe, m4k, zReq0, rebuilt), UefiReadStatus::Ok);
    EXPECT_EQ(std::memcmp(rebuilt.bytes, d0.bytes, 4096U), 0);
    const ironduke::boot::RaidZ1ReadRequest zReqBad { 0ULL, 2U, rawDig };
    EXPECT_EQ(readRaidZ1StripeDataBlock(zStripe, m4k, zReqBad, rebuilt), UefiReadStatus::InvalidMedia);

    // Silent bit-rot on online target shard 0 must be detected, healed, and re-verified.
    MockFirmwareDisk z0Rot { 4096U, true, false, std::vector<uint8_t>(totalBytes, 0U) };
    std::memcpy(z0Rot.data.data(), d0.bytes, 4096U);
    z0Rot.data[42] ^= 0x01U;
    const MockFirmwareDisk* zRotStripe[3] = { &z0Rot, &z1, &zp };
    rebuilt                               = BlockBuffer { };
    ASSERT_EQ(readRaidZ1StripeDataBlock(zRotStripe, m4k, zReq0, rebuilt), UefiReadStatus::Ok);
    EXPECT_EQ(std::memcmp(rebuilt.bytes, d0.bytes, 4096U), 0);

    // Double-shard bit-rot must fail closed with QuorumLost and zeroed output buffer.
    MockFirmwareDisk z1Rot = z1;
    z1Rot.data[7] ^= 0x80U;
    const MockFirmwareDisk* zDoubleRot[3] = { &z0Rot, &z1Rot, &zp };
    std::memset(rebuilt.bytes, 0xCC, 4096U);
    EXPECT_EQ(readRaidZ1StripeDataBlock(zDoubleRot, m4k, zReq0, rebuilt), UefiReadStatus::QuorumLost);
    EXPECT_EQ(rebuilt.bytes[0], 0U);
    EXPECT_EQ(rebuilt.bytes[4095], 0U);
}

TEST(Phase006System, CorruptTrialFallsBackAndEmitsValidBootModule)
{
    SubvolumeRootTree tree { };
    SubvolumeRootEntry trial { };
    trial.id           = SubvolumeId { 2ULL };
    trial.rootBlockIdx = 22ULL;
    trial.generation   = 8ULL;
    ASSERT_EQ(upsertRoot(tree, trial), SubvolumeStatus::Ok);
    SubvolumeRootEntry active { };
    active.id           = SubvolumeId { 1ULL };
    active.rootBlockIdx = 21ULL;
    active.generation   = 7ULL;
    ASSERT_EQ(upsertRoot(tree, active), SubvolumeStatus::Ok);
    SubvolumeRootEntry fb { };
    fb.id           = SubvolumeId { 3ULL };
    fb.rootBlockIdx = 23ULL;
    fb.generation   = 6ULL;
    ASSERT_EQ(upsertRoot(tree, fb), SubvolumeStatus::Ok);

    BootEnvPins pins { SubvolumeId { 2ULL }, SubvolumeId { 1ULL }, SubvolumeId { 3ULL }, true };
    const BootSelection sel = selectBootSubvolume(tree, pins, false, false, true);
    ASSERT_EQ(sel.status, BootSelectStatus::Selected);
    EXPECT_EQ(sel.chosenRole, BootSlotRole::Fallback);
    EXPECT_EQ(sel.subvolumeId.value, 3ULL);
    EXPECT_FALSE(pins.trialArmed);

    RootfsHandoffDescriptor desc { };
    desc.partitionGuid     = makeUniqueGuid(0x55U);
    desc.selectedSubvolume = sel.subvolumeId;
    desc.generation        = sel.generation;
    desc.selectedRole      = sel.chosenRole;
    desc.rootDigest        = sel.rootDigest;
    BootModuleWire wire { };
    ASSERT_EQ(encodeHandoff(desc, wire), HandoffStatus::Ok);
    RootfsHandoffDescriptor back { };
    ASSERT_EQ(decodeHandoff(wire, back), HandoffStatus::Ok);
    EXPECT_EQ(back.selectedSubvolume.value, 3ULL);
}

TEST(Phase006Security, SingleBitKernelTamperScrubsBufferAndRejectsJump)
{
    const FirmwareMediaDescriptor m4k { 4096U, 0ULL, 255ULL, true };
    MockFirmwareDisk disk { 4096U, true, false, std::vector<uint8_t>(256U * 4096U, 0U) };
    BlockBuffer blk { };
    std::memset(blk.bytes, 0xAB, 4096U);
    std::memcpy(disk.data.data(), blk.bytes, 4096U);

    BootArtefactSpec spec { };
    spec.kind                           = BootArtefactKind::KernelElf;
    spec.subvolumeId                    = 1ULL;
    spec.byteLength                     = 128ULL;
    spec.blockCount                     = 1U;
    spec.blocks[0].fsBlockIdx           = 0ULL;
    spec.blocks[0].generation           = 4ULL;
    spec.blocks[0].expectedMerkleDigest = computeBlockMerkleDigest(blk, BlockIdentity { 1ULL, 0ULL, 4ULL });
    spec.expectedImageDigest            = hashBytes(blk.bytes, 128U);
    ASSERT_TRUE(isValidBootArtefactSpec(spec));

    uint8_t image[128] { };
    const LoadedArtefactSummary ok = loadVerifiedArtefact(disk, m4k, spec, image, sizeof(image));
    ASSERT_EQ(ok.status, BootLoadStatus::Ok);
    EXPECT_TRUE(ok.executableReady);
    EXPECT_EQ(ok.bytesLoaded, 128U);
    EXPECT_EQ(image[0], 0xABU);

    // Flip 1 single bit in kernel.elf -> reject boot and scrub output buffer to zero.
    disk.data[10] ^= 0x01U;
    const LoadedArtefactSummary bad = loadVerifiedArtefact(disk, m4k, spec, image, sizeof(image));
    EXPECT_EQ(bad.status, BootLoadStatus::MerkleMismatch);
    EXPECT_FALSE(bad.executableReady);
    EXPECT_EQ(image[0], 0U);
    EXPECT_EQ(image[127], 0U);

    // BufferTooSmall and ImageDigestMismatch also fail closed.
    disk.data[10] ^= 0x01U;
    EXPECT_EQ(loadVerifiedArtefact(disk, m4k, spec, image, 16U).status, BootLoadStatus::BufferTooSmall);
    spec.expectedImageDigest.bytes[0] ^= 0xFFU;
    EXPECT_EQ(loadVerifiedArtefact(disk, m4k, spec, image, sizeof(image)).status, BootLoadStatus::ImageDigestMismatch);
}

TEST(Phase006Fault, ExhaustedBootEnvironmentsAndCollapsedQuorumFailClosed)
{
    SubvolumeRootTree empty { };
    BootEnvPins pins { SubvolumeId { 2ULL }, SubvolumeId { 1ULL }, SubvolumeId { 3ULL }, true };
    const BootSelection halted = selectBootSubvolume(empty, pins, true, true, true);
    EXPECT_EQ(halted.status, BootSelectStatus::AllEnvironmentsFailed);
    EXPECT_EQ(halted.chosenRole, BootSlotRole::None);
    EXPECT_EQ(halted.attemptsTried, 3U);

    const FirmwareMediaDescriptor m4k { 4096U, 0ULL, 255ULL, true };
    const MockFirmwareDisk* noMirrors[2] = { nullptr, nullptr };
    BlockBuffer out { };
    EXPECT_EQ(readMirroredPartitionBlock(noMirrors, m4k, 0ULL, { }, out), UefiReadStatus::QuorumLost);

    const MockFirmwareDisk* noZ1[3] = { nullptr, nullptr, nullptr };
    EXPECT_EQ(readRaidZ1StripeDataBlock(noZ1, m4k, ironduke::boot::RaidZ1ReadRequest { 0ULL, 0U, { } }, out),
        UefiReadStatus::QuorumLost);
}

TEST(Phase006Integration, SuperblockRootDegradedRaid1LoadAndVerifiedBootSelection)
{
    const FirmwareMediaDescriptor m4k { 4096U, 0ULL, 255ULL, true };
    const size_t totalBytes = 256U * 4096U;
    MockFirmwareDisk diskA { 4096U, true, false, std::vector<uint8_t>(totalBytes, 0U) };
    MockFirmwareDisk diskB { 4096U, true, false, std::vector<uint8_t>(totalBytes, 0U) };

    // 1. Write a real superblock ring slot + Merkle-signed BTree root node and resolve both.
    ironduke::cow::BTreeNode rootNode { };
    rootNode.header.subvolumeId  = 1ULL;
    rootNode.header.nodeBlockIdx = 20ULL;
    rootNode.header.generation   = 5ULL;
    rootNode.header.level        = 0U;
    rootNode.header.entryCount   = 0U;
    BlockBuffer rootWire { };
    Digest256 rootDig { };
    ASSERT_TRUE(ironduke::cow::encodeNode(rootNode, rootWire, &rootDig));
    std::memcpy(diskA.data.data() + (20U * 4096U), rootWire.bytes, 4096U);

    ironduke::disk::SuperblockHeader sb { };
    sb.generation        = 5ULL;
    sb.totalBlocks       = 256ULL;
    sb.subvolumeTreeRoot = 20ULL;
    std::memcpy(sb.subvolumeTreeRootDigest, rootDig.bytes, sizeof(rootDig.bytes));
    BlockBuffer sbWire { };
    ASSERT_TRUE(ironduke::disk::encodeSuperblock(sb, sbWire));
    const uint32_t slot = ironduke::disk::slotForGeneration(sb.generation);
    BlockBuffer dummy { };
    static_cast<void>(dummy);
    ironduke::disk::BlockIndex sbBlk { };
    ASSERT_TRUE(ironduke::disk::slotBlockIndex(ironduke::disk::VolumeGeometry { 256ULL }, slot, sbBlk));
    std::memcpy(diskA.data.data() + (sbBlk.value * 4096U), sbWire.bytes, 4096U);

    ironduke::disk::SuperblockHeader outSb { };
    ironduke::cow::ShadowTreeRoot outTree { };
    ASSERT_EQ(ironduke::boot::resolveBootSuperblockAndRoot(diskA, m4k, outSb, outTree), BootLoadStatus::Ok);
    EXPECT_EQ(outSb.generation, 5ULL);
    EXPECT_EQ(outTree.blockIdx, 20ULL);
    EXPECT_EQ(outTree.generation, 5ULL);

    // 2. Degraded RAID-1 multi-block kernel.elf load succeeds with 1 bit-rotted member.
    std::vector<uint8_t> kernel(6000U, 0x5CU);
    kernel[4096] = 0x9AU;
    std::memcpy(diskA.data.data() + (30U * 4096U), kernel.data(), 4096U);
    std::memcpy(diskA.data.data() + (31U * 4096U), kernel.data() + 4096U, 6000U - 4096U);
    diskB.data = diskA.data;
    diskA.data[(30U * 4096U) + 12U] ^= 0xFFU; // Corrupt block 30 on member A.

    BootArtefactSpec spec { };
    spec.kind        = BootArtefactKind::KernelElf;
    spec.subvolumeId = 1ULL;
    spec.byteLength  = kernel.size();
    spec.blockCount  = 2U;
    BlockBuffer kb0 { };
    BlockBuffer kb1 { };
    std::memcpy(kb0.bytes, kernel.data(), 4096U);
    std::memcpy(kb1.bytes, kernel.data() + 4096U, 6000U - 4096U);
    spec.blocks[0]           = { 30ULL, 3ULL, computeBlockMerkleDigest(kb0, BlockIdentity { 1ULL, 30ULL, 3ULL }) };
    spec.blocks[1]           = { 31ULL, 3ULL, computeBlockMerkleDigest(kb1, BlockIdentity { 1ULL, 31ULL, 3ULL }) };
    spec.expectedImageDigest = hashBytes(kernel.data(), kernel.size());

    std::vector<uint8_t> loadedBuf(kernel.size(), 0U);
    const MockFirmwareDisk* pair[2] = { &diskA, &diskB };
    const LoadedArtefactSummary sum
        = ironduke::boot::loadVerifiedArtefactDegradedRaid1(pair, m4k, spec, loadedBuf.data(), loadedBuf.size());
    ASSERT_EQ(sum.status, BootLoadStatus::Ok);
    EXPECT_TRUE(sum.executableReady);
    EXPECT_EQ(std::memcmp(loadedBuf.data(), kernel.data(), kernel.size()), 0);

    // 3. selectVerifiedBootSubvolume falls back from corrupt trial to healthy active kernel.
    SubvolumeRootTree tree { };
    SubvolumeRootEntry trialEntry { SubvolumeId { 2ULL }, 20ULL, 8ULL, rootDig, false, true };
    SubvolumeRootEntry activeEntry { SubvolumeId { 1ULL }, 20ULL, 5ULL, rootDig, false, true };
    ASSERT_EQ(upsertRoot(tree, trialEntry), SubvolumeStatus::Ok);
    ASSERT_EQ(upsertRoot(tree, activeEntry), SubvolumeStatus::Ok);
    BootArtefactSpec badSpec = spec;
    badSpec.subvolumeId      = 2ULL;
    badSpec.expectedImageDigest.bytes[0] ^= 0xFFU;
    std::vector<uint8_t> trialOut(kernel.size(), 0U);
    std::vector<uint8_t> activeOut(kernel.size(), 0U);
    std::vector<uint8_t> fbOut(kernel.size(), 0U);
    const ironduke::boot::BootEnvCandidate cands[3] = {
        { badSpec, trialOut.data(), trialOut.size() },
        { spec, activeOut.data(), activeOut.size() },
        { spec, fbOut.data(), fbOut.size() },
    };
    BootEnvPins pins { SubvolumeId { 2ULL }, SubvolumeId { 1ULL }, SubvolumeId { 0ULL }, true };
    const BootSelection sel = ironduke::boot::selectVerifiedBootSubvolume(diskB, m4k, tree, pins, cands);
    ASSERT_EQ(sel.status, BootSelectStatus::Selected);
    EXPECT_EQ(sel.chosenRole, BootSlotRole::Active);
    EXPECT_EQ(sel.subvolumeId.value, 1ULL);
    EXPECT_FALSE(pins.trialArmed);
}

TEST(Phase006Security, AuditForgedRootSpoofedSubvolAndRotatedRaidZ1)
{
    const FirmwareMediaDescriptor m4k { 4096U, 0ULL, 255ULL, true };
    MockFirmwareDisk disk { 4096U, true, false, std::vector<uint8_t>(256U * 4096U, 0U) };

    // Forged root with mismatched nodeBlockIdx must fail MerkleMismatch.
    ironduke::cow::BTreeNode forged { };
    forged.header.subvolumeId  = 1ULL;
    forged.header.nodeBlockIdx = 99ULL;
    forged.header.generation   = 1ULL;
    BlockBuffer forgedWire { };
    Digest256 forgedDig { };
    ASSERT_TRUE(ironduke::cow::encodeNode(forged, forgedWire, &forgedDig));
    std::memcpy(disk.data.data() + (18U * 4096U), forgedWire.bytes, 4096U);
    ironduke::disk::SuperblockHeader sb { };
    sb.generation        = 1ULL;
    sb.totalBlocks       = 256ULL;
    sb.subvolumeTreeRoot = 18ULL;
    std::memcpy(sb.subvolumeTreeRootDigest, forgedDig.bytes, 32U);
    BlockBuffer sbWire { };
    ASSERT_TRUE(ironduke::disk::encodeSuperblock(sb, sbWire));
    ironduke::disk::BlockIndex sbBlk { };
    ASSERT_TRUE(ironduke::disk::slotBlockIndex(ironduke::disk::VolumeGeometry { 256ULL }, 1U, sbBlk));
    std::memcpy(disk.data.data() + (sbBlk.value * 4096U), sbWire.bytes, 4096U);
    ironduke::disk::SuperblockHeader outSb { };
    ironduke::cow::ShadowTreeRoot outTree { };
    EXPECT_EQ(ironduke::boot::resolveBootSuperblockAndRoot(disk, m4k, outSb, outTree), BootLoadStatus::MerkleMismatch);

    // Valid nodeBlockIdx with tampered superblock root digest must fail MerkleMismatch.
    ironduke::cow::BTreeNode goodRoot { };
    goodRoot.header.subvolumeId  = 1ULL;
    goodRoot.header.nodeBlockIdx = 18ULL;
    goodRoot.header.generation   = 1ULL;
    BlockBuffer goodWire { };
    Digest256 goodDig { };
    ASSERT_TRUE(ironduke::cow::encodeNode(goodRoot, goodWire, &goodDig));
    std::memcpy(disk.data.data() + (18U * 4096U), goodWire.bytes, 4096U);
    goodDig.bytes[0] = static_cast<uint8_t>(goodDig.bytes[0] ^ 0xFFU);
    std::memcpy(sb.subvolumeTreeRootDigest, goodDig.bytes, 32U);
    ASSERT_TRUE(ironduke::disk::encodeSuperblock(sb, sbWire));
    std::memcpy(disk.data.data() + (sbBlk.value * 4096U), sbWire.bytes, 4096U);
    EXPECT_EQ(ironduke::boot::resolveBootSuperblockAndRoot(disk, m4k, outSb, outTree), BootLoadStatus::MerkleMismatch);

    // Rotated RAID-Z1 stripeIndex=1 written by raid::writeFullStripe must read cleanly via boot adapter.
    BlockBuffer d0 { };
    BlockBuffer d1 { };
    d0.bytes[0]                 = 0x11U;
    d1.bytes[0]                 = 0x22U;
    const BlockBuffer* plain[2] = { &d0, &d1 };
    BlockBuffer mBuf[3] { };
    ironduke::raid::RaidZStripe z { };
    z.profile     = ironduke::raid::RaidProfile::RaidZ1;
    z.memberCount = 3U;
    z.stripeIndex = 1ULL;
    for (size_t m = 0U; m < 3U; ++m) {
        z.memberBuffers[m] = &mBuf[m];
        z.memberOnline[m]  = true;
    }
    ASSERT_EQ(ironduke::raid::writeFullStripe(z, 1ULL, 1ULL, plain, 2U), ironduke::raid::RaidZStatus::Ok);
    MockFirmwareDisk rDrv[3] = {
        { 4096U, true, false, std::vector<uint8_t>(256U * 4096U, 0U) },
        { 4096U, true, false, std::vector<uint8_t>(256U * 4096U, 0U) },
        { 4096U, true, false, std::vector<uint8_t>(256U * 4096U, 0U) },
    };
    for (size_t m = 0U; m < 3U; ++m) {
        std::memcpy(rDrv[m].data.data(), mBuf[m].bytes, 4096U);
    }
    const MockFirmwareDisk* readers[3] = { &rDrv[0], &rDrv[1], &rDrv[2] };
    ironduke::boot::RaidZ1ReadRequest req { };
    req.fsBlockIdx      = 0ULL;
    req.targetDataShard = 0U;
    req.expectedDigest  = hashBlock(d0);
    req.stripeIndex     = 1ULL;
    BlockBuffer out { };
    ASSERT_EQ(readRaidZ1StripeDataBlock(readers, m4k, req, out), UefiReadStatus::Ok);
    EXPECT_EQ(out.bytes[0], 0x11U);

    // Domain-separated rotated RAID-Z1 read with non-zero subvolumeId and distinct fsBlockIdx.
    ironduke::boot::RaidZ1ReadRequest merkleReq { };
    merkleReq.fsBlockIdx      = 0ULL;
    merkleReq.targetDataShard = 1U;
    merkleReq.stripeIndex     = 1ULL;
    merkleReq.subvolumeId     = 1ULL;
    merkleReq.generation      = 1ULL;
    merkleReq.expectedDigest  = ironduke::security::computeBlockMerkleDigest(d1, { 1ULL, 3ULL, 1ULL });
    ASSERT_EQ(readRaidZ1StripeDataBlock(readers, m4k, merkleReq, out), UefiReadStatus::Ok);
    EXPECT_EQ(out.bytes[0], 0x22U);

    // generation == 0 with non-zero subvolumeId must fail closed.
    merkleReq.generation = 0ULL;
    EXPECT_EQ(readRaidZ1StripeDataBlock(readers, m4k, merkleReq, out), UefiReadStatus::QuorumLost);
}

} // namespace
