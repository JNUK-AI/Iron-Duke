#include "ironduke/disk/BlockDeviceContract.hpp"
#include "ironduke/disk/CheckpointCommitter.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/MountRecovery.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/disk/SuperblockRing.hpp"
#include "ironduke/disk/SuperblockWire.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <gtest/gtest.h>

namespace {

using ironduke::disk::BlockBuffer;
using ironduke::disk::BlockDevice;
using ironduke::disk::BlockIndex;
using ironduke::disk::commitCheckpoint;
using ironduke::disk::CommitOutcome;
using ironduke::disk::CommitStatus;
using ironduke::disk::computeBlockStartLba;
using ironduke::disk::computeRingSlots;
using ironduke::disk::decodeBlockIndexLe64;
using ironduke::disk::decodeSuperblock;
using ironduke::disk::decodeSuperblockHeader;
using ironduke::disk::deriveVolumeGeometry;
using ironduke::disk::DeviceGeometry;
using ironduke::disk::DeviceStatus;
using ironduke::disk::encodeBlockIndexLe64;
using ironduke::disk::EncodedLe64;
using ironduke::disk::encodeSuperblock;
using ironduke::disk::encodeSuperblockHeader;
using ironduke::disk::isMetadataProtectedBlock;
using ironduke::disk::isReservedBootPadBlock;
using ironduke::disk::isValidVolumeBlocks;
using ironduke::disk::kBlockBytes;
using ironduke::disk::kBootPadBlocks;
using ironduke::disk::kFormatVersion;
using ironduke::disk::kMaxDeviceSectors;
using ironduke::disk::kMaxShadowBatchBlocks;
using ironduke::disk::kMaxVolumeBlocks;
using ironduke::disk::kMinDeviceSectors;
using ironduke::disk::kMinVolumeBlocks;
using ironduke::disk::kPrimarySlotBase;
using ironduke::disk::kRingSlotCount;
using ironduke::disk::kSectorBytes;
using ironduke::disk::kSectorsPerBlock;
using ironduke::disk::kSuperblockDigestOffset;
using ironduke::disk::kSuperblockHeaderBytes;
using ironduke::disk::kSuperblockMagic;
using ironduke::disk::nextSlotIndex;
using ironduke::disk::readBlock;
using ironduke::disk::RecoveryChoice;
using ironduke::disk::RecoveryStatus;
using ironduke::disk::selectHighestGenerationSlot;
using ironduke::disk::selectLatestValidSuperblock;
using ironduke::disk::ShadowBlockWrite;
using ironduke::disk::slotBlockIndex;
using ironduke::disk::slotForGeneration;
using ironduke::disk::SuperblockHeader;
using ironduke::disk::SuperblockRingSlots;
using ironduke::disk::TransferStatus;
using ironduke::disk::validateBlockIndex;
using ironduke::disk::validateDeviceGeometry;
using ironduke::disk::validateSuperblockFields;
using ironduke::disk::VolumeGeometry;
using ironduke::disk::writeBlock;
using ironduke::disk::writeShadowBatch;

class MockBlockDevice final {
public:
    explicit MockBlockDevice(uint64_t sectors, uint32_t sectorSize = kSectorBytes, bool init = true)
        : m_sectors(sectors)
        , m_sectorBytes(sectorSize)
        , m_initialised(init)
        , m_storage(static_cast<size_t>(sectors * static_cast<uint64_t>(sectorSize)), 0U)
    {
    }

    bool isInitialised() const noexcept
    {
        return m_initialised;
    }

    uint64_t sectorCount() const noexcept
    {
        return m_sectors;
    }

    uint32_t sectorBytes() const noexcept
    {
        return m_sectorBytes;
    }

    uint32_t readSectors(uint64_t lba, uint32_t count, uint8_t* dst, size_t len) noexcept
    {
        if (m_failReadAfter == 0) {
            return m_shortReadCount;
        }
        if (m_failReadAfter > 0) {
            --m_failReadAfter;
        }
        const size_t bytes = static_cast<size_t>(count) * static_cast<size_t>(m_sectorBytes);
        const size_t off   = static_cast<size_t>(lba) * static_cast<size_t>(m_sectorBytes);
        if ((dst == nullptr) || (bytes > len) || (off + bytes > m_storage.size())) {
            return 0U;
        }
        std::memcpy(dst, m_storage.data() + off, bytes);
        return count;
    }

    uint32_t writeSectors(uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept
    {
        if (m_failWriteAfter == 0) {
            return m_shortWriteCount;
        }
        if (m_failWriteAfter > 0) {
            --m_failWriteAfter;
        }
        const size_t bytes = static_cast<size_t>(count) * static_cast<size_t>(m_sectorBytes);
        const size_t off   = static_cast<size_t>(lba) * static_cast<size_t>(m_sectorBytes);
        if ((src == nullptr) || (bytes > len) || (off + bytes > m_storage.size())) {
            return 0U;
        }
        std::memcpy(m_storage.data() + off, src, bytes);
        return count;
    }

    bool flush() noexcept
    {
        ++m_flushCount;
        if (m_failFlushAt == static_cast<int32_t>(m_flushCount)) {
            return false;
        }
        return true;
    }

    void setFailRead(int32_t after, uint32_t shortCount = 4U) noexcept
    {
        m_failReadAfter  = after;
        m_shortReadCount = shortCount;
    }

    void setFailWrite(int32_t after, uint32_t shortCount = 3U) noexcept
    {
        m_failWriteAfter  = after;
        m_shortWriteCount = shortCount;
    }

    void setFailFlushAt(int32_t callIndex) noexcept
    {
        m_failFlushAt = callIndex;
    }

    uint32_t flushCount() const noexcept
    {
        return m_flushCount;
    }

    void corruptByte(uint64_t blockIndex, size_t offset) noexcept
    {
        const size_t pos = static_cast<size_t>(blockIndex * kBlockBytes) + offset;
        m_storage[pos]   = static_cast<uint8_t>(m_storage[pos] ^ 0xFFU);
    }

private:
    uint64_t m_sectors { 0ULL };
    uint32_t m_sectorBytes { kSectorBytes };
    bool m_initialised { false };
    std::vector<uint8_t> m_storage { };
    int32_t m_failReadAfter { -1 };
    uint32_t m_shortReadCount { 0U };
    int32_t m_failWriteAfter { -1 };
    uint32_t m_shortWriteCount { 0U };
    int32_t m_failFlushAt { -1 };
    uint32_t m_flushCount { 0U };
};

static_assert(BlockDevice<MockBlockDevice>);

SuperblockHeader makeHeader(uint64_t gen, uint64_t totalBlocks)
{
    SuperblockHeader header { };
    header.magic              = kSuperblockMagic;
    header.formatVersion      = kFormatVersion;
    header.flags              = 0U;
    header.generation         = gen;
    header.totalBlocks        = totalBlocks;
    header.subvolumeTreeRoot  = 20ULL;
    header.extentTreeRoot     = 21ULL;
    header.casTreeRoot        = 0ULL;
    header.activeBootSubvolId = 1ULL;
    return header;
}

TEST(Phase001Unit, DiskGeometryBoundsAndLittleEndianRoundTrip)
{
    EXPECT_FALSE(isValidVolumeBlocks(kMinVolumeBlocks - 1ULL));
    EXPECT_TRUE(isValidVolumeBlocks(kMinVolumeBlocks));
    EXPECT_TRUE(isValidVolumeBlocks(kMaxVolumeBlocks));
    EXPECT_FALSE(isValidVolumeBlocks(kMaxVolumeBlocks + 1ULL));

    const VolumeGeometry validGeom { 512ULL };
    EXPECT_TRUE(validateBlockIndex(validGeom, { 0ULL }));
    EXPECT_TRUE(validateBlockIndex(validGeom, { 511ULL }));
    EXPECT_FALSE(validateBlockIndex(validGeom, { 512ULL }));
    EXPECT_FALSE(validateBlockIndex({ 100ULL }, { 0ULL }));

    const EncodedLe64 encoded = encodeBlockIndexLe64({ 0x0102ULL });
    EXPECT_EQ(encoded.bytes[0], 0x02U);
    EXPECT_EQ(encoded.bytes[1], 0x01U);
    BlockIndex decoded { };
    ASSERT_TRUE(decodeBlockIndexLe64(encoded, validGeom, decoded));
    EXPECT_EQ(decoded.value, 0x0102ULL);

    const EncodedLe64 outOfRange = encodeBlockIndexLe64({ 900ULL });
    EXPECT_FALSE(decodeBlockIndexLe64(outOfRange, validGeom, decoded));
}

TEST(Phase001Unit, BlockDeviceContractRejectsInvalidGeometry)
{
    EXPECT_EQ(validateDeviceGeometry({ kMinDeviceSectors, kSectorBytes, false }), DeviceStatus::NotInitialised);
    EXPECT_EQ(validateDeviceGeometry({ kMinDeviceSectors, 4096U, true }), DeviceStatus::InvalidSectorSize);
    EXPECT_EQ(validateDeviceGeometry({ kMinDeviceSectors - 1ULL, kSectorBytes, true }), DeviceStatus::CapacityTooSmall);
    EXPECT_EQ(validateDeviceGeometry({ kMaxDeviceSectors + 1ULL, kSectorBytes, true }), DeviceStatus::CapacityTooLarge);

    VolumeGeometry vol { };
    EXPECT_EQ(deriveVolumeGeometry({ kMinDeviceSectors, 4096U, true }, vol), DeviceStatus::InvalidSectorSize);
    EXPECT_EQ(deriveVolumeGeometry({ kMinDeviceSectors * 2ULL, kSectorBytes, true }, vol), DeviceStatus::Ok);
    EXPECT_EQ(vol.totalBlocks, kMinVolumeBlocks * 2ULL);
}

TEST(Phase001Unit, SectorTransportComputesLbaAndTransfersFullBlocks)
{
    uint64_t lba = 0ULL;
    EXPECT_EQ(computeBlockStartLba({ 512ULL }, { 25ULL }, lba), TransferStatus::Ok);
    EXPECT_EQ(lba, 200ULL);
    EXPECT_EQ(computeBlockStartLba({ 512ULL }, { 512ULL }, lba), TransferStatus::OutOfRange);
    EXPECT_EQ(computeBlockStartLba({ kMaxVolumeBlocks }, { kMaxVolumeBlocks - 1ULL }, lba), TransferStatus::Ok);
    EXPECT_EQ(computeBlockStartLba({ kMaxVolumeBlocks + 1ULL }, { 0ULL }, lba), TransferStatus::OutOfRange);

    MockBlockDevice dev(256ULL * kSectorsPerBlock);
    BlockBuffer src { };
    src.bytes[0]   = 0xABU;
    src.bytes[513] = 0xCDU;
    ASSERT_EQ(writeBlock(dev, { 30ULL }, src), TransferStatus::Ok);

    BlockBuffer dst { };
    ASSERT_EQ(readBlock(dev, { 30ULL }, dst), TransferStatus::Ok);
    EXPECT_EQ(dst.bytes[0], 0xABU);
    EXPECT_EQ(dst.bytes[513], 0xCDU);
}

TEST(Phase001Unit, SuperblockWireRoundTripAndValidation)
{
    const SuperblockHeader good = makeHeader(7ULL, 512ULL);
    EXPECT_TRUE(validateSuperblockFields(good));

    SuperblockHeader bad = good;
    bad.magic            = 0x1234ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad               = good;
    bad.formatVersion = 2U;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad            = good;
    bad.generation = 0ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad             = good;
    bad.totalBlocks = 10ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad                   = good;
    bad.subvolumeTreeRoot = 600ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad                = good;
    bad.extentTreeRoot = 600ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad             = good;
    bad.casTreeRoot = 600ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));

    uint8_t headerWire[kSuperblockHeaderBytes] { };
    EXPECT_FALSE(encodeSuperblockHeader(bad, headerWire));
    ASSERT_TRUE(encodeSuperblockHeader(good, headerWire));
    SuperblockHeader decHeader { };
    ASSERT_TRUE(decodeSuperblockHeader(headerWire, decHeader));
    EXPECT_EQ(decHeader.generation, 7ULL);
    headerWire[0] = 0x00U;
    EXPECT_FALSE(decodeSuperblockHeader(headerWire, decHeader));

    BlockBuffer sbWire { };
    EXPECT_FALSE(encodeSuperblock(bad, sbWire));
    ASSERT_TRUE(encodeSuperblock(good, sbWire));
    ASSERT_TRUE(decodeSuperblock(sbWire, decHeader));
    EXPECT_EQ(decHeader.activeBootSubvolId, 1ULL);

    // Verify independent 128-bit halves and full diffusion across the superblock body.
    uint8_t baseDigest[32] { };
    std::memcpy(baseDigest, sbWire.bytes + 4064U, 32U);
    EXPECT_NE(std::memcmp(baseDigest, baseDigest + 16U, 16U), 0);

    BlockBuffer flippedHead = sbWire;
    flippedHead.bytes[0] ^= 0x01U;
    uint8_t headDigest[32] { };
    ironduke::disk::computeSuperblockDigest(flippedHead, headDigest);
    EXPECT_NE(std::memcmp(baseDigest, headDigest, 16U), 0);
    EXPECT_NE(std::memcmp(baseDigest + 16U, headDigest + 16U, 16U), 0);

    BlockBuffer flippedTail = sbWire;
    flippedTail.bytes[4063] ^= 0x80U;
    uint8_t tailDigest[32] { };
    ironduke::disk::computeSuperblockDigest(flippedTail, tailDigest);
    EXPECT_NE(std::memcmp(baseDigest, tailDigest, 16U), 0);
    EXPECT_NE(std::memcmp(baseDigest + 16U, tailDigest + 16U, 16U), 0);
}

TEST(Phase001Unit, SuperblockRingLayoutAndRotation)
{
    EXPECT_TRUE(isReservedBootPadBlock({ 0ULL }));
    EXPECT_TRUE(isReservedBootPadBlock({ kBootPadBlocks - 1ULL }));
    EXPECT_FALSE(isReservedBootPadBlock({ kBootPadBlocks }));

    const VolumeGeometry geom { 512ULL };
    BlockIndex slotBlk { };
    EXPECT_FALSE(slotBlockIndex({ 10ULL }, 0U, slotBlk));
    EXPECT_FALSE(slotBlockIndex(geom, kRingSlotCount, slotBlk));
    ASSERT_TRUE(slotBlockIndex(geom, 0U, slotBlk));
    EXPECT_EQ(slotBlk.value, kPrimarySlotBase);
    ASSERT_TRUE(slotBlockIndex(geom, 1U, slotBlk));
    EXPECT_EQ(slotBlk.value, kPrimarySlotBase + 1ULL);
    ASSERT_TRUE(slotBlockIndex(geom, 2U, slotBlk));
    EXPECT_EQ(slotBlk.value, 510ULL);
    ASSERT_TRUE(slotBlockIndex(geom, 3U, slotBlk));
    EXPECT_EQ(slotBlk.value, 511ULL);

    SuperblockRingSlots slots { };
    EXPECT_FALSE(computeRingSlots({ 5ULL }, slots));
    ASSERT_TRUE(computeRingSlots(geom, slots));
    EXPECT_EQ(slots.slots[0], 16ULL);
    EXPECT_EQ(slots.slots[3], 511ULL);

    EXPECT_EQ(slotForGeneration(4ULL), 0U);
    EXPECT_EQ(slotForGeneration(5ULL), 1U);
    EXPECT_EQ(nextSlotIndex(3U), 0U);
    EXPECT_TRUE(isMetadataProtectedBlock(geom, { 5ULL }));
    EXPECT_TRUE(isMetadataProtectedBlock(geom, { 16ULL }));
    EXPECT_TRUE(isMetadataProtectedBlock(geom, { 511ULL }));
    EXPECT_TRUE(isMetadataProtectedBlock({ 10ULL }, { 20ULL }));
    EXPECT_FALSE(isMetadataProtectedBlock(geom, { 20ULL }));
}

TEST(Phase001Unit, SelectHighestGenerationSlotBehavior)
{
    const bool allInvalid[kRingSlotCount] = { false, false, false, false };
    const uint64_t gensA[kRingSlotCount]  = { 1ULL, 2ULL, 3ULL, 4ULL };
    uint32_t winner                       = 0U;
    uint32_t validCount                   = 0U;
    EXPECT_FALSE(selectHighestGenerationSlot(allInvalid, gensA, winner, validCount));
    EXPECT_EQ(validCount, 0U);

    const bool mixed[kRingSlotCount]     = { true, false, true, true };
    const uint64_t gensB[kRingSlotCount] = { 4ULL, 99ULL, 9ULL, 7ULL };
    ASSERT_TRUE(selectHighestGenerationSlot(mixed, gensB, winner, validCount));
    EXPECT_EQ(winner, 2U);
    EXPECT_EQ(validCount, 3U);
}

TEST(Phase001Unit, CheckpointCommitRejectsInvalidInputs)
{
    MockBlockDevice badDev(256ULL * kSectorsPerBlock, 4096U, true);
    const SuperblockHeader h1 = makeHeader(1ULL, 256ULL);
    EXPECT_EQ(commitCheckpoint(badDev, 0ULL, h1, nullptr, 0U).status, CommitStatus::InvalidDevice);

    MockBlockDevice dev(256ULL * kSectorsPerBlock);
    EXPECT_EQ(commitCheckpoint(dev, 1ULL, h1, nullptr, 0U).status, CommitStatus::InvalidSuperblock);
    EXPECT_EQ(
        commitCheckpoint(dev, 0ULL, makeHeader(1ULL, 512ULL), nullptr, 0U).status, CommitStatus::InvalidSuperblock);
    // Reject 4k and non-consecutive generation skips so the previous valid slot is never overwritten in place.
    ASSERT_EQ(commitCheckpoint(dev, 0ULL, makeHeader(1ULL, 256ULL), nullptr, 0U).status, CommitStatus::Ok);
    EXPECT_EQ(
        commitCheckpoint(dev, 1ULL, makeHeader(5ULL, 256ULL), nullptr, 0U).status, CommitStatus::InvalidSuperblock);
    EXPECT_EQ(
        commitCheckpoint(dev, 1ULL, makeHeader(9ULL, 256ULL), nullptr, 0U).status, CommitStatus::InvalidSuperblock);
    const RecoveryChoice intact = selectLatestValidSuperblock(dev);
    ASSERT_EQ(intact.status, RecoveryStatus::Ok);
    EXPECT_EQ(intact.header.generation, 1ULL);
    EXPECT_EQ(intact.selectedSlot, 1U);

    const VolumeGeometry geom { 256ULL };
    EXPECT_EQ(writeShadowBatch(dev, geom, nullptr, 1U), CommitStatus::InvalidShadowBatch);
    EXPECT_EQ(writeShadowBatch(dev, geom, nullptr, kMaxShadowBatchBlocks + 1U), CommitStatus::InvalidShadowBatch);

    BlockBuffer data { };
    const ShadowBlockWrite protectedWrite { { 16ULL }, &data };
    EXPECT_EQ(writeShadowBatch(dev, geom, &protectedWrite, 1U), CommitStatus::InvalidShadowBatch);
    const ShadowBlockWrite nullBufWrite { { 25ULL }, nullptr };
    EXPECT_EQ(writeShadowBatch(dev, geom, &nullBufWrite, 1U), CommitStatus::InvalidShadowBatch);
}

TEST(Phase001Integration, TwoBarrierCommitWritesShadowAndAdvancesRing)
{
    MockBlockDevice dev(256ULL * kSectorsPerBlock);
    BlockBuffer shadow { };
    shadow.bytes[0]                 = 0x5AU;
    const ShadowBlockWrite batch[1] = { { { 25ULL }, &shadow } };

    const CommitOutcome out1 = commitCheckpoint(dev, 0ULL, makeHeader(1ULL, 256ULL), batch, 1U);
    ASSERT_EQ(out1.status, CommitStatus::Ok);
    EXPECT_EQ(out1.targetSlot, 1U);
    EXPECT_EQ(out1.targetBlock.value, 17ULL);
    EXPECT_EQ(out1.flushesCompleted, 2U);
    EXPECT_EQ(dev.flushCount(), 2U);

    BlockBuffer readBack { };
    ASSERT_EQ(readBlock(dev, { 25ULL }, readBack), TransferStatus::Ok);
    EXPECT_EQ(readBack.bytes[0], 0x5AU);

    const RecoveryChoice rec = selectLatestValidSuperblock(dev);
    ASSERT_EQ(rec.status, RecoveryStatus::Ok);
    EXPECT_EQ(rec.selectedSlot, 1U);
    EXPECT_EQ(rec.validSlotCount, 1U);
    EXPECT_EQ(rec.header.generation, 1ULL);
}

TEST(Phase001Integration, MultipleGenerationsRotateAcrossPrimaryAndMirrorZones)
{
    MockBlockDevice dev(256ULL * kSectorsPerBlock);
    uint64_t prevGen = 0ULL;
    for (uint64_t gen = 1ULL; gen <= 6ULL; ++gen) {
        const CommitOutcome out = commitCheckpoint(dev, prevGen, makeHeader(gen, 256ULL), nullptr, 0U);
        ASSERT_EQ(out.status, CommitStatus::Ok);
        prevGen = gen;
    }
    const RecoveryChoice rec = selectLatestValidSuperblock(dev);
    ASSERT_EQ(rec.status, RecoveryStatus::Ok);
    EXPECT_EQ(rec.header.generation, 6ULL);
    EXPECT_EQ(rec.selectedSlot, 2U);
    EXPECT_EQ(rec.selectedBlock.value, 254ULL);
    EXPECT_EQ(rec.validSlotCount, 4U);
}

TEST(Phase001System, PowerLossTornSlotFallsBackToPreviousGeneration)
{
    MockBlockDevice dev(256ULL * kSectorsPerBlock);
    ASSERT_EQ(commitCheckpoint(dev, 0ULL, makeHeader(1ULL, 256ULL), nullptr, 0U).status, CommitStatus::Ok);
    ASSERT_EQ(commitCheckpoint(dev, 1ULL, makeHeader(2ULL, 256ULL), nullptr, 0U).status, CommitStatus::Ok);
    ASSERT_EQ(commitCheckpoint(dev, 2ULL, makeHeader(3ULL, 256ULL), nullptr, 0U).status, CommitStatus::Ok);

    // Corrupt generation 3 at slot 3 (block 255).
    dev.corruptByte(255ULL, 100U);

    const RecoveryChoice rec = selectLatestValidSuperblock(dev);
    ASSERT_EQ(rec.status, RecoveryStatus::Ok);
    EXPECT_EQ(rec.header.generation, 2ULL);
    EXPECT_EQ(rec.selectedSlot, 2U);
    EXPECT_EQ(rec.validSlotCount, 2U);
}

TEST(Phase001System, EmptyOrWipedVolumeFailsClosed)
{
    MockBlockDevice dev(256ULL * kSectorsPerBlock);
    const RecoveryChoice empty = selectLatestValidSuperblock(dev);
    EXPECT_EQ(empty.status, RecoveryStatus::NoValidSuperblock);
    EXPECT_EQ(empty.validSlotCount, 0U);

    MockBlockDevice badDev(256ULL * kSectorsPerBlock, 4096U, true);
    EXPECT_EQ(selectLatestValidSuperblock(badDev).status, RecoveryStatus::InvalidDevice);
}

TEST(Phase001Security, SuperblockRejectsNonZeroReservedPadAndCorruptDigest)
{
    BlockBuffer sbWire { };
    ASSERT_TRUE(encodeSuperblock(makeHeader(4ULL, 256ULL), sbWire));
    SuperblockHeader decoded { };

    BlockBuffer badPad                        = sbWire;
    badPad.bytes[kSuperblockHeaderBytes + 5U] = 0x01U;
    EXPECT_FALSE(decodeSuperblock(badPad, decoded));

    BlockBuffer badDigest = sbWire;
    badDigest.bytes[kSuperblockDigestOffset + 3U] ^= 0x80U;
    EXPECT_FALSE(decodeSuperblock(badDigest, decoded));
}

TEST(Phase001Security, ShadowWriteProtectsBootPadAndRingSlots)
{
    MockBlockDevice dev(256ULL * kSectorsPerBlock);
    BlockBuffer payload { };
    for (uint64_t blk = 0ULL; blk < kBootPadBlocks; ++blk) {
        const ShadowBlockWrite bad { { blk }, &payload };
        EXPECT_EQ(
            commitCheckpoint(dev, 0ULL, makeHeader(1ULL, 256ULL), &bad, 1U).status, CommitStatus::InvalidShadowBatch);
    }
    const uint64_t ringBlocks[4] = { 16ULL, 17ULL, 254ULL, 255ULL };
    for (const uint64_t rb : ringBlocks) {
        const ShadowBlockWrite bad { { rb }, &payload };
        EXPECT_EQ(
            commitCheckpoint(dev, 0ULL, makeHeader(1ULL, 256ULL), &bad, 1U).status, CommitStatus::InvalidShadowBatch);
    }
}

TEST(Phase001Fault, SectorTransportRejectsPartialTransfersAndBadDevice)
{
    MockBlockDevice badDev(256ULL * kSectorsPerBlock, 1024U, true);
    BlockBuffer buf { };
    EXPECT_EQ(readBlock(badDev, { 20ULL }, buf), TransferStatus::InvalidDevice);
    EXPECT_EQ(writeBlock(badDev, { 20ULL }, buf), TransferStatus::InvalidDevice);

    MockBlockDevice dev(256ULL * kSectorsPerBlock);
    EXPECT_EQ(readBlock(dev, { 256ULL }, buf), TransferStatus::OutOfRange);
    EXPECT_EQ(writeBlock(dev, { 256ULL }, buf), TransferStatus::OutOfRange);

    dev.setFailRead(0, 5U);
    EXPECT_EQ(readBlock(dev, { 20ULL }, buf), TransferStatus::PartialOrIoError);
    dev.setFailWrite(0, 3U);
    EXPECT_EQ(writeBlock(dev, { 20ULL }, buf), TransferStatus::PartialOrIoError);
}

TEST(Phase001Fault, CommitHandlesShadowWriteFailure)
{
    MockBlockDevice dev(256ULL * kSectorsPerBlock);
    BlockBuffer shadow { };
    const ShadowBlockWrite batch[1] = { { { 30ULL }, &shadow } };
    dev.setFailWrite(0, 0U);
    const CommitOutcome out = commitCheckpoint(dev, 0ULL, makeHeader(1ULL, 256ULL), batch, 1U);
    EXPECT_EQ(out.status, CommitStatus::ShadowWriteFailed);
    EXPECT_EQ(out.flushesCompleted, 0U);
}

TEST(Phase001Fault, CommitHandlesFirstAndSecondFlushFailures)
{
    MockBlockDevice dev1(256ULL * kSectorsPerBlock);
    dev1.setFailFlushAt(1);
    const CommitOutcome out1 = commitCheckpoint(dev1, 0ULL, makeHeader(1ULL, 256ULL), nullptr, 0U);
    EXPECT_EQ(out1.status, CommitStatus::FirstFlushFailed);
    EXPECT_EQ(out1.flushesCompleted, 0U);

    MockBlockDevice dev2(256ULL * kSectorsPerBlock);
    dev2.setFailFlushAt(2);
    const CommitOutcome out2 = commitCheckpoint(dev2, 0ULL, makeHeader(1ULL, 256ULL), nullptr, 0U);
    EXPECT_EQ(out2.status, CommitStatus::SecondFlushFailed);
    EXPECT_EQ(out2.flushesCompleted, 1U);
}

TEST(Phase001Fault, CommitHandlesSuperblockWriteFailureAndReadFailureDuringRecovery)
{
    MockBlockDevice dev(256ULL * kSectorsPerBlock);
    dev.setFailWrite(0, 2U);
    const CommitOutcome out = commitCheckpoint(dev, 0ULL, makeHeader(1ULL, 256ULL), nullptr, 0U);
    EXPECT_EQ(out.status, CommitStatus::SuperblockWriteFailed);
    EXPECT_EQ(out.flushesCompleted, 1U);

    MockBlockDevice recDev(256ULL * kSectorsPerBlock);
    ASSERT_EQ(commitCheckpoint(recDev, 0ULL, makeHeader(1ULL, 256ULL), nullptr, 0U).status, CommitStatus::Ok);
    recDev.setFailRead(1, 0U);
    EXPECT_EQ(selectLatestValidSuperblock(recDev).status, RecoveryStatus::NoValidSuperblock);
}

TEST(Phase001Security, SuperblockRejectsProtectedBootPadAndRingRoots)
{
    SuperblockHeader bad  = makeHeader(1ULL, 256ULL);
    bad.subvolumeTreeRoot = 15ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad.subvolumeTreeRoot = 16ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad.subvolumeTreeRoot = 17ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad.subvolumeTreeRoot = 254ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad.subvolumeTreeRoot = 255ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad.subvolumeTreeRoot = 18ULL;
    bad.extentTreeRoot    = 16ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad.extentTreeRoot = 253ULL;
    bad.casTreeRoot    = 254ULL;
    EXPECT_FALSE(validateSuperblockFields(bad));
    bad.casTreeRoot = 0ULL;
    EXPECT_TRUE(validateSuperblockFields(bad));
}

} // namespace
