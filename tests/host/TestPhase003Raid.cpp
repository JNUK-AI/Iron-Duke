#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/raid/DegradedPoolController.hpp"
#include "ironduke/raid/LiveResilverEngine.hpp"
#include "ironduke/raid/MirrorStripeRouter.hpp"
#include "ironduke/raid/RaidProfilePolicy.hpp"
#include "ironduke/raid/RaidZParityEngine.hpp"
#include "ironduke/raid/VdevPoolTopology.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <gtest/gtest.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <vector>

namespace {

using ironduke::disk::BlockBuffer;
using ironduke::disk::kBlockBytes;
using ironduke::disk::kMinVolumeBlocks;
using ironduke::raid::assemblePool;
using ironduke::raid::canBootUefiDegraded;
using ironduke::raid::canServeOnlineIo;
using ironduke::raid::canServeProfile;
using ironduke::raid::decodeVdevLabel;
using ironduke::raid::encodeVdevLabel;
using ironduke::raid::evaluatePoolMode;
using ironduke::raid::ExtentRoute;
using ironduke::raid::initResilverCursor;
using ironduke::raid::isKnownRaidProfile;
using ironduke::raid::isMirrorStripeProfile;
using ironduke::raid::isProfileCompatible;
using ironduke::raid::isRaidZProfile;
using ironduke::raid::isZeroUuid;
using ironduke::raid::kMaxPoolDevices;
using ironduke::raid::kMaxResilverBatchStripes;
using ironduke::raid::kVdevLabelHeaderBytes;
using ironduke::raid::kVdevLabelMagic;
using ironduke::raid::logicalCapacityBlocks;
using ironduke::raid::maxGuaranteedFaults;
using ironduke::raid::MemberFrameView;
using ironduke::raid::MemberHealth;
using ironduke::raid::memberIndexForShard;
using ironduke::raid::minDevicesForProfile;
using ironduke::raid::parityConfigForRaidZ;
using ironduke::raid::parityShardsForProfile;
using ironduke::raid::PoolHealthState;
using ironduke::raid::PoolOperatingMode;
using ironduke::raid::PoolRedundancyPolicy;
using ironduke::raid::PoolTopology;
using ironduke::raid::profileForBlockClass;
using ironduke::raid::RaidProfile;
using ironduke::raid::RaidZStatus;
using ironduke::raid::RaidZStripe;
using ironduke::raid::readReconstructed;
using ironduke::raid::readWithHeal;
using ironduke::raid::resilverBatch;
using ironduke::raid::ResilverCursor;
using ironduke::raid::ResilverReport;
using ironduke::raid::ResilverStatus;
using ironduke::raid::ResilverStripeEntry;
using ironduke::raid::routeExtent;
using ironduke::raid::RouteStatus;
using ironduke::raid::TopologyStatus;
using ironduke::raid::transitionMemberHealth;
using ironduke::raid::Uuid128;
using ironduke::raid::uuidEqual;
using ironduke::raid::validatePolicy;
using ironduke::raid::validateVdevLabelFields;
using ironduke::raid::VdevUuidLabel;
using ironduke::raid::writeFullStripe;
using ironduke::raid::writeMirrored;
using ironduke::security::BlockIdentity;
using ironduke::security::computeBlockMerkleDigest;
using ironduke::security::ParentPointer;
using ironduke::security::ParityConfig;

Uuid128 makeUuid(uint8_t tag, uint8_t index)
{
    Uuid128 id { };
    id.bytes[0]  = tag;
    id.bytes[1]  = index;
    id.bytes[15] = static_cast<uint8_t>(tag ^ index ^ 0x5AU);
    return id;
}

VdevUuidLabel makeSignedLabel(const Uuid128& poolUuid, uint8_t slot, uint8_t expected, RaidProfile metaP,
    RaidProfile dataP, uint64_t gen, uint64_t blocks)
{
    VdevUuidLabel lbl { };
    lbl.magic           = kVdevLabelMagic;
    lbl.poolUuid        = poolUuid;
    lbl.memberUuid      = makeUuid(0xB0U, slot);
    lbl.labelGeneration = gen;
    lbl.memberBlocks    = blocks;
    lbl.memberSlot      = slot;
    lbl.expectedMembers = expected;
    lbl.metadataProfile = metaP;
    lbl.dataProfile     = dataP;
    BlockBuffer raw { };
    EXPECT_TRUE(encodeVdevLabel(lbl, raw));
    VdevUuidLabel decoded { };
    EXPECT_TRUE(decodeVdevLabel(raw, decoded));
    return decoded;
}

void fillPattern(BlockBuffer& buf, uint8_t seed)
{
    for (size_t i = 0U; i < static_cast<size_t>(kBlockBytes); ++i) {
        buf.bytes[i] = static_cast<uint8_t>((seed + i * 13U) & 0xFFU);
    }
}

void initHealthyPool(PoolHealthState& state, uint8_t members, RaidProfile metaP, RaidProfile dataP)
{
    state             = PoolHealthState { };
    state.memberCount = members;
    state.policy      = PoolRedundancyPolicy { metaP, dataP };
    for (uint8_t m = 0U; m < members; ++m) {
        state.members[m] = MemberHealth::Online;
    }
}

TEST(Phase003Unit, AllEightRaidProfilesAndSplitPolicy)
{
    EXPECT_EQ(minDevicesForProfile(RaidProfile::Single), 1U);
    EXPECT_EQ(minDevicesForProfile(RaidProfile::Jbod), 1U);
    EXPECT_EQ(minDevicesForProfile(RaidProfile::Raid0), 2U);
    EXPECT_EQ(minDevicesForProfile(RaidProfile::Raid1), 2U);
    EXPECT_EQ(minDevicesForProfile(RaidProfile::Raid10), 4U);
    EXPECT_EQ(minDevicesForProfile(RaidProfile::RaidZ1), 2U);
    EXPECT_EQ(minDevicesForProfile(RaidProfile::RaidZ2), 3U);
    EXPECT_EQ(minDevicesForProfile(RaidProfile::RaidZ3), 4U);
    EXPECT_EQ(minDevicesForProfile(static_cast<RaidProfile>(99U)), 0U);
    EXPECT_FALSE(isKnownRaidProfile(static_cast<RaidProfile>(99U)));

    EXPECT_EQ(parityShardsForProfile(RaidProfile::Single), 0U);
    EXPECT_EQ(parityShardsForProfile(RaidProfile::RaidZ1), 1U);
    EXPECT_EQ(parityShardsForProfile(RaidProfile::RaidZ2), 2U);
    EXPECT_EQ(parityShardsForProfile(RaidProfile::RaidZ3), 3U);

    EXPECT_TRUE(isMirrorStripeProfile(RaidProfile::Raid10));
    EXPECT_FALSE(isMirrorStripeProfile(RaidProfile::RaidZ2));
    EXPECT_TRUE(isRaidZProfile(RaidProfile::RaidZ3));
    EXPECT_FALSE(isRaidZProfile(RaidProfile::Raid1));

    EXPECT_FALSE(isProfileCompatible(RaidProfile::Single, 2U));
    EXPECT_FALSE(isProfileCompatible(RaidProfile::Raid10, 5U));
    EXPECT_FALSE(isProfileCompatible(RaidProfile::RaidZ3, 3U));
    EXPECT_FALSE(isProfileCompatible(RaidProfile::Jbod, 0U));
    EXPECT_FALSE(isProfileCompatible(RaidProfile::Jbod, 17U));
    EXPECT_TRUE(validatePolicy(PoolRedundancyPolicy { RaidProfile::Raid1, RaidProfile::RaidZ2 }, 6U));
    EXPECT_EQ(profileForBlockClass(PoolRedundancyPolicy { RaidProfile::Raid1, RaidProfile::RaidZ2 }, true),
        RaidProfile::Raid1);
    EXPECT_EQ(profileForBlockClass(PoolRedundancyPolicy { RaidProfile::Raid1, RaidProfile::RaidZ2 }, false),
        RaidProfile::RaidZ2);
}

TEST(Phase003Unit, VdevLabelRoundTripAndUuidChecks)
{
    const Uuid128 poolId = makeUuid(0xA1U, 1U);
    const Uuid128 zero { };
    EXPECT_TRUE(isZeroUuid(zero));
    EXPECT_FALSE(isZeroUuid(poolId));
    EXPECT_TRUE(uuidEqual(poolId, poolId));
    EXPECT_FALSE(uuidEqual(poolId, zero));

    VdevUuidLabel lbl = makeSignedLabel(poolId, 2U, 4U, RaidProfile::Raid1, RaidProfile::RaidZ2, 3ULL, 1024ULL);
    BlockBuffer wire { };
    ASSERT_TRUE(encodeVdevLabel(lbl, wire));
    VdevUuidLabel decoded { };
    ASSERT_TRUE(decodeVdevLabel(wire, decoded));
    EXPECT_EQ(decoded.memberSlot, 2U);
    EXPECT_EQ(decoded.labelGeneration, 3ULL);
    EXPECT_TRUE(uuidEqual(decoded.poolUuid, poolId));

    // Tampered tail byte and tampered header byte fail closed.
    BlockBuffer badTail = wire;
    badTail.bytes[200]  = 1U;
    EXPECT_FALSE(decodeVdevLabel(badTail, decoded));
    BlockBuffer badHdr = wire;
    badHdr.bytes[56]   = 1U;
    EXPECT_FALSE(decodeVdevLabel(badHdr, decoded));
}

TEST(Phase003Unit, MirrorStripeRoutingAndPeerBitRotHeal)
{
    EXPECT_EQ(logicalCapacityBlocks(RaidProfile::RaidZ1, 4U, 512ULL), 0ULL);
    EXPECT_EQ(logicalCapacityBlocks(RaidProfile::Single, 1U, 512ULL), 512ULL);
    EXPECT_EQ(logicalCapacityBlocks(RaidProfile::Jbod, 4U, 512ULL), 2048ULL);
    EXPECT_EQ(logicalCapacityBlocks(RaidProfile::Raid0, 4U, 512ULL), 2048ULL);
    EXPECT_EQ(logicalCapacityBlocks(RaidProfile::Raid1, 4U, 512ULL), 512ULL);
    EXPECT_EQ(logicalCapacityBlocks(RaidProfile::Raid10, 4U, 512ULL), 1024ULL);

    ExtentRoute route { };
    EXPECT_EQ(routeExtent(RaidProfile::Single, 1U, 512ULL, 10ULL, route), RouteStatus::Ok);
    EXPECT_EQ(route.physicalBlock, 10ULL);
    EXPECT_EQ(routeExtent(RaidProfile::Jbod, 4U, 512ULL, 600ULL, route), RouteStatus::Ok);
    EXPECT_EQ(route.members[0], 1U);
    EXPECT_EQ(route.physicalBlock, 88ULL);
    EXPECT_EQ(routeExtent(RaidProfile::Raid0, 4U, 512ULL, 9ULL, route), RouteStatus::Ok);
    EXPECT_EQ(route.members[0], 1U);
    EXPECT_EQ(route.physicalBlock, 2ULL);
    EXPECT_EQ(routeExtent(RaidProfile::Raid10, 4U, 512ULL, 5ULL, route), RouteStatus::Ok);
    EXPECT_EQ(route.members[0], 2U);
    EXPECT_EQ(route.members[1], 3U);
    EXPECT_EQ(route.physicalBlock, 2ULL);
    EXPECT_EQ(routeExtent(RaidProfile::Raid1, 3U, 512ULL, 512ULL, route), RouteStatus::OutOfRange);
    EXPECT_EQ(routeExtent(RaidProfile::RaidZ2, 4U, 512ULL, 0ULL, route), RouteStatus::InvalidProfile);

    ASSERT_EQ(routeExtent(RaidProfile::Raid1, 3U, 512ULL, 42ULL, route), RouteStatus::Ok);
    BlockBuffer disks[3] { };
    MemberFrameView view { };
    for (uint8_t m = 0U; m < 3U; ++m) {
        view.memberBlocks[m] = &disks[m];
        view.memberOnline[m] = true;
    }
    BlockBuffer src { };
    fillPattern(src, 0x33U);
    ASSERT_EQ(writeMirrored(route, src, view), RouteStatus::Ok);
    const BlockIdentity id { 1ULL, 42ULL, 1ULL };
    const ParentPointer ptr { id, computeBlockMerkleDigest(src, id) };

    // Corrupt replica 1 silently and verify automatic healing from verified peers.
    disks[1].bytes[100] ^= 0xFFU;
    BlockBuffer out { };
    uint8_t healed = 0U;
    EXPECT_EQ(readWithHeal(route, ptr, view, out, healed), RouteStatus::Healed);
    EXPECT_EQ(healed, 1U);
    EXPECT_TRUE(view.memberHealed[1]);
    EXPECT_EQ(memcmp(disks[1].bytes, src.bytes, sizeof(BlockBuffer)), 0);
    EXPECT_EQ(memcmp(out.bytes, src.bytes, sizeof(BlockBuffer)), 0);
    EXPECT_EQ(readWithHeal(route, ptr, view, out, healed), RouteStatus::Ok);
    EXPECT_EQ(healed, 0U);
}

TEST(Phase003Unit, RaidZFullStripeAndDegradedModes)
{
    ParityConfig pCfg { };
    EXPECT_FALSE(parityConfigForRaidZ(RaidProfile::Raid1, 4U, pCfg));
    ASSERT_TRUE(parityConfigForRaidZ(RaidProfile::RaidZ2, 5U, pCfg));
    EXPECT_EQ(pCfg.dataShards, 3U);
    EXPECT_EQ(pCfg.parityShards, 2U);
    EXPECT_EQ(memberIndexForShard(2ULL, 0U, 0U), 0U);

    BlockBuffer poolBufs[5] { };
    BlockBuffer plain[3] { };
    const BlockBuffer* plainPtrs[3] = { &plain[0], &plain[1], &plain[2] };
    RaidZStripe stripe { };
    stripe.profile     = RaidProfile::RaidZ2;
    stripe.memberCount = 5U;
    stripe.stripeIndex = 3ULL;
    for (uint8_t m = 0U; m < 5U; ++m) {
        stripe.memberBuffers[m] = &poolBufs[m];
        stripe.memberOnline[m]  = true;
    }
    for (size_t d = 0U; d < 3U; ++d) {
        fillPattern(plain[d], static_cast<uint8_t>(20U + d));
    }
    ASSERT_EQ(writeFullStripe(stripe, 2ULL, 1ULL, plainPtrs, 3U), RaidZStatus::Ok);
    uint8_t rebuilt = 0U;
    EXPECT_EQ(readReconstructed(stripe, rebuilt), RaidZStatus::Ok);

    // Corrupt two members and verify reconstruction.
    poolBufs[0].bytes[10] ^= 0x55U;
    poolBufs[4].bytes[99] ^= 0xAAU;
    EXPECT_EQ(readReconstructed(stripe, rebuilt), RaidZStatus::Reconstructed);
    EXPECT_EQ(rebuilt, 2U);

    EXPECT_EQ(maxGuaranteedFaults(RaidProfile::Single, 1U), 0U);
    EXPECT_EQ(maxGuaranteedFaults(RaidProfile::Raid1, 4U), 3U);
    EXPECT_EQ(maxGuaranteedFaults(RaidProfile::Raid10, 4U), 1U);
    EXPECT_EQ(maxGuaranteedFaults(RaidProfile::RaidZ1, 4U), 1U);
    EXPECT_EQ(maxGuaranteedFaults(RaidProfile::RaidZ2, 5U), 2U);
    EXPECT_EQ(maxGuaranteedFaults(RaidProfile::RaidZ3, 6U), 3U);
    EXPECT_EQ(maxGuaranteedFaults(RaidProfile::RaidZ3, 2U), 0U);
}

TEST(Phase003Integration, ShuffledSixteenDrivePoolAssemblyAndResilver)
{
    const Uuid128 poolId = makeUuid(0x77U, 16U);
    VdevUuidLabel shuffled[kMaxPoolDevices] { };
    const uint8_t order[kMaxPoolDevices] = { 15U, 0U, 14U, 1U, 13U, 2U, 12U, 3U, 11U, 4U, 10U, 5U, 9U, 6U, 8U, 7U };
    for (size_t port = 0U; port < kMaxPoolDevices; ++port) {
        const uint64_t cap = (order[port] == 5U) ? 2048ULL : 4096ULL;
        shuffled[port]
            = makeSignedLabel(poolId, order[port], kMaxPoolDevices, RaidProfile::Raid1, RaidProfile::RaidZ2, 4ULL, cap);
    }
    PoolTopology topo { };
    ASSERT_EQ(assemblePool(shuffled, kMaxPoolDevices, topo), TopologyStatus::Ok);
    EXPECT_EQ(topo.boundMembers, 16U);
    EXPECT_EQ(topo.usableMemberBlocks, 2048ULL);
    EXPECT_EQ(topo.slotToPortIndex[15], 0U);
    EXPECT_EQ(topo.slotToPortIndex[0], 1U);

    // Resilver one mirrored replacement drive.
    PoolHealthState health { };
    initHealthyPool(health, 3U, RaidProfile::Raid1, RaidProfile::Raid1);
    EXPECT_EQ(transitionMemberHealth(health, 2U, MemberHealth::Faulted), PoolOperatingMode::DegradedOnline);
    BlockBuffer mirrorBufs[3] { };
    MemberFrameView frame { };
    for (uint8_t m = 0U; m < 3U; ++m) {
        frame.memberBlocks[m] = &mirrorBufs[m];
        frame.memberOnline[m] = true;
    }
    ExtentRoute route { };
    ASSERT_EQ(routeExtent(RaidProfile::Raid1, 3U, 512ULL, 12ULL, route), RouteStatus::Ok);
    BlockBuffer payload { };
    fillPattern(payload, 0x88U);
    ASSERT_EQ(writeMirrored(route, payload, frame), RouteStatus::Ok);
    memset(mirrorBufs[2].bytes, 0x00, sizeof(BlockBuffer));
    const BlockIdentity id { 3ULL, 12ULL, 1ULL };
    const ParentPointer ptr { id, computeBlockMerkleDigest(payload, id) };

    ResilverCursor cursor { };
    ASSERT_EQ(initResilverCursor(health, 2U, 2ULL, cursor), ResilverStatus::InProgress);
    ResilverStripeEntry entries[2] { };
    entries[0].stripeIndex   = 0ULL;
    entries[0].allocated     = false;
    entries[1].stripeIndex   = 1ULL;
    entries[1].allocated     = true;
    entries[1].isRaidZ       = false;
    entries[1].mirrorRoute   = route;
    entries[1].mirrorParent  = ptr;
    entries[1].mirrorMembers = &frame;
    ResilverReport report { };
    EXPECT_EQ(resilverBatch(health, cursor, entries, 2U, report), ResilverStatus::Completed);
    EXPECT_EQ(report.freeStripesSkipped, 1U);
    EXPECT_EQ(report.allocatedStripesRebuilt, 1U);
    EXPECT_EQ(report.blocksWritten, 1U);
    EXPECT_EQ(health.members[2], MemberHealth::Online);
    EXPECT_EQ(memcmp(mirrorBufs[2].bytes, payload.bytes, sizeof(BlockBuffer)), 0);
}

TEST(Phase003System, RaidZ3SurvivesThreeDroppedDrivesAndResilvers)
{
    PoolHealthState health { };
    initHealthyPool(health, 10U, RaidProfile::RaidZ3, RaidProfile::RaidZ3);
    EXPECT_EQ(transitionMemberHealth(health, 1U, MemberHealth::Missing), PoolOperatingMode::DegradedOnline);
    EXPECT_EQ(transitionMemberHealth(health, 4U, MemberHealth::Faulted), PoolOperatingMode::DegradedOnline);
    EXPECT_EQ(transitionMemberHealth(health, 9U, MemberHealth::Faulted), PoolOperatingMode::DegradedOnline);
    EXPECT_TRUE(canServeOnlineIo(health));
    EXPECT_TRUE(canBootUefiDegraded(health));

    BlockBuffer bufs[10] { };
    BlockBuffer plain[7] { };
    const BlockBuffer* plainPtrs[7] { };
    RaidZStripe stripe { };
    stripe.profile     = RaidProfile::RaidZ3;
    stripe.memberCount = 10U;
    stripe.stripeIndex = 1ULL;
    for (uint8_t m = 0U; m < 10U; ++m) {
        stripe.memberBuffers[m] = &bufs[m];
        stripe.memberOnline[m]  = true;
    }
    for (size_t d = 0U; d < 7U; ++d) {
        fillPattern(plain[d], static_cast<uint8_t>(60U + d));
        plainPtrs[d] = &plain[d];
    }
    ASSERT_EQ(writeFullStripe(stripe, 4ULL, 2ULL, plainPtrs, 7U), RaidZStatus::Ok);
    stripe.memberOnline[1] = false;
    stripe.memberOnline[4] = false;
    stripe.memberOnline[9] = false;
    memset(bufs[1].bytes, 0xCC, sizeof(BlockBuffer));
    memset(bufs[4].bytes, 0xDD, sizeof(BlockBuffer));
    memset(bufs[9].bytes, 0xEE, sizeof(BlockBuffer));
    const BlockBuffer origData0 = plain[0];
    const BlockBuffer origData3 = plain[3];

    uint8_t rebuilt = 0U;
    EXPECT_EQ(readReconstructed(stripe, rebuilt), RaidZStatus::Reconstructed);
    EXPECT_EQ(rebuilt, 3U);
    EXPECT_EQ(memcmp(bufs[1].bytes, origData0.bytes, sizeof(BlockBuffer)), 0);
    EXPECT_EQ(memcmp(bufs[4].bytes, origData3.bytes, sizeof(BlockBuffer)), 0);

    // Promote replacement drives sequentially once quorum stays intact.
    EXPECT_EQ(transitionMemberHealth(health, 1U, MemberHealth::Online), PoolOperatingMode::DegradedOnline);
    EXPECT_EQ(transitionMemberHealth(health, 4U, MemberHealth::Online), PoolOperatingMode::DegradedOnline);
    ResilverCursor cursor { };
    ASSERT_EQ(initResilverCursor(health, 9U, 1ULL, cursor), ResilverStatus::InProgress);
    ResilverStripeEntry entry { };
    entry.stripeIndex = 0ULL;
    entry.allocated   = true;
    entry.isRaidZ     = true;
    entry.raidZStripe = &stripe;
    ResilverReport report { };
    EXPECT_EQ(resilverBatch(health, cursor, &entry, 1U, report), ResilverStatus::Completed);
    EXPECT_EQ(evaluatePoolMode(health), PoolOperatingMode::Healthy);
}

TEST(Phase003Perf, SparseTenPercentPoolResilverSkipsNinetyPercentFree)
{
    PoolHealthState health { };
    initHealthyPool(health, 5U, RaidProfile::RaidZ2, RaidProfile::RaidZ2);
    ASSERT_EQ(transitionMemberHealth(health, 4U, MemberHealth::Faulted), PoolOperatingMode::DegradedOnline);

    BlockBuffer bufs[5] { };
    BlockBuffer plain[3] { };
    const BlockBuffer* plainPtrs[3] = { &plain[0], &plain[1], &plain[2] };
    RaidZStripe stripe { };
    stripe.profile     = RaidProfile::RaidZ2;
    stripe.memberCount = 5U;
    stripe.stripeIndex = 0ULL;
    for (uint8_t m = 0U; m < 5U; ++m) {
        stripe.memberBuffers[m] = &bufs[m];
        stripe.memberOnline[m]  = true;
    }
    for (size_t d = 0U; d < 3U; ++d) {
        fillPattern(plain[d], static_cast<uint8_t>(90U + d));
    }
    ASSERT_EQ(writeFullStripe(stripe, 9ULL, 1ULL, plainPtrs, 3U), RaidZStatus::Ok);

    constexpr size_t kTotalStripes = 200U;
    ResilverStripeEntry entries[kTotalStripes] { };
    for (size_t i = 0U; i < kTotalStripes; ++i) {
        entries[i].stripeIndex = i;
        entries[i].allocated   = (i % 10U) == 0U;
        entries[i].isRaidZ     = true;
        entries[i].raidZStripe = &stripe;
    }
    ResilverCursor cursor { };
    ASSERT_EQ(initResilverCursor(health, 4U, kTotalStripes, cursor), ResilverStatus::InProgress);
    uint32_t totalSkipped = 0U;
    uint32_t totalRebuilt = 0U;
    uint32_t totalWritten = 0U;
    ResilverStatus last   = ResilverStatus::InProgress;
    for (size_t off = 0U; off < kTotalStripes; off += kMaxResilverBatchStripes) {
        const size_t rem   = kTotalStripes - off;
        const size_t count = (rem > kMaxResilverBatchStripes) ? kMaxResilverBatchStripes : rem;
        ResilverReport rep { };
        last = resilverBatch(health, cursor, &entries[off], count, rep);
        totalSkipped += rep.freeStripesSkipped;
        totalRebuilt += rep.allocatedStripesRebuilt;
        totalWritten += rep.blocksWritten;
    }
    EXPECT_EQ(last, ResilverStatus::Completed);
    EXPECT_EQ(totalSkipped, 180U);
    EXPECT_EQ(totalRebuilt, 20U);
    EXPECT_EQ(totalWritten, 20U);
}

TEST(Phase003Fault, TopologyRejectionQuorumCollapseAndWriteHoles)
{
    PoolTopology topo { };
    EXPECT_EQ(assemblePool(nullptr, 1U, topo), TopologyStatus::InvalidInput);
    const Uuid128 poolA = makeUuid(0x11U, 1U);
    const Uuid128 poolB = makeUuid(0x22U, 2U);
    VdevUuidLabel badLabels[2] { };
    EXPECT_EQ(assemblePool(badLabels, 1U, topo), TopologyStatus::CorruptLabel);
    badLabels[0] = makeSignedLabel(poolA, 0U, 2U, RaidProfile::Raid1, RaidProfile::Raid1, 1ULL, 512ULL);
    badLabels[1] = makeSignedLabel(poolB, 1U, 2U, RaidProfile::Raid1, RaidProfile::Raid1, 1ULL, 512ULL);
    EXPECT_EQ(assemblePool(badLabels, 2U, topo), TopologyStatus::PoolUuidMismatch);

    badLabels[1] = makeSignedLabel(poolA, 1U, 2U, RaidProfile::Raid0, RaidProfile::Raid1, 1ULL, 512ULL);
    EXPECT_EQ(assemblePool(badLabels, 2U, topo), TopologyStatus::PolicyMismatch);
    // Stale member in RAID-1 keeps quorum and assembles with the coherent higher-generation drive.
    badLabels[1] = makeSignedLabel(poolA, 1U, 2U, RaidProfile::Raid1, RaidProfile::Raid1, 2ULL, 512ULL);
    ASSERT_EQ(assemblePool(badLabels, 2U, topo), TopologyStatus::Ok);
    EXPECT_EQ(topo.activeGeneration, 2ULL);
    EXPECT_EQ(topo.boundMembers, 1U);
    EXPECT_EQ(topo.staleMembers, 1U);
    EXPECT_TRUE(topo.slotPresent[1]);
    EXPECT_FALSE(topo.slotPresent[0]);
    // Stale member in RAID-0 collapses quorum and rejects assembly.
    badLabels[0] = makeSignedLabel(poolA, 0U, 2U, RaidProfile::Raid0, RaidProfile::Raid0, 1ULL, 512ULL);
    badLabels[1] = makeSignedLabel(poolA, 1U, 2U, RaidProfile::Raid0, RaidProfile::Raid0, 2ULL, 512ULL);
    EXPECT_EQ(assemblePool(badLabels, 2U, topo), TopologyStatus::DuplicateOrStaleSlot);
    badLabels[0] = makeSignedLabel(poolA, 0U, 2U, RaidProfile::Raid1, RaidProfile::Raid1, 1ULL, 512ULL);
    badLabels[1] = makeSignedLabel(poolA, 0U, 2U, RaidProfile::Raid1, RaidProfile::Raid1, 1ULL, 512ULL);
    EXPECT_EQ(assemblePool(badLabels, 2U, topo), TopologyStatus::DuplicateOrStaleSlot);
    badLabels[1]            = makeSignedLabel(poolA, 1U, 2U, RaidProfile::Raid1, RaidProfile::Raid1, 1ULL, 512ULL);
    badLabels[1].memberUuid = badLabels[0].memberUuid;
    BlockBuffer dupWire { };
    ASSERT_TRUE(encodeVdevLabel(badLabels[1], dupWire));
    ASSERT_TRUE(decodeVdevLabel(dupWire, badLabels[1]));
    EXPECT_EQ(assemblePool(badLabels, 2U, topo), TopologyStatus::DuplicateMemberUuid);

    // RAID-10 same-pair double failure goes offline; invalid policy rejected.
    PoolHealthState r10 { };
    initHealthyPool(r10, 4U, RaidProfile::Raid10, RaidProfile::Raid10);
    EXPECT_EQ(transitionMemberHealth(r10, 0U, MemberHealth::Faulted), PoolOperatingMode::DegradedOnline);
    EXPECT_EQ(transitionMemberHealth(r10, 1U, MemberHealth::Faulted), PoolOperatingMode::FaultedOffline);
    EXPECT_FALSE(canServeOnlineIo(r10));
    EXPECT_FALSE(canBootUefiDegraded(r10));
    EXPECT_EQ(transitionMemberHealth(r10, 9U, MemberHealth::Online), PoolOperatingMode::InvalidTopology);
    r10.policy = PoolRedundancyPolicy { RaidProfile::Single, RaidProfile::Raid1 };
    EXPECT_EQ(evaluatePoolMode(r10), PoolOperatingMode::InvalidTopology);
    EXPECT_FALSE(canServeProfile(RaidProfile::Single, r10));

    // RAID-Z write-hole, null buffers, and >3 failures fail closed.
    RaidZStripe z { };
    z.profile             = RaidProfile::RaidZ3;
    z.memberCount         = 6U;
    z.committedGeneration = 2ULL;
    EXPECT_EQ(writeFullStripe(z, 1ULL, 2ULL, nullptr, 0U), RaidZStatus::WriteHoleRejected);
    uint8_t rebuilt = 0U;
    EXPECT_EQ(readReconstructed(z, rebuilt), RaidZStatus::NullShard);
    BlockBuffer zBufs[6] { };
    for (uint8_t m = 0U; m < 6U; ++m) {
        z.memberBuffers[m] = &zBufs[m];
        z.memberOnline[m]  = true;
    }
    BlockBuffer p0 { };
    const BlockBuffer* pArr[3] = { &p0, &p0, &p0 };
    EXPECT_EQ(writeFullStripe(z, 1ULL, 3ULL, pArr, 3U), RaidZStatus::Ok);
    z.memberOnline[0] = false;
    z.memberOnline[1] = false;
    z.memberOnline[2] = false;
    z.memberOnline[3] = false;
    EXPECT_EQ(readReconstructed(z, rebuilt), RaidZStatus::TooManyFailures);

    // Mirror null buffer, offline, and unrecoverable corruption fail closed.
    ExtentRoute r { };
    ASSERT_EQ(routeExtent(RaidProfile::Raid1, 2U, 512ULL, 0ULL, r), RouteStatus::Ok);
    MemberFrameView fv { };
    fv.memberOnline[0] = true;
    EXPECT_EQ(writeMirrored(r, p0, fv), RouteStatus::NullBuffer);
    fv.memberOnline[0] = false;
    EXPECT_EQ(writeMirrored(r, p0, fv), RouteStatus::NoOnlineReplica);
    BlockBuffer out { };
    uint8_t healed = 0U;
    EXPECT_EQ(readWithHeal(r, ParentPointer { }, fv, out, healed), RouteStatus::NoOnlineReplica);
    fv.memberBlocks[0] = &p0;
    fv.memberOnline[0] = true;
    EXPECT_EQ(readWithHeal(r, ParentPointer { BlockIdentity { 1ULL, 0ULL, 1ULL }, { } }, fv, out, healed),
        RouteStatus::UnrecoverableCorruption);

    // Resilver invalid arguments, lost quorum, and unrecoverable extent refusal.
    PoolHealthState rsState { };
    initHealthyPool(rsState, 2U, RaidProfile::Raid0, RaidProfile::Raid0);
    ResilverCursor cur { };
    EXPECT_EQ(initResilverCursor(rsState, 5U, 1ULL, cur), ResilverStatus::InvalidArguments);
    PoolHealthState badPool { };
    badPool.memberCount = 20U;
    EXPECT_EQ(transitionMemberHealth(badPool, 18U, MemberHealth::Faulted), PoolOperatingMode::InvalidTopology);
    EXPECT_EQ(countOnlineMembers(badPool), 0U);
    EXPECT_FALSE(canServeProfile(RaidProfile::Raid1, badPool));
    EXPECT_EQ(initResilverCursor(rsState, 0U, 1ULL, cur), ResilverStatus::QuorumLost);
    // Failing quorum check must not fault a healthy member.
    EXPECT_EQ(rsState.members[0], MemberHealth::Online);
    ResilverReport rep { };
    EXPECT_EQ(resilverBatch(rsState, cur, nullptr, 1U, rep), ResilverStatus::InvalidArguments);
    initHealthyPool(rsState, 4U, RaidProfile::RaidZ1, RaidProfile::RaidZ1);
    ASSERT_EQ(initResilverCursor(rsState, 3U, 1ULL, cur), ResilverStatus::InProgress);
    ResilverStripeEntry badEntry { };
    badEntry.stripeIndex = 0ULL;
    badEntry.allocated   = true;
    badEntry.isRaidZ     = true;
    EXPECT_EQ(resilverBatch(rsState, cur, &badEntry, 1U, rep), ResilverStatus::UnrecoverableExtent);
    EXPECT_EQ(rsState.members[3], MemberHealth::Resilvering);
}

TEST(Phase003Fault, DegradedRaidZWritesSucceedAndFailuresDoNotClobber)
{
    // Degraded RAID-Z1: parity member offline during full-stripe write leaves offline buffer intact.
    BlockBuffer z1Bufs[4] { };
    BlockBuffer z1Plain[3] { };
    const BlockBuffer* z1Ptrs[3] = { &z1Plain[0], &z1Plain[1], &z1Plain[2] };
    RaidZStripe z1 { };
    z1.profile     = RaidProfile::RaidZ1;
    z1.memberCount = 4U;
    z1.stripeIndex = 0ULL;
    for (uint8_t m = 0U; m < 4U; ++m) {
        z1.memberBuffers[m] = &z1Bufs[m];
        z1.memberOnline[m]  = (m != 3U);
        fillPattern(z1Bufs[m], static_cast<uint8_t>(0xA0U + m));
    }
    for (size_t d = 0U; d < 3U; ++d) {
        fillPattern(z1Plain[d], static_cast<uint8_t>(0x10U + d));
    }
    const BlockBuffer offlineSentinel = z1Bufs[3];
    ASSERT_EQ(writeFullStripe(z1, 1ULL, 1ULL, z1Ptrs, 3U), RaidZStatus::Ok);
    EXPECT_EQ(memcmp(z1Bufs[3].bytes, offlineSentinel.bytes, sizeof(BlockBuffer)), 0);
    uint8_t rebuilt = 0U;
    ASSERT_EQ(readReconstructed(z1, rebuilt), RaidZStatus::Reconstructed);
    EXPECT_EQ(rebuilt, 1U);
    EXPECT_EQ(memcmp(z1Bufs[0].bytes, z1Plain[0].bytes, sizeof(BlockBuffer)), 0);

    // Degraded RAID-Z2: 1 data drive and 1 parity drive offline simultaneously.
    BlockBuffer z2Bufs[6] { };
    BlockBuffer z2Plain[4] { };
    const BlockBuffer* z2Ptrs[4] = { &z2Plain[0], &z2Plain[1], &z2Plain[2], &z2Plain[3] };
    RaidZStripe z2 { };
    z2.profile     = RaidProfile::RaidZ2;
    z2.memberCount = 6U;
    z2.stripeIndex = 0ULL;
    for (uint8_t m = 0U; m < 6U; ++m) {
        z2.memberBuffers[m] = &z2Bufs[m];
        z2.memberOnline[m]  = (m != 1U) && (m != 5U);
        fillPattern(z2Bufs[m], static_cast<uint8_t>(0xB0U + m));
    }
    for (size_t d = 0U; d < 4U; ++d) {
        fillPattern(z2Plain[d], static_cast<uint8_t>(0x20U + d));
    }
    ASSERT_EQ(writeFullStripe(z2, 2ULL, 1ULL, z2Ptrs, 4U), RaidZStatus::Ok);
    rebuilt = 0U;
    ASSERT_EQ(readReconstructed(z2, rebuilt), RaidZStatus::Reconstructed);
    EXPECT_EQ(rebuilt, 2U);
    EXPECT_EQ(memcmp(z2Bufs[1].bytes, z2Plain[1].bytes, sizeof(BlockBuffer)), 0);

    // TooManyFailures and NullShard must leave every online buffer byte-for-byte unchanged.
    const BlockBuffer savedOnline = z2Bufs[0];
    z2.memberOnline[2]            = false;
    EXPECT_EQ(writeFullStripe(z2, 2ULL, 2ULL, z2Ptrs, 4U), RaidZStatus::TooManyFailures);
    EXPECT_EQ(memcmp(z2Bufs[0].bytes, savedOnline.bytes, sizeof(BlockBuffer)), 0);
    z2.memberOnline[2]  = true;
    z2.memberBuffers[3] = nullptr;
    EXPECT_EQ(writeFullStripe(z2, 2ULL, 2ULL, z2Ptrs, 4U), RaidZStatus::NullShard);
    EXPECT_EQ(memcmp(z2Bufs[0].bytes, savedOnline.bytes, sizeof(BlockBuffer)), 0);
}

TEST(Phase003Integration, DeviceMirrorRoutingSplitPolicyStaleRaidZ1AndBitmapResilver)
{
    struct MockRaidDisk {
        std::vector<uint8_t> bytes;
        uint32_t flushes { 0U };

        uint64_t sectorCount() const noexcept
        {
            return bytes.size() / 512U;
        }
        uint32_t sectorBytes() const noexcept
        {
            return 512U;
        }
        bool isInitialised() const noexcept
        {
            return true;
        }
        uint32_t readSectors(uint64_t lba, uint32_t count, uint8_t* dst, size_t len) const noexcept
        {
            const size_t n = static_cast<size_t>(count) * 512U;
            if ((dst == nullptr) || (len < n) || (((lba * 512U) + n) > bytes.size())) {
                return 0U;
            }
            memcpy(dst, bytes.data() + (lba * 512U), n);
            return count;
        }
        uint32_t writeSectors(uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept
        {
            const size_t n = static_cast<size_t>(count) * 512U;
            if ((src == nullptr) || (len < n) || (((lba * 512U) + n) > bytes.size())) {
                return 0U;
            }
            memcpy(bytes.data() + (lba * 512U), src, n);
            return count;
        }
        bool flush() noexcept
        {
            ++flushes;
            return true;
        }
    };

    // 4-drive RAID-Z1 assembly succeeds when discovered[0] is stale (gen 3 vs gen 5).
    const Uuid128 poolUuid = makeUuid(0x77U, 1U);
    VdevUuidLabel zLabels[4] { };
    zLabels[0] = makeSignedLabel(poolUuid, 0U, 4U, RaidProfile::Raid1, RaidProfile::RaidZ1, 3ULL, 512ULL);
    zLabels[1] = makeSignedLabel(poolUuid, 1U, 4U, RaidProfile::Raid1, RaidProfile::RaidZ1, 5ULL, 512ULL);
    zLabels[2] = makeSignedLabel(poolUuid, 2U, 4U, RaidProfile::Raid1, RaidProfile::RaidZ1, 5ULL, 512ULL);
    zLabels[3] = makeSignedLabel(poolUuid, 3U, 4U, RaidProfile::Raid1, RaidProfile::RaidZ1, 5ULL, 512ULL);
    PoolTopology topo { };
    ASSERT_EQ(assemblePool(zLabels, 4U, topo), TopologyStatus::Ok);
    EXPECT_EQ(topo.activeGeneration, 5ULL);
    EXPECT_EQ(topo.boundMembers, 3U);
    EXPECT_EQ(topo.staleMembers, 1U);

    // Split-policy routing picks metadataProfile (Raid1) vs dataProfile (RaidZ1).
    ExtentRoute metaRoute { };
    ASSERT_EQ(ironduke::raid::routePolicyExtent(topo, true, 42ULL, metaRoute), RouteStatus::Ok);
    EXPECT_EQ(metaRoute.profile, RaidProfile::Raid1);
    EXPECT_EQ(metaRoute.physicalBlock, 42ULL);
    ExtentRoute dataRoute { };
    EXPECT_EQ(ironduke::raid::routePolicyExtent(topo, false, 42ULL, dataRoute), RouteStatus::InvalidProfile);

    // Device-backed mirrored write & heal honours non-zero route.physicalBlock.
    MockRaidDisk disks[4] {
        { std::vector<uint8_t>(256U * 4096U, 0U) },
        { std::vector<uint8_t>(256U * 4096U, 0U) },
        { std::vector<uint8_t>(256U * 4096U, 0U) },
        { std::vector<uint8_t>(256U * 4096U, 0U) },
    };
    MockRaidDisk* devPtrs[kMaxPoolDevices] { &disks[0], &disks[1], &disks[2], &disks[3] };
    bool online[kMaxPoolDevices] { true, true, true, true };
    BlockBuffer payload { };
    fillPattern(payload, 0x5AU);
    const BlockIdentity id { 1ULL, 42ULL, 7ULL };
    const ParentPointer parent { id, computeBlockMerkleDigest(payload, id) };
    ASSERT_EQ(ironduke::raid::writeMirroredOnDevices(devPtrs, online, metaRoute, payload), RouteStatus::Ok);
    // Corrupt replica 0 at block 42 and confirm readWithHealOnDevices heals it on disk.
    disks[0].bytes[(42U * 4096U) + 19U] ^= 0xFFU;
    BlockBuffer verified { };
    ASSERT_EQ(ironduke::raid::readWithHealOnDevices(devPtrs, online, metaRoute, parent, verified), RouteStatus::Healed);
    EXPECT_EQ(memcmp(verified.bytes, payload.bytes, 4096U), 0);
    EXPECT_EQ(memcmp(disks[0].bytes.data() + (42U * 4096U), payload.bytes, 4096U), 0);

    // Bitmap-driven resilver ignores caller entry.allocated boolean.
    PoolHealthState health { };
    initHealthyPool(health, 4U, RaidProfile::Raid1, RaidProfile::Raid1);
    const uint64_t bitmap[1] = { 0x2ULL }; // Only stripe 1 allocated; stripe 0 free.
    ResilverCursor cur { };
    ASSERT_EQ(initResilverCursor(health, 3U, 2ULL, cur), ResilverStatus::InProgress);
    cur.allocationBitmap      = bitmap;
    cur.allocationBitmapWords = 1U;
    BlockBuffer bufs[4] { };
    for (uint8_t m = 0U; m < 4U; ++m) {
        bufs[m] = payload;
    }
    MemberFrameView fv { };
    for (uint8_t m = 0U; m < 4U; ++m) {
        fv.memberBlocks[m] = &bufs[m];
        fv.memberOnline[m] = (m != 3U);
    }
    ResilverStripeEntry entries[2] { };
    entries[0].stripeIndex   = 0ULL;
    entries[0].allocated     = true; // Overridden to FREE by bitmap bit 0 == 0.
    entries[0].isRaidZ       = false;
    entries[0].mirrorRoute   = metaRoute;
    entries[0].mirrorParent  = parent;
    entries[0].mirrorMembers = &fv;
    entries[1].stripeIndex   = 1ULL;
    entries[1].allocated     = false; // Overridden to ALLOCATED by bitmap bit 1 == 1.
    entries[1].isRaidZ       = false;
    entries[1].mirrorRoute   = metaRoute;
    entries[1].mirrorParent  = parent;
    entries[1].mirrorMembers = &fv;
    ResilverReport rep { };
    ASSERT_EQ(resilverBatch(health, cur, entries, 2U, rep), ResilverStatus::Completed);
    EXPECT_EQ(rep.freeStripesSkipped, 1U);
    EXPECT_EQ(rep.allocatedStripesRebuilt, 1U);
}

TEST(Phase003Integration, PoolAssemblyFiltersStaleGenerationBeforeSlotCheck)
{
    auto mkLbl = [](uint8_t slot, uint8_t mByte, uint64_t gen, RaidProfile prof) {
        VdevUuidLabel lbl { };
        lbl.poolUuid.bytes[0]   = 0xAAU;
        lbl.memberUuid.bytes[0] = mByte;
        lbl.labelGeneration     = gen;
        lbl.memberBlocks        = 256ULL;
        lbl.memberSlot          = slot;
        lbl.expectedMembers     = 3U;
        lbl.metadataProfile     = prof;
        lbl.dataProfile         = prof;
        BlockBuffer blk { };
        EXPECT_TRUE(encodeVdevLabel(lbl, blk));
        VdevUuidLabel out { };
        EXPECT_TRUE(decodeVdevLabel(blk, out));
        return out;
    };
    const VdevUuidLabel drives[4] = {
        mkLbl(2U, 9U, 1ULL, RaidProfile::RaidZ1),
        mkLbl(0U, 1U, 2ULL, RaidProfile::RaidZ1),
        mkLbl(1U, 2U, 2ULL, RaidProfile::RaidZ1),
        mkLbl(2U, 3U, 2ULL, RaidProfile::RaidZ1),
    };
    PoolTopology topo { };
    ASSERT_EQ(assemblePool(drives, 4U, topo), TopologyStatus::Ok);
    EXPECT_EQ(topo.activeGeneration, 2ULL);
    EXPECT_EQ(topo.boundMembers, 3U);
    EXPECT_EQ(topo.staleMembers, 1U);
}

} // namespace
