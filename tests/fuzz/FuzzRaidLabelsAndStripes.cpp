#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/raid/DegradedPoolController.hpp"
#include "ironduke/raid/MirrorStripeRouter.hpp"
#include "ironduke/raid/RaidProfilePolicy.hpp"
#include "ironduke/raid/RaidZParityEngine.hpp"
#include "ironduke/raid/VdevPoolTopology.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    using ironduke::disk::BlockBuffer;
    using ironduke::raid::assemblePool;
    using ironduke::raid::decodeVdevLabel;
    using ironduke::raid::evaluatePoolMode;
    using ironduke::raid::ExtentRoute;
    using ironduke::raid::isMirrorStripeProfile;
    using ironduke::raid::MemberHealth;
    using ironduke::raid::PoolHealthState;
    using ironduke::raid::PoolRedundancyPolicy;
    using ironduke::raid::PoolTopology;
    using ironduke::raid::RaidProfile;
    using ironduke::raid::RaidZStatus;
    using ironduke::raid::RaidZStripe;
    using ironduke::raid::readReconstructed;
    using ironduke::raid::routeExtent;
    using ironduke::raid::RouteStatus;
    using ironduke::raid::validatePolicy;
    using ironduke::raid::VdevUuidLabel;
    using ironduke::raid::writeFullStripe;

    if (size < 32U) {
        return 0;
    }

    BlockBuffer labelBlock { };
    const size_t copyLen = (size > sizeof(labelBlock.bytes)) ? sizeof(labelBlock.bytes) : size;
    for (size_t i = 0U; i < copyLen; ++i) {
        labelBlock.bytes[i] = data[i];
    }
    VdevUuidLabel decoded { };
    if (decodeVdevLabel(labelBlock, decoded)) {
        PoolTopology topo { };
        static_cast<void>(assemblePool(&decoded, 1U, topo));
    }

    const RaidProfile metaP = static_cast<RaidProfile>(data[0] & 0x0FU);
    const RaidProfile dataP = static_cast<RaidProfile>(data[1] & 0x0FU);
    const uint8_t members   = static_cast<uint8_t>((data[2] % 18U));
    static_cast<void>(validatePolicy(PoolRedundancyPolicy { metaP, dataP }, members));

    ExtentRoute route { };
    if (routeExtent(metaP, members, 512ULL, static_cast<uint64_t>(data[3]) * 17ULL, route) == RouteStatus::Ok) {
        assert(route.physicalBlock < 512ULL);
        if (isMirrorStripeProfile(metaP) && (route.replicaCount >= 2U)) {
            assert(route.members[0] != route.members[1]);
        }
    }

    PoolHealthState health { };
    health.memberCount = (members > 16U) ? 16U : members;
    health.policy      = PoolRedundancyPolicy { metaP, dataP };
    for (uint8_t m = 0U; m < health.memberCount; ++m) {
        health.members[m] = static_cast<MemberHealth>(data[(m + 4U) % size] & 0x03U);
    }
    static_cast<void>(evaluatePoolMode(health));

    BlockBuffer memberBufs[3] { };
    BlockBuffer plainData[2] { };
    for (size_t i = 0U; i < 16U; ++i) {
        plainData[0].bytes[i] = data[i];
        plainData[1].bytes[i] = data[16U + i];
    }
    const BlockBuffer* plainPtrs[2] = { &plainData[0], &plainData[1] };
    RaidZStripe z { };
    z.profile             = RaidProfile::RaidZ1;
    z.memberCount         = 3U;
    z.stripeIndex         = static_cast<uint64_t>(data[4]);
    z.committedGeneration = 1ULL;
    for (uint8_t m = 0U; m < 3U; ++m) {
        z.memberBuffers[m] = &memberBufs[m];
        z.memberOnline[m]  = true;
    }
    const RaidZStatus wRc = writeFullStripe(z, 1ULL, 2ULL, plainPtrs, 2U);
    assert(wRc == RaidZStatus::Ok);
    const uint8_t d0Member   = ironduke::raid::memberIndexForShard(z.stripeIndex, z.memberCount, 0U);
    memberBufs[d0Member]     = BlockBuffer { };
    z.memberOnline[d0Member] = false;
    uint8_t rec              = 0U;
    assert(readReconstructed(z, rec) == RaidZStatus::Reconstructed);
    assert(rec >= 1U);
    for (size_t i = 0U; i < 16U; ++i) {
        assert(memberBufs[d0Member].bytes[i] == plainData[0].bytes[i]);
    }
    return 0;
}
