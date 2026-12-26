#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/raid/DegradedPoolController.hpp"
#include "ironduke/raid/MirrorStripeRouter.hpp"
#include "ironduke/raid/RaidProfilePolicy.hpp"
#include "ironduke/raid/RaidZParityEngine.hpp"
#include "ironduke/raid/VdevPoolTopology.hpp"

#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    using ironduke::disk::BlockBuffer;
    using ironduke::raid::assemblePool;
    using ironduke::raid::decodeVdevLabel;
    using ironduke::raid::evaluatePoolMode;
    using ironduke::raid::ExtentRoute;
    using ironduke::raid::MemberHealth;
    using ironduke::raid::PoolHealthState;
    using ironduke::raid::PoolRedundancyPolicy;
    using ironduke::raid::PoolTopology;
    using ironduke::raid::RaidProfile;
    using ironduke::raid::RaidZStripe;
    using ironduke::raid::readReconstructed;
    using ironduke::raid::routeExtent;
    using ironduke::raid::validatePolicy;
    using ironduke::raid::VdevUuidLabel;

    if (size < 16U) {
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
    static_cast<void>(routeExtent(metaP, members, 512ULL, static_cast<uint64_t>(data[3]) * 17ULL, route));

    PoolHealthState health { };
    health.memberCount = (members > 16U) ? 16U : members;
    health.policy      = PoolRedundancyPolicy { metaP, dataP };
    for (uint8_t m = 0U; m < health.memberCount; ++m) {
        health.members[m] = static_cast<MemberHealth>(data[(m + 4U) % size] & 0x03U);
    }
    static_cast<void>(evaluatePoolMode(health));

    RaidZStripe z { };
    z.profile     = static_cast<RaidProfile>(5U + (data[4] % 3U));
    z.memberCount = static_cast<uint8_t>(4U + (data[5] % 4U));
    uint8_t rec   = 0U;
    static_cast<void>(readReconstructed(z, rec));
    return 0;
}
