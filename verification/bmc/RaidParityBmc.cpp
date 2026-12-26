// @esbmc-extra-flags: --unwind 20 --unwindset 104:4097
#include "ironduke/raid/MirrorStripeRouter.hpp"
#include "ironduke/raid/RaidProfilePolicy.hpp"
#include "ironduke/raid/RaidZParityEngine.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned long long __VERIFIER_nondet_ulonglong(void);
extern "C" unsigned char __VERIFIER_nondet_uchar(void);

using ironduke::disk::kMinVolumeBlocks;
using ironduke::raid::ExtentRoute;
using ironduke::raid::isMirrorStripeProfile;
using ironduke::raid::isRaidZProfile;
using ironduke::raid::memberIndexForShard;
using ironduke::raid::minDevicesForProfile;
using ironduke::raid::parityConfigForRaidZ;
using ironduke::raid::PoolRedundancyPolicy;
using ironduke::raid::profileForBlockClass;
using ironduke::raid::RaidProfile;
using ironduke::raid::RaidZStatus;
using ironduke::raid::RaidZStripe;
using ironduke::raid::routeExtent;
using ironduke::raid::RouteStatus;
using ironduke::raid::validatePolicy;
using ironduke::raid::writeFullStripe;
using ironduke::security::ParityConfig;

int main()
{
    // 1. Split metadata/data profile policy bounds.
    const RaidProfile metaP = static_cast<RaidProfile>(__VERIFIER_nondet_uchar());
    const RaidProfile dataP = static_cast<RaidProfile>(__VERIFIER_nondet_uchar());
    const uint8_t members   = __VERIFIER_nondet_uchar();
    const PoolRedundancyPolicy pol { metaP, dataP };
    if (validatePolicy(pol, members)) {
        assert((members >= 1U) && (members <= 16U));
        assert(members >= minDevicesForProfile(metaP));
        assert(members >= minDevicesForProfile(dataP));
        assert(profileForBlockClass(pol, true) == metaP);
        assert(profileForBlockClass(pol, false) == dataP);
    }

    // 2. Mirror-stripe extent routing bounds and distinct mirror pairs.
    const uint64_t logical = __VERIFIER_nondet_ulonglong();
    ExtentRoute route { };
    if (routeExtent(RaidProfile::Raid10, members, kMinVolumeBlocks, logical, route) == RouteStatus::Ok) {
        assert(isMirrorStripeProfile(RaidProfile::Raid10));
        assert(route.replicaCount == 2U);
        assert(route.members[0] < members);
        assert(route.members[1] < members);
        assert(route.members[0] != route.members[1]);
        assert(route.physicalBlock < kMinVolumeBlocks);
    }

    // 3. RAID-Z parity config, rotated shard bijection, and write-hole guard.
    ParityConfig pCfg { };
    if (parityConfigForRaidZ(dataP, members, pCfg)) {
        assert(isRaidZProfile(dataP));
        assert((static_cast<size_t>(pCfg.dataShards) + static_cast<size_t>(pCfg.parityShards)) == members);
        const uint64_t sIdx = static_cast<uint64_t>(__VERIFIER_nondet_uchar());
        const uint8_t slot0 = memberIndexForShard(sIdx, members, 0U);
        const uint8_t slot1 = memberIndexForShard(sIdx, members, 1U);
        assert(slot0 < members);
        assert(slot1 < members);
        assert(slot0 != slot1);
        assert(memberIndexForShard(UINT64_MAX, members, 0U) != memberIndexForShard(UINT64_MAX, members, 1U));
    }

    RaidZStripe zStripe { };
    zStripe.profile             = RaidProfile::RaidZ2;
    zStripe.memberCount         = 4U;
    zStripe.committedGeneration = 5ULL;
    const uint64_t badGen       = 5ULL;
    assert(writeFullStripe(zStripe, 1ULL, badGen, nullptr, 0U) == RaidZStatus::WriteHoleRejected);

    // 4. Mirror readWithHeal and RAID-Z readReconstructed fail closed without valid quorum.
    ironduke::raid::ExtentRoute mRoute { };
    mRoute.profile      = RaidProfile::Raid1;
    mRoute.replicaCount = 2U;
    mRoute.members[0]   = 0U;
    mRoute.members[1]   = 1U;
    ironduke::raid::MemberFrameView mView { };
    ironduke::disk::BlockBuffer mOut { };
    uint8_t healed = 99U;
    assert(ironduke::raid::readWithHeal(mRoute, { }, mView, mOut, healed) != RouteStatus::Ok);
    assert(healed == 0U);

    uint8_t rebuilt = 99U;
    RaidZStripe badZ { };
    badZ.profile     = RaidProfile::RaidZ1;
    badZ.memberCount = 0U;
    assert(ironduke::raid::readReconstructed(badZ, rebuilt) == RaidZStatus::InvalidProfile);
    assert(rebuilt == 0U);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
