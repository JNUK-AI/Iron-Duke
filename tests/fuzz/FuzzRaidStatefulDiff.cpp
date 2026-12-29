#include "ironduke/raid/DegradedPoolController.hpp"
#include "ironduke/raid/VdevPoolTopology.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < 4U)) {
        return 0;
    }
    const ironduke::raid::RaidProfile profiles[] = {
        ironduke::raid::RaidProfile::Single,
        ironduke::raid::RaidProfile::Raid1,
        ironduke::raid::RaidProfile::Raid10,
        ironduke::raid::RaidProfile::RaidZ1,
        ironduke::raid::RaidProfile::RaidZ2,
        ironduke::raid::RaidProfile::RaidZ3,
    };
    const uint8_t counts[] = { 1U, 2U, 4U, 4U, 5U, 6U };
    const size_t pIdx      = static_cast<size_t>(data[0] % 6U);

    ironduke::raid::PoolHealthState state { };
    state.memberCount            = counts[pIdx];
    state.policy.metadataProfile = profiles[pIdx];
    state.policy.dataProfile     = profiles[pIdx];
    uint8_t refOnline            = state.memberCount;
    ironduke::raid::MemberHealth refMembers[ironduke::raid::kMaxPoolDevices] { };
    for (uint8_t i = 0U; i < state.memberCount; ++i) {
        state.members[i] = ironduke::raid::MemberHealth::Online;
        refMembers[i]    = ironduke::raid::MemberHealth::Online;
    }

    for (size_t pos = 1U; (pos + 2U) <= size; pos += 2U) {
        const uint8_t slot   = static_cast<uint8_t>(data[pos] % state.memberCount);
        const uint8_t hCode  = static_cast<uint8_t>(data[pos + 1U] % 4U);
        const auto next      = static_cast<ironduke::raid::MemberHealth>(hCode);
        const bool wasOnline = (state.members[slot] == ironduke::raid::MemberHealth::Online);
        const bool nowOnline = (next == ironduke::raid::MemberHealth::Online);
        state.members[slot]  = next;
        refMembers[slot]     = next;
        if (wasOnline && !nowOnline) {
            --refOnline;
        } else if (!wasOnline && nowOnline) {
            ++refOnline;
        } else {
            // Unchanged online status.
        }
        const uint8_t gotOnline     = ironduke::raid::countOnlineMembers(state);
        const auto mode             = ironduke::raid::evaluatePoolMode(state);
        const bool ioOk             = ironduke::raid::canServeOnlineIo(state);
        const uint8_t faults        = static_cast<uint8_t>(state.memberCount - refOnline);
        const uint8_t guaranteedTol = ironduke::raid::maxGuaranteedFaults(profiles[pIdx], state.memberCount);
        assert(gotOnline == refOnline);
        for (uint8_t i = 0U; i < state.memberCount; ++i) {
            assert(state.members[i] == refMembers[i]);
        }
        assert(mode != ironduke::raid::PoolOperatingMode::InvalidTopology);
        assert(ioOk
            == ((mode == ironduke::raid::PoolOperatingMode::Healthy)
                || (mode == ironduke::raid::PoolOperatingMode::DegradedOnline)));
        if (refOnline == state.memberCount) {
            assert(mode == ironduke::raid::PoolOperatingMode::Healthy);
        }
        if (faults <= guaranteedTol) {
            assert(ioOk);
        }
    }
    // Exercise stale-generation filtering in assemblePool with deterministic valid labels.
    ironduke::raid::VdevUuidLabel labels[3] { };
    ironduke::raid::Uuid128 poolUuid { };
    poolUuid.bytes[0] = 0xAAU;
    for (uint8_t i = 0U; i < 3U; ++i) {
        ironduke::raid::VdevUuidLabel raw { };
        raw.magic               = ironduke::raid::kVdevLabelMagic;
        raw.poolUuid            = poolUuid;
        raw.memberUuid.bytes[0] = static_cast<uint8_t>(0x10U + i);
        raw.memberBlocks        = 256ULL;
        raw.expectedMembers     = 2U;
        raw.memberSlot          = (i == 2U) ? 0U : i;
        raw.labelGeneration     = (i == 2U) ? 1ULL : (2ULL + static_cast<uint64_t>(data[0] & 0x3U));
        raw.metadataProfile     = ironduke::raid::RaidProfile::Raid1;
        raw.dataProfile         = ironduke::raid::RaidProfile::Raid1;
        ironduke::disk::BlockBuffer tmp { };
        assert(ironduke::raid::encodeVdevLabel(raw, tmp));
        assert(ironduke::raid::decodeVdevLabel(tmp, labels[i]));
    }
    ironduke::raid::PoolTopology topo { };
    assert(ironduke::raid::assemblePool(labels, 3U, topo) == ironduke::raid::TopologyStatus::Ok);
    assert(topo.staleMembers == 1U);
    assert(topo.boundMembers == 2U);
    assert(topo.policy.dataProfile == ironduke::raid::RaidProfile::Raid1);
    return 0;
}
