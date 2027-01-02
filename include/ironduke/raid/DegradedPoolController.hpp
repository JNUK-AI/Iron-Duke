#pragma once

#include "ironduke/raid/RaidProfilePolicy.hpp"
#include "ironduke/raid/VdevPoolTopology.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Multi-device pool topology, redundancy policy, mirror routing, `RAID-Z`, quorum, and resilvering.
namespace ironduke::raid {

/// @brief Operational health state tracked per member drive slot.
/// @satisfies REQ-ID-012-05
enum class MemberHealth : uint8_t {
    /// @brief Member drive is online and serves live reads and writes.
    Online = 0U,
    /// @brief Member drive was absent during pool assembly.
    Missing = 1U,
    /// @brief Member drive reported fatal I/O or checksum failure.
    Faulted = 2U,
    /// @brief Replacement drive is currently rebuilding allocated extents.
    Resilvering = 3U,
};

/// @brief Aggregate operating mode derived from pool policy and member health.
/// @satisfies REQ-ID-012-05
enum class PoolOperatingMode : uint8_t {
    /// @brief Every member drive is online with full redundancy.
    Healthy = 0U,
    /// @brief One or more drives failed, but quorum remains within parity limits.
    DegradedOnline = 1U,
    /// @brief Failures exceeded tolerance; pool fails closed offline.
    FaultedOffline = 2U,
    /// @brief Member count or policy failed validation.
    InvalidTopology = 3U,
};

/// @brief Runtime health snapshot across all slots of one storage pool.
/// @satisfies REQ-ID-012-05
struct PoolHealthState {
    /// @brief Configured total member count (`1..16`).
    uint8_t memberCount { 0U };
    /// @brief Pool metadata and data redundancy policy.
    PoolRedundancyPolicy policy { };
    /// @brief Per-slot health flags indexed `0..memberCount-1`.
    MemberHealth members[kMaxPoolDevices] { };
};

/// @brief Count member drives currently in `MemberHealth::Online`.
/// @satisfies REQ-ID-012-05
/// @param state Pool health snapshot to scan.
/// @return Count of online drives within `0..memberCount`.
[[nodiscard]] constexpr uint8_t countOnlineMembers(const PoolHealthState& state) noexcept
{
    if (state.memberCount > kMaxPoolDevices) {
        return 0U;
    }
    uint8_t online = 0U;
    for (uint8_t i = 0U; i < state.memberCount; ++i) {
        if (state.members[i] == MemberHealth::Online) {
            ++online;
        }
    }
    return online;
}

/// @brief Return guaranteed simultaneous drive failures tolerated by `profile`.
/// @satisfies REQ-ID-012-05
/// @param profile Redundancy profile to query.
/// @param memberCount Configured drive count.
/// @return Guaranteed tolerable failures, or `0` when incompatible.
[[nodiscard]] constexpr uint8_t maxGuaranteedFaults(RaidProfile profile, uint8_t memberCount) noexcept
{
    if (!isProfileCompatible(profile, memberCount)) {
        return 0U;
    }
    switch (profile) {
    case RaidProfile::Single:
    case RaidProfile::Jbod:
    case RaidProfile::Raid0:
        return 0U;
    case RaidProfile::Raid1:
        return static_cast<uint8_t>(memberCount - 1U);
    case RaidProfile::Raid10:
    case RaidProfile::RaidZ1:
        return 1U;
    case RaidProfile::RaidZ2:
        return 2U;
    case RaidProfile::RaidZ3:
        return 3U;
    default:
        return 0U;
    }
}

/// @brief Return true when surviving online members still satisfy `profile`.
/// @satisfies REQ-ID-012-05
/// @param profile Redundancy profile to test.
/// @param state Current pool health snapshot.
/// @return True when quorum remains intact for `profile`.
[[nodiscard]] constexpr bool canServeProfile(RaidProfile profile, const PoolHealthState& state) noexcept
{
    if (!isProfileCompatible(profile, state.memberCount)) {
        return false;
    }
    const uint8_t online = countOnlineMembers(state);
    if (isRaidZProfile(profile)) {
        return static_cast<uint8_t>(state.memberCount - online) <= parityShardsForProfile(profile);
    }
    switch (profile) {
    case RaidProfile::Single:
    case RaidProfile::Jbod:
    case RaidProfile::Raid0:
        return online == state.memberCount;
    case RaidProfile::Raid1:
        return online >= 1U;
    case RaidProfile::Raid10: {
        const uint8_t pairCount = static_cast<uint8_t>(state.memberCount / 2U);
        for (uint8_t p = 0U; p < pairCount; ++p) {
            const bool leftOk  = state.members[p * 2U] == MemberHealth::Online;
            const bool rightOk = state.members[(p * 2U) + 1U] == MemberHealth::Online;
            if (!leftOk && !rightOk) {
                return false;
            }
        }
        return true;
    }
    default:
        return false;
    }
}

/// @brief Compute the aggregate pool operating mode from policy and member health.
/// @satisfies REQ-ID-012-05
/// @param state Current pool health snapshot.
/// @return `Healthy`, `DegradedOnline`, `FaultedOffline`, or `InvalidTopology`.
[[nodiscard]] constexpr PoolOperatingMode evaluatePoolMode(const PoolHealthState& state) noexcept
{
    if (!validatePolicy(state.policy, state.memberCount)) {
        return PoolOperatingMode::InvalidTopology;
    }
    if (!canServeProfile(state.policy.metadataProfile, state) || !canServeProfile(state.policy.dataProfile, state)) {
        return PoolOperatingMode::FaultedOffline;
    }
    if (countOnlineMembers(state) == state.memberCount) {
        return PoolOperatingMode::Healthy;
    }
    return PoolOperatingMode::DegradedOnline;
}

/// @brief Return true when the pool retains quorum for online I/O traffic.
/// @satisfies REQ-ID-012-05
/// @param state Current pool health snapshot.
/// @return True in `Healthy` or `DegradedOnline` mode.
[[nodiscard]] constexpr bool canServeOnlineIo(const PoolHealthState& state) noexcept
{
    const PoolOperatingMode mode = evaluatePoolMode(state);
    return (mode == PoolOperatingMode::Healthy) || (mode == PoolOperatingMode::DegradedOnline);
}

/// @brief Return true when read-only `UEFI` boot remains viable on surviving members.
/// @satisfies REQ-ID-012-05
/// @param state Current pool health snapshot.
/// @return True in `Healthy` or `DegradedOnline` mode.
[[nodiscard]] constexpr bool canBootUefiDegraded(const PoolHealthState& state) noexcept
{
    return canServeOnlineIo(state);
}

/// @brief Update one member health state and re-evaluate the pool operating mode.
/// @satisfies REQ-ID-012-05
/// @param state Pool health snapshot to update.
/// @param memberSlot Target canonical member index.
/// @param newHealth Replacement health state.
/// @return Resulting pool operating mode after transition.
[[nodiscard]] constexpr PoolOperatingMode transitionMemberHealth(
    PoolHealthState& state, uint8_t memberSlot, MemberHealth newHealth) noexcept
{
    if ((state.memberCount == 0U) || (state.memberCount > kMaxPoolDevices) || (memberSlot >= state.memberCount)) {
        return PoolOperatingMode::InvalidTopology;
    }
    state.members[memberSlot] = newHealth;
    return evaluatePoolMode(state);
}

} // namespace ironduke::raid
