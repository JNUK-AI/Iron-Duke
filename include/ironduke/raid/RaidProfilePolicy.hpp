#pragma once

#include <stddef.h>
#include <stdint.h>

/// @brief Multi-device pool topology, redundancy policy, mirror routing, `RAID-Z`, quorum, and resilvering.
namespace ironduke::raid {

/// @brief Maximum member drives allowed inside one `Iron Duke` storage pool.
inline constexpr uint8_t kMaxRaidMembers = 16U;

/// @brief Supported redundancy profiles assignable independently to metadata and data.
/// @satisfies REQ-ID-012-02
enum class RaidProfile : uint8_t {
    /// @brief Single standalone member drive with zero redundancy.
    Single = 0U,
    /// @brief Linear concatenation across one or more member drives.
    Jbod = 1U,
    /// @brief Striped layout across two or more member drives with zero parity.
    Raid0 = 2U,
    /// @brief Full mirror replicated across two or more member drives.
    Raid1 = 3U,
    /// @brief Striped mirror pairs across an even count of at least four drives.
    Raid10 = 4U,
    /// @brief Single-parity Reed-Solomon stripe surviving one failed member.
    RaidZ1 = 5U,
    /// @brief Dual-parity Reed-Solomon stripe surviving two failed members.
    RaidZ2 = 6U,
    /// @brief Triple-parity Reed-Solomon stripe surviving three failed members.
    RaidZ3 = 7U,
};

/// @brief Independent metadata and data redundancy policy bound to one pool.
/// @satisfies REQ-ID-012-02
struct PoolRedundancyPolicy {
    /// @brief Redundancy profile protecting superblocks, trees, and digests.
    RaidProfile metadataProfile { RaidProfile::Single };
    /// @brief Redundancy profile protecting regular file and tensor payloads.
    RaidProfile dataProfile { RaidProfile::Single };
};

/// @brief Return true when `profile` matches one of the eight supported `RAID` profiles.
/// @satisfies REQ-ID-012-02
/// @param profile Candidate redundancy profile value.
/// @return True for `Single` through `RaidZ3`.
[[nodiscard]] constexpr bool isKnownRaidProfile(RaidProfile profile) noexcept
{
    return static_cast<uint8_t>(profile) <= static_cast<uint8_t>(RaidProfile::RaidZ3);
}

/// @brief Return the minimum member drive count required by `profile`.
/// @satisfies REQ-ID-012-02
/// @param profile Redundancy profile to query.
/// @return Minimum device count, or `0` for an unknown profile.
[[nodiscard]] constexpr uint8_t minDevicesForProfile(RaidProfile profile) noexcept
{
    switch (profile) {
    case RaidProfile::Single:
    case RaidProfile::Jbod:
        return 1U;
    case RaidProfile::Raid0:
    case RaidProfile::Raid1:
    case RaidProfile::RaidZ1:
        return 2U;
    case RaidProfile::RaidZ2:
        return 3U;
    case RaidProfile::Raid10:
    case RaidProfile::RaidZ3:
        return 4U;
    default:
        return 0U;
    }
}

/// @brief Return the `GF(256)` parity shard count required by a `RAID-Z` profile.
/// @satisfies REQ-ID-012-02
/// @param profile Redundancy profile to query.
/// @return `1`, `2`, or `3` for `RAID-Z`, or `0` for non-parity profiles.
[[nodiscard]] constexpr uint8_t parityShardsForProfile(RaidProfile profile) noexcept
{
    switch (profile) {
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

/// @brief Return true when `profile` uses the mirror-stripe extent router.
/// @satisfies REQ-ID-012-02
/// @param profile Redundancy profile to classify.
/// @return True for `Single`, `Jbod`, `Raid0`, `Raid1`, and `Raid10`.
[[nodiscard]] constexpr bool isMirrorStripeProfile(RaidProfile profile) noexcept
{
    return isKnownRaidProfile(profile) && (parityShardsForProfile(profile) == 0U);
}

/// @brief Return true when `profile` uses full-stripe `RAID-Z` Reed-Solomon parity.
/// @satisfies REQ-ID-012-02
/// @param profile Redundancy profile to classify.
/// @return True for `RaidZ1`, `RaidZ2`, and `RaidZ3`.
[[nodiscard]] constexpr bool isRaidZProfile(RaidProfile profile) noexcept
{
    return parityShardsForProfile(profile) > 0U;
}

/// @brief Validate that `profile` fits `memberCount` drives up to `16` members.
/// @satisfies REQ-ID-012-02
/// @param profile Candidate redundancy profile.
/// @param memberCount Total drives configured in the pool.
/// @return True when count, minimum floor, and pairing rules pass.
[[nodiscard]] constexpr bool isProfileCompatible(RaidProfile profile, uint8_t memberCount) noexcept
{
    if (!isKnownRaidProfile(profile) || (memberCount == 0U) || (memberCount > kMaxRaidMembers)) {
        return false;
    }
    if (memberCount < minDevicesForProfile(profile)) {
        return false;
    }
    if ((profile == RaidProfile::Single) && (memberCount != 1U)) {
        return false;
    }
    if ((profile == RaidProfile::Raid10) && ((static_cast<uint32_t>(memberCount) & 1U) != 0U)) {
        return false;
    }
    return true;
}

/// @brief Validate both metadata and data profiles independently against `memberCount`.
/// @satisfies REQ-ID-012-02
/// @param policy Candidate split redundancy policy.
/// @param memberCount Total drives configured in the pool.
/// @return True when both profiles satisfy device count rules.
[[nodiscard]] constexpr bool validatePolicy(const PoolRedundancyPolicy& policy, uint8_t memberCount) noexcept
{
    return isProfileCompatible(policy.metadataProfile, memberCount)
        && isProfileCompatible(policy.dataProfile, memberCount);
}

/// @brief Select the active profile for metadata or regular data blocks.
/// @satisfies REQ-ID-012-02
/// @param policy Pool redundancy policy.
/// @param isMetadata True for metadata blocks, false for user data blocks.
/// @return Selected `RaidProfile`.
[[nodiscard]] constexpr RaidProfile profileForBlockClass(const PoolRedundancyPolicy& policy, bool isMetadata) noexcept
{
    return isMetadata ? policy.metadataProfile : policy.dataProfile;
}

} // namespace ironduke::raid
