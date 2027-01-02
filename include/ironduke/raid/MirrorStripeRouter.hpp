#pragma once

#include "ironduke/disk/BlockDeviceContract.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/raid/RaidProfilePolicy.hpp"
#include "ironduke/raid/VdevPoolTopology.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/VolatileZeroiser.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Multi-device pool topology, redundancy policy, mirror routing, `RAID-Z`, quorum, and resilvering.
namespace ironduke::raid {

/// @brief Outcome codes returned by mirror and stripe routing operations.
/// @satisfies REQ-ID-012-03
enum class RouteStatus : uint8_t {
    /// @brief Transfer succeeded with zero replica corruption detected.
    Ok = 0U,
    /// @brief Read succeeded and healed one or more corrupt peer replicas.
    Healed = 1U,
    /// @brief Selected profile is invalid or unsupported by this router.
    InvalidProfile = 2U,
    /// @brief Logical block address exceeded logical pool capacity.
    OutOfRange = 3U,
    /// @brief Required online member buffer pointer was null.
    NullBuffer = 4U,
    /// @brief Zero target replicas remained online for the requested extent.
    NoOnlineReplica = 5U,
    /// @brief Every online replica failed `BLAKE3` Merkle verification.
    UnrecoverableCorruption = 6U,
};

/// @brief Resolved target member slots and physical block offset for one extent.
/// @satisfies REQ-ID-012-03
struct ExtentRoute {
    /// @brief Profile governing the routed extent.
    RaidProfile profile { RaidProfile::Single };
    /// @brief Number of target member slots holding replicas (`1..16`).
    uint8_t replicaCount { 0U };
    /// @brief Target canonical member indices holding replicas.
    uint8_t members[kMaxPoolDevices] { };
    /// @brief Physical `4096 B` block address on each target member.
    uint64_t physicalBlock { 0ULL };
};

/// @brief Non-owning frame binding member buffers, availability, and heal flags.
/// @satisfies REQ-ID-012-03
struct MemberFrameView {
    /// @brief Per-member `4096 B` block buffer pointers.
    disk::BlockBuffer* memberBlocks[kMaxPoolDevices] { };
    /// @brief True when the corresponding member drive is online.
    bool memberOnline[kMaxPoolDevices] { };
    /// @brief Set true when `readWithHeal` overwrites a corrupt replica.
    bool memberHealed[kMaxPoolDevices] { };
};

/// @brief Compute logical block capacity for a mirror or stripe profile.
/// @satisfies REQ-ID-012-03
/// @param profile Mirror or stripe redundancy profile.
/// @param memberCount Configured drive count (`1..16`).
/// @param memberBlocks Block capacity per member drive.
/// @return Total logical `4096 B` blocks, or `0` on invalid input.
[[nodiscard]] constexpr uint64_t logicalCapacityBlocks(
    RaidProfile profile, uint8_t memberCount, uint64_t memberBlocks) noexcept
{
    if (!isMirrorStripeProfile(profile) || !isProfileCompatible(profile, memberCount)
        || !disk::isValidVolumeBlocks(memberBlocks)) {
        return 0ULL;
    }
    switch (profile) {
    case RaidProfile::Single:
    case RaidProfile::Raid1:
        return memberBlocks;
    case RaidProfile::Jbod:
    case RaidProfile::Raid0:
        return static_cast<uint64_t>(memberCount) * memberBlocks;
    case RaidProfile::Raid10:
        return static_cast<uint64_t>(memberCount / 2U) * memberBlocks;
    default:
        return 0ULL;
    }
}

/// @brief Map a logical block index to target member slots and physical block offset.
/// @satisfies REQ-ID-012-03
/// @param profile Mirror or stripe redundancy profile.
/// @param memberCount Configured drive count (`1..16`).
/// @param memberBlocks Block capacity per member drive.
/// @param logicalBlock Requested logical block index.
/// @param outRoute Destination resolved route descriptor.
/// @return `RouteStatus::Ok` when mapped cleanly inside pool capacity.
[[nodiscard]] constexpr RouteStatus routeExtent(RaidProfile profile, uint8_t memberCount, uint64_t memberBlocks,
    uint64_t logicalBlock, ExtentRoute& outRoute) noexcept
{
    outRoute.profile       = RaidProfile::Single;
    outRoute.replicaCount  = 0U;
    outRoute.physicalBlock = 0ULL;
    for (size_t i = 0U; i < kMaxPoolDevices; ++i) {
        outRoute.members[i] = 0U;
    }
    const uint64_t cap = logicalCapacityBlocks(profile, memberCount, memberBlocks);
    if (cap == 0ULL) {
        return RouteStatus::InvalidProfile;
    }
    if (logicalBlock >= cap) {
        return RouteStatus::OutOfRange;
    }
    outRoute.profile       = profile;
    outRoute.replicaCount  = 1U;
    outRoute.physicalBlock = logicalBlock;
    switch (profile) {
    case RaidProfile::Single:
        outRoute.members[0] = 0U;
        break;
    case RaidProfile::Jbod:
        outRoute.members[0]    = static_cast<uint8_t>(logicalBlock / memberBlocks);
        outRoute.physicalBlock = logicalBlock % memberBlocks;
        break;
    case RaidProfile::Raid0:
        outRoute.members[0]    = static_cast<uint8_t>(logicalBlock % static_cast<uint64_t>(memberCount));
        outRoute.physicalBlock = logicalBlock / static_cast<uint64_t>(memberCount);
        break;
    case RaidProfile::Raid1:
        outRoute.replicaCount = memberCount;
        break;
    case RaidProfile::Raid10:
        outRoute.replicaCount  = 2U;
        outRoute.members[0]    = static_cast<uint8_t>((logicalBlock % static_cast<uint64_t>(memberCount / 2U)) * 2U);
        outRoute.members[1]    = static_cast<uint8_t>(outRoute.members[0] + 1U);
        outRoute.physicalBlock = logicalBlock / static_cast<uint64_t>(memberCount / 2U);
        break;
    default:
        return RouteStatus::InvalidProfile;
    }
    if (profile == RaidProfile::Raid1) {
        for (uint8_t m = 0U; m < memberCount; ++m) {
            outRoute.members[m] = m;
        }
    }
    return RouteStatus::Ok;
}

/// @brief Write `sourceBlock` across all online replicas named by `route`.
/// @satisfies REQ-ID-012-03
/// @param route Target extent route descriptor.
/// @param sourceBlock Source `4096 B` block buffer.
/// @param ioMembers Backing member frame buffers and online flags.
/// @return `RouteStatus::Ok` when at least one online replica receives the write.
[[nodiscard]] constexpr RouteStatus writeMirrored(
    const ExtentRoute& route, const disk::BlockBuffer& sourceBlock, MemberFrameView& ioMembers) noexcept
{
    if ((route.replicaCount == 0U) || (route.replicaCount > kMaxPoolDevices)) {
        return RouteStatus::InvalidProfile;
    }
    uint8_t written = 0U;
    for (uint8_t r = 0U; r < route.replicaCount; ++r) {
        const uint8_t m = route.members[r];
        if ((m >= kMaxPoolDevices) || !ioMembers.memberOnline[m]) {
            continue;
        }
        if (ioMembers.memberBlocks[m] == nullptr) {
            return RouteStatus::NullBuffer;
        }
        *ioMembers.memberBlocks[m] = sourceBlock;
        ++written;
    }
    return (written > 0U) ? RouteStatus::Ok : RouteStatus::NoOnlineReplica;
}

/// @brief Read one extent, verify replicas with `BLAKE3`, and heal corrupt peers.
/// @satisfies REQ-ID-012-03
/// @param route Target extent route descriptor.
/// @param parent Expected Merkle identity and digest pointer.
/// @param ioMembers Backing member frame buffers and health flags.
/// @param outVerifiedBlock Output verified `4096 B` block (zeroed on failure).
/// @param outHealedReplicas Output count of corrupt replicas rewritten.
/// @return Verification and self-healing outcome code.
// clean-allow: CC-004
[[nodiscard]] inline RouteStatus readWithHeal(const ExtentRoute& route, const security::ParentPointer& parent,
    MemberFrameView& ioMembers, disk::BlockBuffer& outVerifiedBlock, uint8_t& outHealedReplicas) noexcept
{
    outHealedReplicas = 0U;
    if ((route.replicaCount == 0U) || (route.replicaCount > kMaxPoolDevices)) {
        security::volatileZero(outVerifiedBlock.bytes, sizeof(outVerifiedBlock.bytes));
        return RouteStatus::InvalidProfile;
    }
    bool replicaOk[kMaxPoolDevices] { };
    bool haveValid      = false;
    uint8_t onlineCount = 0U;
    disk::BlockBuffer goodCopy { };
    for (uint8_t r = 0U; r < route.replicaCount; ++r) {
        const uint8_t m = route.members[r];
        if ((m >= kMaxPoolDevices) || !ioMembers.memberOnline[m] || (ioMembers.memberBlocks[m] == nullptr)) {
            continue;
        }
        ++onlineCount;
        disk::BlockBuffer candidate { };
        if (security::verifyBlock(*ioMembers.memberBlocks[m], parent, parent.identity, candidate)
            == security::VerifyStatus::Ok) {
            replicaOk[m] = true;
            if (!haveValid) {
                goodCopy  = candidate;
                haveValid = true;
            }
        }
        security::volatileZero(candidate.bytes, sizeof(candidate.bytes));
    }
    if (onlineCount == 0U) {
        security::volatileZero(outVerifiedBlock.bytes, sizeof(outVerifiedBlock.bytes));
        return RouteStatus::NoOnlineReplica;
    }
    if (!haveValid) {
        security::volatileZero(outVerifiedBlock.bytes, sizeof(outVerifiedBlock.bytes));
        return RouteStatus::UnrecoverableCorruption;
    }
    outVerifiedBlock = goodCopy;
    for (uint8_t r = 0U; r < route.replicaCount; ++r) {
        const uint8_t m = route.members[r];
        if ((m < kMaxPoolDevices) && ioMembers.memberOnline[m] && (ioMembers.memberBlocks[m] != nullptr)
            && !replicaOk[m]) {
            *ioMembers.memberBlocks[m] = goodCopy;
            ioMembers.memberHealed[m]  = true;
            ++outHealedReplicas;
        }
    }
    security::volatileZero(goodCopy.bytes, sizeof(goodCopy.bytes));
    return (outHealedReplicas > 0U) ? RouteStatus::Healed : RouteStatus::Ok;
}

/// @brief Route a logical block using the pool split metadata or data profile.
/// @satisfies REQ-ID-012-03
/// @param topology Assembled pool topology carrying split redundancy policy.
/// @param isMetadata True for metadata blocks, false for user data blocks.
/// @param logicalBlock Logical `4096 B` block address.
/// @param outRoute Destination resolved extent route.
/// @return `RouteStatus::Ok`, `InvalidProfile`, or `OutOfRange`.
[[nodiscard]] constexpr RouteStatus routePolicyExtent(
    const PoolTopology& topology, bool isMetadata, uint64_t logicalBlock, ExtentRoute& outRoute) noexcept
{
    const RaidProfile prof = profileForBlockClass(topology.policy, isMetadata);
    return routeExtent(prof, topology.expectedMembers, topology.usableMemberBlocks, logicalBlock, outRoute);
}

/// @brief Write `sourceBlock` to `route.physicalBlock` across all online member devices.
/// @satisfies REQ-ID-012-03
/// @tparam Dev Block device adapter satisfying `disk::BlockDevice`.
/// @param devices Array of non-owning device pointers indexed by member slot.
/// @param online Online flags indexed by member slot.
/// @param route Target extent route naming replicas and physical block offset.
/// @param sourceBlock Source `4096 B` payload buffer.
/// @return `RouteStatus::Ok`, `NullBuffer`, or `NoOnlineReplica`.
template <disk::BlockDevice Dev>
[[nodiscard]] inline RouteStatus writeMirroredOnDevices(Dev* const (&devices)[kMaxPoolDevices],
    const bool (&online)[kMaxPoolDevices], const ExtentRoute& route, const disk::BlockBuffer& sourceBlock) noexcept
{
    if ((route.replicaCount == 0U) || (route.replicaCount > kMaxPoolDevices)) {
        return RouteStatus::InvalidProfile;
    }
    uint8_t written = 0U;
    for (uint8_t r = 0U; r < route.replicaCount; ++r) {
        const uint8_t m = route.members[r];
        if ((m >= kMaxPoolDevices) || !online[m]) {
            continue;
        }
        if ((devices[m] == nullptr)
            || (disk::writeBlock(*devices[m], { route.physicalBlock }, sourceBlock) != disk::TransferStatus::Ok)
            || !devices[m]->flush()) {
            return RouteStatus::NullBuffer;
        }
        ++written;
    }
    return (written > 0U) ? RouteStatus::Ok : RouteStatus::NoOnlineReplica;
}

/// @brief Read `route.physicalBlock` from online devices, verify `BLAKE3`, and heal corrupt peers.
/// @satisfies REQ-ID-012-03
/// @tparam Dev Block device adapter satisfying `disk::BlockDevice`.
/// @param devices Array of non-owning device pointers indexed by member slot.
/// @param online Online flags indexed by member slot.
/// @param route Target extent route naming replicas and physical block offset.
/// @param parent Expected Merkle identity and digest pointer.
/// @param outVerifiedBlock Output verified `4096 B` block (zeroed on failure).
/// @return `Ok`, `Healed`, `NoOnlineReplica`, or `UnrecoverableCorruption`.
template <disk::BlockDevice Dev>
// clean-allow: CC-001, CC-004
[[nodiscard]] inline RouteStatus readWithHealOnDevices(Dev* const (&devices)[kMaxPoolDevices],
    const bool (&online)[kMaxPoolDevices], const ExtentRoute& route, const security::ParentPointer& parent,
    disk::BlockBuffer& outVerifiedBlock) noexcept
{
    if ((route.replicaCount == 0U) || (route.replicaCount > kMaxPoolDevices)) {
        security::volatileZero(outVerifiedBlock.bytes, sizeof(outVerifiedBlock.bytes));
        return RouteStatus::InvalidProfile;
    }
    bool replicaOk[kMaxPoolDevices] { };
    bool haveValid      = false;
    uint8_t onlineCount = 0U;
    disk::BlockBuffer goodCopy { };
    for (uint8_t r = 0U; r < route.replicaCount; ++r) {
        const uint8_t m = route.members[r];
        if ((m >= kMaxPoolDevices) || !online[m] || (devices[m] == nullptr)) {
            continue;
        }
        ++onlineCount;
        disk::BlockBuffer raw { };
        disk::BlockBuffer candidate { };
        if ((disk::readBlock(*devices[m], { route.physicalBlock }, raw) == disk::TransferStatus::Ok)
            && (security::verifyBlock(raw, parent, parent.identity, candidate) == security::VerifyStatus::Ok)) {
            replicaOk[m] = true;
            if (!haveValid) {
                goodCopy  = candidate;
                haveValid = true;
            }
        }
        security::volatileZero(raw.bytes, sizeof(raw.bytes));
        security::volatileZero(candidate.bytes, sizeof(candidate.bytes));
    }
    if (onlineCount == 0U) {
        security::volatileZero(outVerifiedBlock.bytes, sizeof(outVerifiedBlock.bytes));
        return RouteStatus::NoOnlineReplica;
    }
    if (!haveValid) {
        security::volatileZero(outVerifiedBlock.bytes, sizeof(outVerifiedBlock.bytes));
        return RouteStatus::UnrecoverableCorruption;
    }
    uint8_t healed = 0U;
    for (uint8_t r = 0U; r < route.replicaCount; ++r) {
        const uint8_t m = route.members[r];
        if ((m < kMaxPoolDevices) && online[m] && (devices[m] != nullptr) && !replicaOk[m]) {
            if ((disk::writeBlock(*devices[m], { route.physicalBlock }, goodCopy) == disk::TransferStatus::Ok)
                && devices[m]->flush()) {
                ++healed;
            }
        }
    }
    outVerifiedBlock = goodCopy;
    security::volatileZero(goodCopy.bytes, sizeof(goodCopy.bytes));
    return (healed > 0U) ? RouteStatus::Healed : RouteStatus::Ok;
}

} // namespace ironduke::raid
