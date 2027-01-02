#pragma once

#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/posix/NamespaceMutations.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Capability badges, POSIX DAC, dual authority gate, advisory locks, quotas, and reservations.
namespace ironduke::access {

/// @brief Fixed wire size in bytes of one authenticated capability badge (`32 + 32`).
inline constexpr size_t kCapabilityBadgeWireBytes = 64U;

/// @brief Fixed wire size in bytes of the signed capability badge payload prefix.
inline constexpr size_t kBadgePayloadBytes = 32U;

/// @brief Right bit granting read access to file contents or directory listings.
inline constexpr uint32_t kRightRead = 0x0001U;

/// @brief Right bit granting write or truncate access to file contents.
inline constexpr uint32_t kRightWrite = 0x0002U;

/// @brief Right bit granting execute or directory traversal permission.
inline constexpr uint32_t kRightExecute = 0x0004U;

/// @brief Right bit granting link, unlink, create, and rename namespace mutations.
inline constexpr uint32_t kRightMutateNamespace = 0x0008U;

/// @brief Right bit granting subvolume snapshot and clone management.
inline constexpr uint32_t kRightManageSnapshot = 0x0010U;

/// @brief Right bit granting append access to the provenance ledger.
inline constexpr uint32_t kRightAppendProvenance = 0x0020U;

/// @brief Right bit granting privileged security attribute and key administration.
inline constexpr uint32_t kRightAdminSecurity = 0x0040U;

/// @brief Union mask of all defined capability badge rights bits.
inline constexpr uint32_t kAllCapabilityRights = 0x007FU;

/// @brief Status codes returned by capability badge minting, verification, and delegation.
/// @satisfies REQ-ID-005-01
enum class BadgeStatus : uint8_t {
    /// @brief Badge authenticated and satisfied scope and rights checks.
    Ok = 0U,
    /// @brief Badge scope carried zero subvolume, subtree inode, or epoch values.
    InvalidScope = 1U,
    /// @brief Badge rights mask was empty or carried undefined bits.
    InvalidRights = 2U,
    /// @brief Keyed `BLAKE3` authentication tag did not match.
    AuthenticationFailed = 3U,
    /// @brief Delegation requested wider rights, earlier epoch, or different scope.
    EscalationRejected = 4U,
    /// @brief Presented badge did not cover the target subvolume, subtree, or rights.
    ScopeMismatch = 5U,
    /// @brief Wire buffer failed decoding or structural bounds checks.
    CorruptWire = 6U,
};

/// @brief Authenticated capability badge scoped to one subvolume, subtree inode, and rights mask.
/// @satisfies REQ-ID-005-01
struct CapabilityBadge {
    /// @brief Owning `64`-bit subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Root inode confining badge authority to one subtree.
    posix::InodeId subtreeRootInode { };
    /// @brief Minimum revocation epoch required for badge validity.
    uint64_t epoch { 0ULL };
    /// @brief Permitted capability rights bit mask inside `kAllCapabilityRights`.
    uint32_t rightsMask { 0U };
    /// @brief Monotonic delegation hop count starting at zero for root badges.
    uint32_t delegationDepth { 0U };
    /// @brief Keyed `256`-bit `BLAKE3` authentication tag over the badge payload.
    security::Digest256 tag { };
};

/// @brief Fixed `64 B` wire encoding of one authenticated capability badge.
/// @satisfies REQ-ID-005-01
struct CapabilityBadgeWire {
    /// @brief Serialised `32 B` payload followed by `32 B` keyed `BLAKE3` tag.
    uint8_t bytes[kCapabilityBadgeWireBytes] { };
};

static_assert(sizeof(CapabilityBadgeWire) == 64U, "CapabilityBadgeWire must equal 64 B");

/// @brief Compute the keyed `256`-bit `BLAKE3` authentication tag for `badge`.
/// @satisfies REQ-ID-005-01
/// @param secretKey Server-held `32 B` signing key.
/// @param badge Capability badge fields to authenticate.
/// @return Resulting `32 B` keyed `BLAKE3` tag.
[[nodiscard]] constexpr security::Digest256 computeBadgeTag(
    const security::Digest256& secretKey, const CapabilityBadge& badge) noexcept
{
    const uint64_t words[4] = {
        badge.subvolumeId,
        badge.subtreeRootInode.value,
        badge.epoch,
        static_cast<uint64_t>(badge.rightsMask) | (static_cast<uint64_t>(badge.delegationDepth) << 32U),
    };
    uint8_t payload[kBadgePayloadBytes] { };
    for (size_t w = 0U; w < 4U; ++w) {
        for (size_t b = 0U; b < 8U; ++b) {
            payload[(w * 8U) + b] = static_cast<uint8_t>((words[w] >> (b * 8U)) & 0xFFULL);
        }
    }
    return security::keyedHash(secretKey, payload, kBadgePayloadBytes);
}

/// @brief Mint an authenticated root capability badge with delegation depth zero.
/// @satisfies REQ-ID-005-01
/// @param secretKey Server-held `32 B` signing key.
/// @param subvolumeId Target non-zero subvolume identifier.
/// @param subtreeRootInode Root inode bounding badge subtree scope.
/// @param epoch Non-zero revocation epoch.
/// @param rightsMask Non-zero subset of `kAllCapabilityRights`.
/// @param outBadge Output signed root capability badge.
/// @return `BadgeStatus::Ok`, `InvalidScope`, or `InvalidRights`.
// clean-allow: CC-002
[[nodiscard]] constexpr BadgeStatus mintRootBadge(const security::Digest256& secretKey, uint64_t subvolumeId,
    posix::InodeId subtreeRootInode, uint64_t epoch, uint32_t rightsMask, CapabilityBadge& outBadge) noexcept
{
    if ((subvolumeId == 0ULL) || (subtreeRootInode.value == 0ULL) || (epoch == 0ULL)) {
        return BadgeStatus::InvalidScope;
    }
    if ((rightsMask == 0U) || ((rightsMask & (~kAllCapabilityRights)) != 0U)) {
        return BadgeStatus::InvalidRights;
    }
    outBadge.subvolumeId      = subvolumeId;
    outBadge.subtreeRootInode = subtreeRootInode;
    outBadge.epoch            = epoch;
    outBadge.rightsMask       = rightsMask;
    outBadge.delegationDepth  = 0U;
    outBadge.tag              = computeBadgeTag(secretKey, outBadge);
    return BadgeStatus::Ok;
}

/// @brief Authenticate a badge tag and verify subvolume, epoch, subtree, and rights scope.
/// @satisfies REQ-ID-005-01
/// @param secretKey Server-held `32 B` signing key.
/// @param badge Candidate badge presented by caller.
/// @param targetSubvolumeId Subvolume targeted by the request.
/// @param minEpoch Current minimum valid revocation epoch.
/// @param requiredRights Capability rights mask required by the operation.
/// @return `BadgeStatus::Ok` or fail-closed rejection status.
// clean-allow: CC-004
[[nodiscard]] constexpr BadgeStatus verifyBadge(const security::Digest256& secretKey, const CapabilityBadge& badge,
    uint64_t targetSubvolumeId, uint64_t minEpoch, uint32_t requiredRights) noexcept
{
    if ((badge.subvolumeId == 0ULL) || (badge.subtreeRootInode.value == 0ULL) || (badge.epoch == 0ULL)) {
        return BadgeStatus::InvalidScope;
    }
    if ((badge.rightsMask == 0U) || ((badge.rightsMask & (~kAllCapabilityRights)) != 0U)) {
        return BadgeStatus::InvalidRights;
    }
    const security::Digest256 expected = computeBadgeTag(secretKey, badge);
    if (!security::constantTimeDigestEqual(badge.tag, expected)) {
        return BadgeStatus::AuthenticationFailed;
    }
    if ((badge.subvolumeId != targetSubvolumeId) || (badge.epoch < minEpoch)) {
        return BadgeStatus::ScopeMismatch;
    }
    if ((badge.rightsMask & requiredRights) != requiredRights) {
        return BadgeStatus::ScopeMismatch;
    }
    return BadgeStatus::Ok;
}

/// @brief Derive an attenuated child badge while rejecting any rights or scope escalation.
/// @satisfies REQ-ID-005-01
/// @param secretKey Server-held `32 B` signing key.
/// @param parentBadge Authenticated parent badge to attenuate.
/// @param childSubtreeInode Child subtree root inode inside the parent subtree.
/// @param targetInsideParentSubtree True when caller proved `childSubtreeInode` stays within parent scope.
/// @param childRightsMask Narrowed rights mask subset of `parentBadge.rightsMask`.
/// @param outChildBadge Output signed attenuated child badge.
/// @return `BadgeStatus::Ok`, `EscalationRejected`, or parent verification error.
// clean-allow: CC-002, CC-004
[[nodiscard]] constexpr BadgeStatus delegateBadge(const security::Digest256& secretKey,
    const CapabilityBadge& parentBadge, posix::InodeId childSubtreeInode, bool targetInsideParentSubtree,
    uint32_t childRightsMask, CapabilityBadge& outChildBadge) noexcept
{
    const BadgeStatus parentRc
        = verifyBadge(secretKey, parentBadge, parentBadge.subvolumeId, parentBadge.epoch, childRightsMask);
    if (parentRc == BadgeStatus::ScopeMismatch) {
        return BadgeStatus::EscalationRejected;
    }
    if (parentRc != BadgeStatus::Ok) {
        return parentRc;
    }
    if (!targetInsideParentSubtree || (childSubtreeInode.value == 0ULL)) {
        return BadgeStatus::EscalationRejected;
    }
    if ((childRightsMask == 0U) || ((childRightsMask & (~parentBadge.rightsMask)) != 0U)) {
        return BadgeStatus::EscalationRejected;
    }
    if (parentBadge.delegationDepth == UINT32_MAX) {
        return BadgeStatus::EscalationRejected;
    }
    outChildBadge.subvolumeId      = parentBadge.subvolumeId;
    outChildBadge.subtreeRootInode = childSubtreeInode;
    outChildBadge.epoch            = parentBadge.epoch;
    outChildBadge.rightsMask       = childRightsMask;
    outChildBadge.delegationDepth  = parentBadge.delegationDepth + 1U;
    outChildBadge.tag              = computeBadgeTag(secretKey, outChildBadge);
    return BadgeStatus::Ok;
}

/// @brief Serialise a capability badge into its fixed `64 B` wire buffer.
/// @satisfies REQ-ID-005-01
/// @param badge Source capability badge.
/// @param outWire Destination `64 B` wire buffer.
constexpr void encodeBadgeWire(const CapabilityBadge& badge, CapabilityBadgeWire& outWire) noexcept
{
    const uint64_t words[4] = {
        badge.subvolumeId,
        badge.subtreeRootInode.value,
        badge.epoch,
        static_cast<uint64_t>(badge.rightsMask) | (static_cast<uint64_t>(badge.delegationDepth) << 32U),
    };
    for (size_t w = 0U; w < 4U; ++w) {
        for (size_t b = 0U; b < 8U; ++b) {
            outWire.bytes[(w * 8U) + b] = static_cast<uint8_t>((words[w] >> (b * 8U)) & 0xFFULL);
        }
    }
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outWire.bytes[kBadgePayloadBytes + b] = badge.tag.bytes[b];
    }
}

/// @brief Decode one fixed `64 B` wire buffer into a candidate capability badge.
/// @satisfies REQ-ID-005-01
/// @param wire Input `64 B` wire buffer.
/// @param outBadge Output candidate badge requiring subsequent `verifyBadge`.
/// @return `BadgeStatus::Ok` or `CorruptWire`.
[[nodiscard]] constexpr BadgeStatus decodeBadgeWire(const CapabilityBadgeWire& wire, CapabilityBadge& outBadge) noexcept
{
    auto readLe64 = [&](size_t off) constexpr noexcept -> uint64_t {
        uint64_t v = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            v = v | (static_cast<uint64_t>(wire.bytes[off + b]) << (b * 8U));
        }
        return v;
    };
    const uint64_t w0         = readLe64(0U);
    const uint64_t w1         = readLe64(8U);
    const uint64_t w2         = readLe64(16U);
    const uint64_t w3         = readLe64(24U);
    const uint32_t rightsMask = static_cast<uint32_t>(w3 & 0xFFFFFFFFULL);
    if ((w0 == 0ULL) || (w1 == 0ULL) || (w2 == 0ULL) || (rightsMask == 0U)
        || ((rightsMask & (~kAllCapabilityRights)) != 0U)) {
        return BadgeStatus::CorruptWire;
    }
    outBadge.subvolumeId      = w0;
    outBadge.subtreeRootInode = posix::InodeId { w1 };
    outBadge.epoch            = w2;
    outBadge.rightsMask       = rightsMask;
    outBadge.delegationDepth  = static_cast<uint32_t>(w3 >> 32U);
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outBadge.tag.bytes[b] = wire.bytes[kBadgePayloadBytes + b];
    }
    return BadgeStatus::Ok;
}

/// @brief Verify that `childSubtreeInode` lies inside `parentBadge`'s directory subtree.
/// @satisfies REQ-ID-005-01
/// @param ns Mutable namespace providing directory parent links.
/// @param parentBadge Parent capability badge naming the confining root inode.
/// @param childSubtreeInode Candidate child subtree root inode.
/// @return True when `childSubtreeInode` descends from `parentBadge.subtreeRootInode`.
[[nodiscard]] constexpr bool verifySubtreeDelegation(
    const posix::MutableNamespace& ns, const CapabilityBadge& parentBadge, posix::InodeId childSubtreeInode) noexcept
{
    if ((parentBadge.subtreeRootInode.value == 0ULL) || (childSubtreeInode.value == 0ULL)) {
        return false;
    }
    const size_t ancSlot = posix::findInodeSlot(ns, parentBadge.subtreeRootInode);
    if ((ancSlot == posix::kMaxMutableNodes) || ns.inodes[ancSlot].orphanPending) {
        return false;
    }
    posix::InodeId cur = childSubtreeInode;
    for (size_t step = 0U; step < posix::kMaxMutableNodes; ++step) {
        const size_t slot = posix::findInodeSlot(ns, cur);
        if ((slot == posix::kMaxMutableNodes) || ns.inodes[slot].orphanPending) {
            return false;
        }
        if (cur.value == parentBadge.subtreeRootInode.value) {
            return true;
        }
        const posix::InodeId parent = ns.inodes[slot].parentDir;
        if ((parent.value == 0ULL) || (parent.value == cur.value)) {
            return false;
        }
        cur = parent;
    }
    return false;
}

} // namespace ironduke::access
