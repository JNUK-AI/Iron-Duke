#pragma once

#include "ironduke/access/CapabilityBadge.hpp"
#include "ironduke/access/PosixDacEvaluator.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/posix/NamespaceMutations.hpp"
#include "ironduke/security/Blake3Hasher.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Capability badges, POSIX DAC, dual authority gate, advisory locks, quotas, and reservations.
namespace ironduke::access {

/// @brief Verdict emitted by the dual capability and discretionary authority gate.
/// @satisfies REQ-ID-005-03
enum class GateVerdict : uint8_t {
    /// @brief Both capability badge and `POSIX` discretionary checks passed.
    Authorised = 0U,
    /// @brief Capability badge verification failed or missed required rights.
    DeniedByBadge = 1U,
    /// @brief `POSIX` discretionary or sticky-bit check denied the request.
    DeniedByDac = 2U,
    /// @brief Caller supplied zero subvolume scope or subtree violation.
    InvalidContext = 3U,
};

/// @brief Request context configuring badge verification inside the dual authority gate.
/// @satisfies REQ-ID-005-03
struct AuthorityContext {
    /// @brief Server-held `32 B` key verifying badge authentication tags.
    security::Digest256 badgeKey { };
    /// @brief Minimum valid revocation epoch accepted by the server.
    uint64_t minEpoch { 1ULL };
    /// @brief Subvolume identifier targeted by the operation.
    uint64_t targetSubvolumeId { 0ULL };
    /// @brief True when target inode stays inside the badge subtree scope.
    bool targetInsideBadgeSubtree { false };
    /// @brief Additional explicit capability rights required beyond `DAC` flags.
    uint32_t requiredBadgeRights { 0U };
    /// @brief Optional namespace verifying real subtree ancestry instead of caller booleans.
    const posix::MutableNamespace* ns { nullptr };
};

/// @brief Detailed decision recording both independent gate outcomes and final grant flag.
/// @satisfies REQ-ID-005-03
struct AuthorityDecision {
    /// @brief Terminal combined verdict.
    GateVerdict verdict { GateVerdict::InvalidContext };
    /// @brief Outcome of the capability badge evaluation.
    BadgeStatus badgeOutcome { BadgeStatus::InvalidScope };
    /// @brief Outcome of the `POSIX` discretionary evaluation.
    DacStatus dacOutcome { DacStatus::InvalidRequest };
    /// @brief True exclusively when both badge and discretionary checks succeeded.
    bool granted { false };
};

/// @brief Derive minimum required capability rights corresponding to a `DAC` request.
/// @satisfies REQ-ID-005-03
/// @param req Discretionary access request descriptor.
/// @return Required capability rights bit mask.
[[nodiscard]] constexpr uint32_t minimumBadgeRightsForDac(const DacRequest& req) noexcept
{
    uint32_t rights = 0U;
    if ((req.requestedMask & kAccessRead) != 0U) {
        rights = rights | kRightRead;
    }
    if ((req.requestedMask & kAccessWrite) != 0U) {
        rights = rights | kRightWrite;
    }
    if ((req.requestedMask & kAccessExec) != 0U) {
        rights = rights | kRightExecute;
    }
    if (req.isDeleteOrRename) {
        rights = rights | kRightMutateNamespace;
    }
    return rights;
}

/// @brief Verify that `targetInode` resides inside the subtree rooted at `badgeRootInode`.
/// @satisfies REQ-ID-005-03
/// @param ns Mutable namespace providing directory parent links.
/// @param badgeRootInode Root inode bounding the capability badge scope.
/// @param targetInode Candidate target inode accessed by the caller.
/// @return True when `badgeRootInode` equals or precedes `targetInode`.
[[nodiscard]] constexpr bool verifyBadgeSubtreeConfinement(
    const posix::MutableNamespace& ns, posix::InodeId badgeRootInode, posix::InodeId targetInode) noexcept
{
    if ((badgeRootInode.value == 0ULL) || (targetInode.value == 0ULL)) {
        return false;
    }
    return posix::isDirectoryAncestor(ns, badgeRootInode, targetInode);
}

/// @brief Authorise an operation only when badge verification and `POSIX` `DAC` both pass.
/// @satisfies REQ-ID-005-03
/// @param ctx Authority context containing key, epoch, subvolume, and subtree proof.
/// @param badge Presented capability badge.
/// @param creds Caller effective user and group credentials.
/// @param targetInode Target inode metadata.
/// @param dacReq Requested discretionary permission flags.
/// @return `AuthorityDecision` granting access only when both gates pass.
// clean-allow: CC-002
[[nodiscard]] constexpr AuthorityDecision authoriseOperation(const AuthorityContext& ctx, const CapabilityBadge& badge,
    const CallerCreds& creds, const posix::InodeRecord& targetInode, const DacRequest& dacReq) noexcept
{
    AuthorityDecision decision { };
    if (ctx.targetSubvolumeId == 0ULL) {
        return decision;
    }
    const uint32_t neededRights = ctx.requiredBadgeRights | minimumBadgeRightsForDac(dacReq);
    decision.badgeOutcome       = verifyBadge(ctx.badgeKey, badge, ctx.targetSubvolumeId, ctx.minEpoch, neededRights);
    decision.dacOutcome         = evaluatePosixDac(creds, targetInode, dacReq);
    const bool insideSubtree    = (ctx.ns != nullptr)
        ? verifyBadgeSubtreeConfinement(*ctx.ns, badge.subtreeRootInode, targetInode.id)
        : ctx.targetInsideBadgeSubtree;
    if (!insideSubtree) {
        decision.badgeOutcome = BadgeStatus::ScopeMismatch;
        decision.verdict      = GateVerdict::DeniedByBadge;
        return decision;
    }
    if (decision.badgeOutcome != BadgeStatus::Ok) {
        decision.verdict = GateVerdict::DeniedByBadge;
        return decision;
    }
    if (decision.dacOutcome != DacStatus::Allowed) {
        decision.verdict = GateVerdict::DeniedByDac;
        return decision;
    }
    decision.verdict = GateVerdict::Authorised;
    decision.granted = true;
    return decision;
}

} // namespace ironduke::access
