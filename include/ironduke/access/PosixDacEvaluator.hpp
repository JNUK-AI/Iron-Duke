#pragma once

#include "ironduke/posix/InodeRecord.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Capability badges, POSIX DAC, dual authority gate, advisory locks, quotas, and reservations.
namespace ironduke::access {

/// @brief Maximum supplementary group identifiers carried per caller credential.
inline constexpr size_t kMaxSupplementaryGroups = 16U;

/// @brief `POSIX` set-user-identifier mode bit (`0x0800`).
inline constexpr uint32_t kModeSetUidBit = 0x0800U;

/// @brief `POSIX` set-group-identifier mode bit (`0x0400`).
inline constexpr uint32_t kModeSetGidBit = 0x0400U;

/// @brief `POSIX` sticky deletion restriction bit (`0x0200`).
inline constexpr uint32_t kModeStickyBit = 0x0200U;

/// @brief Discretionary read access request bit.
inline constexpr uint32_t kAccessRead = 0x04U;

/// @brief Discretionary write access request bit.
inline constexpr uint32_t kAccessWrite = 0x02U;

/// @brief Discretionary execute or search access request bit.
inline constexpr uint32_t kAccessExec = 0x01U;

/// @brief Combined mask of all discretionary access request bits.
inline constexpr uint32_t kAccessAllMask = 0x07U;

/// @brief Outcome codes emitted by `POSIX.1-2024` discretionary access checks.
/// @satisfies REQ-ID-005-02
enum class DacStatus : uint8_t {
    /// @brief Caller credentials satisfied discretionary access checks.
    Allowed = 0U,
    /// @brief Caller lacked required owner, group, or other permission bits.
    Denied = 1U,
    /// @brief Sticky bit on parent directory blocked deletion or rename.
    StickyDenied = 2U,
    /// @brief Request mask or supplementary group count violated bounds.
    InvalidRequest = 3U,
};

/// @brief Effective user, group, and supplementary group credentials of one caller.
/// @satisfies REQ-ID-005-02
struct CallerCreds {
    /// @brief Effective numeric user identifier (`0` denotes superuser).
    uint32_t effectiveUid { 0U };
    /// @brief Effective primary numeric group identifier.
    uint32_t effectiveGid { 0U };
    /// @brief Number of valid entries inside `supplementaryGids`.
    size_t supplementaryCount { 0U };
    /// @brief Fixed array of supplementary group identifiers.
    uint32_t supplementaryGids[kMaxSupplementaryGroups] { };
};

/// @brief Parameters describing one discretionary permission check.
/// @satisfies REQ-ID-005-02
struct DacRequest {
    /// @brief Non-zero subset of `kAccessRead`, `kAccessWrite`, and `kAccessExec`.
    uint32_t requestedMask { 0U };
    /// @brief True when request deletes or renames an entry inside a parent directory.
    bool isDeleteOrRename { false };
    /// @brief Mode bits of the enclosing parent directory for sticky-bit checks.
    uint32_t parentDirMode { 0U };
    /// @brief Owner user identifier of the enclosing parent directory.
    uint32_t parentDirOwnerUid { 0U };
    /// @brief Owner group identifier of the enclosing parent directory.
    uint32_t parentDirOwnerGid { 0U };
};

/// @brief Test whether caller primary or supplementary groups match `targetGid`.
/// @satisfies REQ-ID-005-02
/// @param creds Caller credentials to inspect.
/// @param targetGid Owning group identifier of the target inode.
/// @return True when primary group or any supplementary group matches `targetGid`.
[[nodiscard]] constexpr bool callerMatchesGroup(const CallerCreds& creds, uint32_t targetGid) noexcept
{
    if (creds.effectiveGid == targetGid) {
        return true;
    }
    const size_t limit
        = (creds.supplementaryCount < kMaxSupplementaryGroups) ? creds.supplementaryCount : kMaxSupplementaryGroups;
    for (size_t i = 0U; i < limit; ++i) {
        if (creds.supplementaryGids[i] == targetGid) {
            return true;
        }
    }
    return false;
}

/// @brief Select owner, group, or other permission triad using `POSIX` precedence.
/// @satisfies REQ-ID-005-02
/// @param creds Caller credentials to match.
/// @param targetInode Target inode owning mode, user, and group identifiers.
/// @return Three-bit `rwx` permission triad governing this caller.
[[nodiscard]] constexpr uint32_t extractEffectiveClassBits(
    const CallerCreds& creds, const posix::InodeRecord& targetInode) noexcept
{
    if (creds.effectiveUid == targetInode.ownerUid) {
        return (targetInode.mode >> 6U) & kAccessAllMask;
    }
    if (callerMatchesGroup(creds, targetInode.ownerGid)) {
        return (targetInode.mode >> 3U) & kAccessAllMask;
    }
    return targetInode.mode & kAccessAllMask;
}

/// @brief Enforce parent-directory sticky-bit restriction on delete or rename operations.
/// @satisfies REQ-ID-005-02
/// @param creds Caller credentials requesting the mutation.
/// @param targetInode Target inode inside the parent directory.
/// @param req Request describing parent mode, parent owner, and delete flag.
/// @return True when sticky-bit policy permits the operation.
[[nodiscard]] constexpr bool passesStickyBitGuard(
    const CallerCreds& creds, const posix::InodeRecord& targetInode, const DacRequest& req) noexcept
{
    if (!req.isDeleteOrRename || ((req.parentDirMode & kModeStickyBit) == 0U)) {
        return true;
    }
    return (creds.effectiveUid == 0U) || (creds.effectiveUid == req.parentDirOwnerUid)
        || (creds.effectiveUid == targetInode.ownerUid);
}

/// @brief Evaluate `POSIX.1-2024` discretionary access permissions against `targetInode`.
/// @satisfies REQ-ID-005-02
/// @param creds Effective caller credentials.
/// @param targetInode Target inode metadata.
/// @param req Requested access mask and parent sticky-bit metadata.
/// @return `DacStatus::Allowed`, `Denied`, `StickyDenied`, or `InvalidRequest`.
[[nodiscard]] constexpr DacStatus evaluatePosixDac(
    const CallerCreds& creds, const posix::InodeRecord& targetInode, const DacRequest& req) noexcept
{
    if ((req.requestedMask == 0U) || ((req.requestedMask & (~kAccessAllMask)) != 0U)
        || (creds.supplementaryCount > kMaxSupplementaryGroups)) {
        return DacStatus::InvalidRequest;
    }
    if (!passesStickyBitGuard(creds, targetInode, req)) {
        return DacStatus::StickyDenied;
    }
    posix::InodeRecord parentInode { };
    parentInode.kind                = posix::PosixNodeKind::Directory;
    parentInode.mode                = req.parentDirMode;
    parentInode.ownerUid            = req.parentDirOwnerUid;
    parentInode.ownerGid            = req.parentDirOwnerGid;
    const posix::InodeRecord& check = req.isDeleteOrRename ? parentInode : targetInode;
    const uint32_t needMask         = req.isDeleteOrRename ? (kAccessWrite | kAccessExec) : req.requestedMask;
    if (creds.effectiveUid == 0U) {
        const bool anyExec = (check.mode & 0x0049U) != 0U;
        return (((needMask & kAccessExec) == 0U) || (check.kind == posix::PosixNodeKind::Directory) || anyExec)
            ? DacStatus::Allowed
            : DacStatus::Denied;
    }
    const uint32_t classBits = extractEffectiveClassBits(creds, check);
    return ((classBits & needMask) == needMask) ? DacStatus::Allowed : DacStatus::Denied;
}

/// @brief Clear set-user-identifier and set-group-identifier bits on unprivileged writes.
/// @satisfies REQ-ID-005-02
/// @param creds Effective caller credentials performing the write.
/// @param targetInode Inode whose mode bits update when caller is unprivileged.
/// @return True when one or both special mode bits cleared.
constexpr bool clearSpecialBitsOnWrite(const CallerCreds& creds, posix::InodeRecord& targetInode) noexcept
{
    constexpr uint32_t specialMask = kModeSetUidBit | kModeSetGidBit;
    if ((creds.effectiveUid == 0U) || ((targetInode.mode & specialMask) == 0U)) {
        return false;
    }
    targetInode.mode = targetInode.mode & (~specialMask);
    return true;
}

} // namespace ironduke::access
