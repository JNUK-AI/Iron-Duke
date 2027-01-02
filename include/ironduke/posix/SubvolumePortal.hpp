#pragma once

#include "ironduke/cow/SubvolumeRootTree.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/security/Blake3Hasher.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief POSIX.1-2024 inodes, B+tree directories, sparse files, streams, paths, portals, and reflinks.
namespace ironduke::posix {

/// @brief Maximum nested subvolume portals tracked in one table.
inline constexpr size_t kMaxSubvolumePortals = 32U;

/// @brief Maximum chained portal crossings permitted per traversal.
inline constexpr size_t kMaxPortalDepth = 16U;

/// @brief High prefix tag separating `Iron Duke` subvolume device IDs from legacy devices.
inline constexpr uint64_t kDeviceIdPrefix = 0x4944000000000000ULL;

/// @brief Status codes emitted by subvolume portal registration and boundary checks.
/// @satisfies REQ-ID-004-07
enum class PortalStatus : uint8_t {
    /// @brief Operation completed cleanly.
    Ok = 0U,
    /// @brief Portal parameters violated non-zero identifier rules.
    InvalidArgs = 1U,
    /// @brief Matching portal attachment was absent.
    NotFound = 2U,
    /// @brief Chained portal traversal exceeded depth or detected a cycle.
    PortalCycle = 3U,
    /// @brief Hard link crossed independent subvolume device boundaries (`EXDEV`).
    CrossDeviceLink = 4U,
    /// @brief Portal table reached `kMaxSubvolumePortals`.
    TableFull = 5U,
};

/// @brief Attachment record mapping one parent portal directory onto a nested subvolume root.
/// @satisfies REQ-ID-004-07
struct PortalTarget {
    /// @brief Owning parent subvolume identifier.
    uint64_t parentSubvolumeId { 0ULL };
    /// @brief Attachment directory inode inside the parent subvolume.
    InodeId attachmentDirInode { };
    /// @brief Child subvolume identifier mounted at this portal.
    cow::SubvolumeId childSubvolumeId { };
    /// @brief Root directory inode inside the child subvolume.
    InodeId childRootInode { };
    /// @brief True while this portal mapping stays active.
    bool active { false };
};

/// @brief Fixed-capacity registry of nested subvolume portals within one pool.
/// @satisfies REQ-ID-004-07
struct SubvolumePortalTable {
    /// @brief Pool-scoped mixer salt separating device IDs across pools.
    uint64_t poolSeed { 0ULL };
    /// @brief Active and free portal slots.
    PortalTarget portals[kMaxSubvolumePortals] { };
    /// @brief Count of currently active portal mappings.
    size_t count { 0U };
};

/// @brief Derive a distinct `64`-bit device identifier (`st_dev`) from full `64`-bit IDs.
/// @satisfies REQ-ID-004-07
/// @param poolSeed Pool salt distinguishing independent pools.
/// @param subvolumeId Target non-zero `64`-bit subvolume identifier.
/// @return Prefixed `64`-bit device identifier hashed with `BLAKE3`.
[[nodiscard]] constexpr uint64_t deviceIdForSubvolume(uint64_t poolSeed, cow::SubvolumeId subvolumeId) noexcept
{
    uint8_t input[16] { };
    for (size_t b = 0U; b < 8U; ++b) {
        input[b]      = static_cast<uint8_t>((poolSeed >> (b * 8U)) & 0xFFULL);
        input[8U + b] = static_cast<uint8_t>((subvolumeId.value >> (b * 8U)) & 0xFFULL);
    }
    const security::Digest256 dig = security::hashBytes(input, sizeof(input));
    uint64_t low48                = 0ULL;
    for (size_t b = 0U; b < 6U; ++b) {
        low48 = low48 | (static_cast<uint64_t>(dig.bytes[b]) << (b * 8U));
    }
    return kDeviceIdPrefix | low48;
}

/// @brief Register a portal attachment linking a parent directory to a nested subvolume root.
/// @satisfies REQ-ID-004-07
/// @param table Portal registry updated in place.
/// @param target Validated portal descriptor to register.
/// @return `PortalStatus::Ok`, `InvalidArgs`, or `TableFull`.
// clean-allow: CC-004
[[nodiscard]] constexpr PortalStatus registerPortal(SubvolumePortalTable& table, const PortalTarget& target) noexcept
{
    const bool idsOk = (target.parentSubvolumeId >= 1ULL) && (target.attachmentDirInode.value >= 1ULL)
        && (target.childSubvolumeId.value >= 1ULL) && (target.childRootInode.value >= 1ULL);
    if (!idsOk || (target.parentSubvolumeId == target.childSubvolumeId.value)) {
        return PortalStatus::InvalidArgs;
    }
    size_t freeSlot = kMaxSubvolumePortals;
    for (size_t i = 0U; i < kMaxSubvolumePortals; ++i) {
        const bool sameKey = table.portals[i].active && (table.portals[i].parentSubvolumeId == target.parentSubvolumeId)
            && (table.portals[i].attachmentDirInode.value == target.attachmentDirInode.value);
        if (sameKey) {
            table.portals[i]        = target;
            table.portals[i].active = true;
            return PortalStatus::Ok;
        }
        if (!table.portals[i].active && (freeSlot == kMaxSubvolumePortals)) {
            freeSlot = i;
        }
    }
    if (freeSlot == kMaxSubvolumePortals) {
        return PortalStatus::TableFull;
    }
    table.portals[freeSlot]        = target;
    table.portals[freeSlot].active = true;
    ++table.count;
    return PortalStatus::Ok;
}

/// @brief Test whether `(subvolumeId, dirInode)` marks an active subvolume portal.
/// @satisfies REQ-ID-004-07
/// @param table Portal registry to inspect.
/// @param subvolumeId Owning subvolume identifier.
/// @param dirInode Candidate directory inode.
/// @return True when an active portal attaches to this directory.
[[nodiscard]] constexpr bool isPortalAttachment(
    const SubvolumePortalTable& table, uint64_t subvolumeId, InodeId dirInode) noexcept
{
    for (size_t i = 0U; i < kMaxSubvolumePortals; ++i) {
        if (table.portals[i].active && (table.portals[i].parentSubvolumeId == subvolumeId)
            && (table.portals[i].attachmentDirInode.value == dirInode.value)) {
            return true;
        }
    }
    return false;
}

/// @brief Traverse nested portal attachments iteratively while guarding against cycles.
/// @satisfies REQ-ID-004-07
/// @param table Portal registry to traverse.
/// @param startSubvolumeId Starting subvolume identifier.
/// @param startDirInode Starting directory inode identifier.
/// @param outSubvolumeId Output resolved child subvolume identifier.
/// @param outRootInode Output resolved child root directory inode.
/// @return `PortalStatus::Ok`, `NotFound`, or `PortalCycle`.
// clean-allow: CC-004
[[nodiscard]] constexpr PortalStatus traversePortal(const SubvolumePortalTable& table, uint64_t startSubvolumeId,
    InodeId startDirInode, cow::SubvolumeId& outSubvolumeId, InodeId& outRootInode) noexcept
{
    uint64_t curSub = startSubvolumeId;
    InodeId curDir  = startDirInode;
    bool crossed    = false;
    uint64_t seen[kMaxPortalDepth] { };
    size_t seenCount = 0U;
    for (size_t step = 0U; step < kMaxPortalDepth; ++step) {
        bool found = false;
        for (size_t i = 0U; i < kMaxSubvolumePortals; ++i) {
            const bool match = table.portals[i].active && (table.portals[i].parentSubvolumeId == curSub)
                && (table.portals[i].attachmentDirInode.value == curDir.value);
            if (!match) {
                continue;
            }
            const uint64_t nextSub = table.portals[i].childSubvolumeId.value;
            for (size_t s = 0U; s < seenCount; ++s) {
                if (seen[s] == nextSub) {
                    return PortalStatus::PortalCycle;
                }
            }
            seen[seenCount] = curSub;
            ++seenCount;
            curSub  = nextSub;
            curDir  = table.portals[i].childRootInode;
            crossed = true;
            found   = true;
            break;
        }
        if (!found) {
            break;
        }
    }
    if (!crossed) {
        return PortalStatus::NotFound;
    }
    if (isPortalAttachment(table, curSub, curDir)) {
        return PortalStatus::PortalCycle;
    }
    outSubvolumeId = cow::SubvolumeId { curSub };
    outRootInode   = curDir;
    return PortalStatus::Ok;
}

/// @brief Reject hard links crossing distinct subvolume device boundaries (`EXDEV`).
/// @satisfies REQ-ID-004-07
/// @param sourceSubvolumeId Source inode subvolume identifier.
/// @param targetSubvolumeId Destination directory subvolume identifier.
/// @return `PortalStatus::Ok`, `InvalidArgs`, or `CrossDeviceLink`.
[[nodiscard]] constexpr PortalStatus checkHardLinkBoundary(
    cow::SubvolumeId sourceSubvolumeId, cow::SubvolumeId targetSubvolumeId) noexcept
{
    if ((sourceSubvolumeId.value == 0ULL) || (targetSubvolumeId.value == 0ULL)) {
        return PortalStatus::InvalidArgs;
    }
    return (sourceSubvolumeId.value == targetSubvolumeId.value) ? PortalStatus::Ok : PortalStatus::CrossDeviceLink;
}

/// @brief Remove an active portal mapping identified by parent subvolume and attachment inode.
/// @satisfies REQ-ID-004-07
/// @param table Portal registry updated in place.
/// @param parentSubvolumeId Owning parent subvolume identifier.
/// @param attachmentDirInode Attachment directory inode inside the parent.
/// @return `PortalStatus::Ok` or `NotFound`.
[[nodiscard]] constexpr PortalStatus removePortal(
    SubvolumePortalTable& table, uint64_t parentSubvolumeId, InodeId attachmentDirInode) noexcept
{
    for (size_t i = 0U; i < kMaxSubvolumePortals; ++i) {
        if (table.portals[i].active && (table.portals[i].parentSubvolumeId == parentSubvolumeId)
            && (table.portals[i].attachmentDirInode.value == attachmentDirInode.value)) {
            table.portals[i].active = false;
            --table.count;
            return PortalStatus::Ok;
        }
    }
    return PortalStatus::NotFound;
}

} // namespace ironduke::posix
