#pragma once

#include "ironduke/cow/SubvolumeRootTree.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Capability badges, POSIX DAC, dual authority gate, advisory locks, quotas, and reservations.
namespace ironduke::access {

/// @brief Maximum subvolumes tracked inside one dual quota table.
inline constexpr size_t kMaxQuotaSubvolumes = 32U;

/// @brief Status codes returned by dual subvolume quota accounting operations.
/// @satisfies REQ-ID-005-05
enum class QuotaStatus : uint8_t {
    /// @brief Quota configuration, charge, or release completed cleanly.
    Ok = 0U,
    /// @brief Caller supplied zero subvolume identifier or overflow delta.
    InvalidArgs = 1U,
    /// @brief Subvolume lacked a configured quota slot.
    NotFound = 2U,
    /// @brief Charge exceeded referenced byte, inode, or exclusive block cap (`EDQUOT`).
    QuotaExceeded = 3U,
    /// @brief Quota tracker reached `kMaxQuotaSubvolumes`.
    TableFull = 4U,
    /// @brief Release attempted to decrement usage below zero.
    Underflow = 5U,
};

/// @brief Independent per-subvolume ceiling across referenced bytes, inodes, and exclusive blocks.
/// @satisfies REQ-ID-005-05
struct QuotaLimits {
    /// @brief Maximum referenced logical bytes (`refquota`).
    uint64_t maxReferencedBytes { 0ULL };
    /// @brief Maximum live inode count.
    uint64_t maxInodes { 0ULL };
    /// @brief Maximum exclusive physical `4096 B` blocks (`quota`).
    uint64_t maxExclusiveBlocks { 0ULL };
};

/// @brief Current per-subvolume consumption across dual quota counters.
/// @satisfies REQ-ID-005-05
struct QuotaUsage {
    /// @brief Referenced logical bytes including cloned extents.
    uint64_t referencedBytes { 0ULL };
    /// @brief Live inode count currently owned by the subvolume.
    uint64_t inodeCount { 0ULL };
    /// @brief Exclusive physical `4096 B` blocks charged to the subvolume.
    uint64_t exclusiveBlocks { 0ULL };
};

/// @brief Tracked slot binding one subvolume identifier to limits and live usage.
/// @satisfies REQ-ID-005-05
struct SubvolumeQuotaSlot {
    /// @brief Target non-zero subvolume identifier.
    cow::SubvolumeId subvolumeId { };
    /// @brief Hard ceilings returning `EDQUOT` on exceedance.
    QuotaLimits limits { };
    /// @brief Current consumption counters.
    QuotaUsage usage { };
    /// @brief True while this quota slot stays active.
    bool active { false };
};

/// @brief Fixed-capacity tracker enforcing dual quotas per subvolume.
/// @satisfies REQ-ID-005-05
struct SubvolumeQuotaTracker {
    /// @brief Active and free quota tracking slots.
    SubvolumeQuotaSlot slots[kMaxQuotaSubvolumes] { };
    /// @brief Count of currently active tracked subvolumes.
    size_t count { 0U };
};

/// @brief Locate the active quota slot index for `subvolumeId`, or `kMaxQuotaSubvolumes`.
/// @satisfies REQ-ID-005-05
/// @param tracker Quota tracker to search.
/// @param subvolumeId Target subvolume identifier.
/// @return Matching slot index or `kMaxQuotaSubvolumes`.
[[nodiscard]] constexpr size_t findQuotaSlot(
    const SubvolumeQuotaTracker& tracker, cow::SubvolumeId subvolumeId) noexcept
{
    for (size_t i = 0U; i < kMaxQuotaSubvolumes; ++i) {
        if (tracker.slots[i].active && (tracker.slots[i].subvolumeId.value == subvolumeId.value)) {
            return i;
        }
    }
    return kMaxQuotaSubvolumes;
}

/// @brief Configure or update dual quota limits for one subvolume identifier.
/// @satisfies REQ-ID-005-05
/// @param tracker Quota tracker updated in place.
/// @param subvolumeId Target non-zero subvolume identifier.
/// @param limits New hard limits for referenced bytes, inodes, and exclusive blocks.
/// @return `QuotaStatus::Ok`, `InvalidArgs`, or `TableFull`.
[[nodiscard]] constexpr QuotaStatus configureSubvolumeQuota(
    SubvolumeQuotaTracker& tracker, cow::SubvolumeId subvolumeId, const QuotaLimits& limits) noexcept
{
    if (subvolumeId.value == 0ULL) {
        return QuotaStatus::InvalidArgs;
    }
    const size_t existing = findQuotaSlot(tracker, subvolumeId);
    if (existing != kMaxQuotaSubvolumes) {
        tracker.slots[existing].limits = limits;
        return QuotaStatus::Ok;
    }
    size_t freeSlot = kMaxQuotaSubvolumes;
    for (size_t i = 0U; i < kMaxQuotaSubvolumes; ++i) {
        if (!tracker.slots[i].active) {
            freeSlot = i;
            break;
        }
    }
    if (freeSlot == kMaxQuotaSubvolumes) {
        return QuotaStatus::TableFull;
    }
    tracker.slots[freeSlot].subvolumeId = subvolumeId;
    tracker.slots[freeSlot].limits      = limits;
    tracker.slots[freeSlot].usage       = { };
    tracker.slots[freeSlot].active      = true;
    ++tracker.count;
    return QuotaStatus::Ok;
}

/// @brief Atomically charge referenced bytes, inodes, and exclusive blocks against quota caps.
/// @satisfies REQ-ID-005-05
/// @param tracker Quota tracker updated only when all three checks pass.
/// @param subvolumeId Target subvolume identifier.
/// @param delta Consumption increments to charge.
/// @return `QuotaStatus::Ok`, `NotFound`, `InvalidArgs`, or `QuotaExceeded` (`EDQUOT`).
// clean-allow: CC-004
[[nodiscard]] constexpr QuotaStatus chargeQuota(
    SubvolumeQuotaTracker& tracker, cow::SubvolumeId subvolumeId, const QuotaUsage& delta) noexcept
{
    if (subvolumeId.value == 0ULL) {
        return QuotaStatus::InvalidArgs;
    }
    const size_t slot = findQuotaSlot(tracker, subvolumeId);
    if (slot == kMaxQuotaSubvolumes) {
        return QuotaStatus::NotFound;
    }
    const QuotaUsage& cur  = tracker.slots[slot].usage;
    const QuotaLimits& lim = tracker.slots[slot].limits;
    if ((delta.referencedBytes > (UINT64_MAX - cur.referencedBytes))
        || (delta.inodeCount > (UINT64_MAX - cur.inodeCount))
        || (delta.exclusiveBlocks > (UINT64_MAX - cur.exclusiveBlocks))) {
        return QuotaStatus::QuotaExceeded;
    }
    const uint64_t nextRef  = cur.referencedBytes + delta.referencedBytes;
    const uint64_t nextIno  = cur.inodeCount + delta.inodeCount;
    const uint64_t nextExcl = cur.exclusiveBlocks + delta.exclusiveBlocks;
    if ((nextRef > lim.maxReferencedBytes) || (nextIno > lim.maxInodes) || (nextExcl > lim.maxExclusiveBlocks)) {
        return QuotaStatus::QuotaExceeded;
    }
    tracker.slots[slot].usage.referencedBytes = nextRef;
    tracker.slots[slot].usage.inodeCount      = nextIno;
    tracker.slots[slot].usage.exclusiveBlocks = nextExcl;
    return QuotaStatus::Ok;
}

/// @brief Release consumed bytes, inodes, and exclusive blocks without counter underflow.
/// @satisfies REQ-ID-005-05
/// @param tracker Quota tracker updated atomically on valid release.
/// @param subvolumeId Target subvolume identifier.
/// @param delta Consumption decrements to release.
/// @return `QuotaStatus::Ok`, `InvalidArgs`, `NotFound`, or `Underflow`.
[[nodiscard]] constexpr QuotaStatus releaseQuota(
    SubvolumeQuotaTracker& tracker, cow::SubvolumeId subvolumeId, const QuotaUsage& delta) noexcept
{
    if (subvolumeId.value == 0ULL) {
        return QuotaStatus::InvalidArgs;
    }
    const size_t slot = findQuotaSlot(tracker, subvolumeId);
    if (slot == kMaxQuotaSubvolumes) {
        return QuotaStatus::NotFound;
    }
    const QuotaUsage& cur = tracker.slots[slot].usage;
    if ((delta.referencedBytes > cur.referencedBytes) || (delta.inodeCount > cur.inodeCount)
        || (delta.exclusiveBlocks > cur.exclusiveBlocks)) {
        return QuotaStatus::Underflow;
    }
    tracker.slots[slot].usage.referencedBytes -= delta.referencedBytes;
    tracker.slots[slot].usage.inodeCount -= delta.inodeCount;
    tracker.slots[slot].usage.exclusiveBlocks -= delta.exclusiveBlocks;
    return QuotaStatus::Ok;
}

} // namespace ironduke::access
