#pragma once

#include "ironduke/cow/SubvolumeRootTree.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Capability badges, POSIX DAC, dual authority gate, advisory locks, quotas, and reservations.
namespace ironduke::access {

/// @brief Maximum subvolumes holding reservation records inside one guard table.
inline constexpr size_t kMaxReservationEntries = 32U;

/// @brief Status codes emitted by guaranteed space reservation checks and mutations.
/// @satisfies REQ-ID-005-06
enum class ReservationStatus : uint8_t {
    /// @brief Reservation update or allocation succeeded cleanly.
    Ok = 0U,
    /// @brief Caller supplied zero subvolume identifier or invalid pool geometry.
    InvalidArgs = 1U,
    /// @brief Target subvolume lacked a reservation record.
    NotFound = 2U,
    /// @brief Total pool free space did not satisfy request or reservation commitment.
    InsufficientPoolSpace = 3U,
    /// @brief Allocation would encroach upon guaranteed peer reservations.
    EncroachesReservation = 4U,
    /// @brief Reservation table reached `kMaxReservationEntries`.
    TableFull = 5U,
    /// @brief Release attempted to decrement usage below zero.
    Underflow = 6U,
};

/// @brief Per-subvolume minimum guaranteed block reservation and tracked usage.
/// @satisfies REQ-ID-005-06
struct ReservationEntry {
    /// @brief Target non-zero subvolume identifier.
    cow::SubvolumeId subvolumeId { };
    /// @brief Minimum `4096 B` blocks guaranteed exclusively to this subvolume.
    uint64_t guaranteedBlocks { 0ULL };
    /// @brief Current `4096 B` blocks already allocated to this subvolume.
    uint64_t usedBlocks { 0ULL };
    /// @brief True while this reservation slot stays active.
    bool active { false };
};

/// @brief Pool-wide guard shielding guaranteed subvolume reservations from peer writes.
/// @satisfies REQ-ID-005-06
struct SpaceReservationGuard {
    /// @brief Total allocatable `4096 B` blocks across the pool.
    uint64_t totalPoolBlocks { 0ULL };
    /// @brief Aggregate `4096 B` blocks currently consumed across all subvolumes.
    uint64_t totalUsedBlocks { 0ULL };
    /// @brief Active and free reservation tracking slots.
    ReservationEntry entries[kMaxReservationEntries] { };
    /// @brief Count of currently active reservation records.
    size_t count { 0U };
};

/// @brief Initialise a reservation guard for a pool of `totalPoolBlocks`.
/// @satisfies REQ-ID-005-06
/// @param guard Output guard state reset cleanly.
/// @param totalPoolBlocks Positive total allocatable block count.
/// @return `ReservationStatus::Ok` or `InvalidArgs`.
[[nodiscard]] constexpr ReservationStatus initReservationGuard(
    SpaceReservationGuard& guard, uint64_t totalPoolBlocks) noexcept
{
    if (totalPoolBlocks == 0ULL) {
        return ReservationStatus::InvalidArgs;
    }
    guard.totalPoolBlocks = totalPoolBlocks;
    guard.totalUsedBlocks = 0ULL;
    guard.count           = 0U;
    for (size_t i = 0U; i < kMaxReservationEntries; ++i) {
        guard.entries[i].active           = false;
        guard.entries[i].subvolumeId      = { 0ULL };
        guard.entries[i].guaranteedBlocks = 0ULL;
        guard.entries[i].usedBlocks       = 0ULL;
    }
    return ReservationStatus::Ok;
}

/// @brief Compute total unmet guaranteed blocks across all active subvolume reservations.
/// @satisfies REQ-ID-005-06
/// @param guard Reservation guard to inspect.
/// @return Sum of remaining unconsumed guaranteed blocks.
[[nodiscard]] constexpr uint64_t unmetReservedBlocks(const SpaceReservationGuard& guard) noexcept
{
    uint64_t total = 0ULL;
    for (size_t i = 0U; i < kMaxReservationEntries; ++i) {
        if (!guard.entries[i].active) {
            continue;
        }
        const uint64_t guar = guard.entries[i].guaranteedBlocks;
        const uint64_t used = guard.entries[i].usedBlocks;
        if (guar > used) {
            const uint64_t delta = guar - used;
            total                = (delta > (UINT64_MAX - total)) ? UINT64_MAX : (total + delta);
        }
    }
    return total;
}

/// @brief Configure or update the guaranteed minimum block reservation for `subvolumeId`.
/// @satisfies REQ-ID-005-06
/// @param guard Reservation guard updated only when pool free blocks cover commitments.
/// @param subvolumeId Target non-zero subvolume identifier.
/// @param guaranteedBlocks Desired minimum guaranteed block count.
/// @return `ReservationStatus::Ok`, `InvalidArgs`, `InsufficientPoolSpace`, or `TableFull`.
// clean-allow: CC-004
[[nodiscard]] constexpr ReservationStatus setReservation(
    SpaceReservationGuard& guard, cow::SubvolumeId subvolumeId, uint64_t guaranteedBlocks) noexcept
{
    if ((subvolumeId.value == 0ULL) || (guard.totalPoolBlocks == 0ULL)
        || (guard.totalUsedBlocks > guard.totalPoolBlocks)) {
        return ReservationStatus::InvalidArgs;
    }
    size_t idx      = kMaxReservationEntries;
    size_t freeSlot = kMaxReservationEntries;
    for (size_t i = 0U; i < kMaxReservationEntries; ++i) {
        if (guard.entries[i].active && (guard.entries[i].subvolumeId.value == subvolumeId.value)) {
            idx = i;
        } else if (!guard.entries[i].active && (freeSlot == kMaxReservationEntries)) {
            freeSlot = i;
        } else {
            // Keep scanning active peer slots.
        }
    }
    const size_t targetSlot = (idx != kMaxReservationEntries) ? idx : freeSlot;
    if (targetSlot == kMaxReservationEntries) {
        return ReservationStatus::TableFull;
    }
    const uint64_t currentUsed = (idx != kMaxReservationEntries) ? guard.entries[idx].usedBlocks : 0ULL;
    const uint64_t oldUnmet  = ((idx != kMaxReservationEntries) && (guard.entries[idx].guaranteedBlocks > currentUsed))
        ? (guard.entries[idx].guaranteedBlocks - currentUsed)
        : 0ULL;
    const uint64_t newUnmet  = (guaranteedBlocks > currentUsed) ? (guaranteedBlocks - currentUsed) : 0ULL;
    const uint64_t freePool  = guard.totalPoolBlocks - guard.totalUsedBlocks;
    const uint64_t baseUnmet = unmetReservedBlocks(guard) - oldUnmet;
    if ((newUnmet > (UINT64_MAX - baseUnmet)) || ((baseUnmet + newUnmet) > freePool)) {
        return ReservationStatus::InsufficientPoolSpace;
    }
    if (idx == kMaxReservationEntries) {
        guard.entries[targetSlot].subvolumeId = subvolumeId;
        guard.entries[targetSlot].usedBlocks  = 0ULL;
        guard.entries[targetSlot].active      = true;
        ++guard.count;
    }
    guard.entries[targetSlot].guaranteedBlocks = guaranteedBlocks;
    return ReservationStatus::Ok;
}

/// @brief Test whether `requestBlocks` fits without encroaching upon peer reservations.
/// @satisfies REQ-ID-005-06
/// @param guard Reservation guard to inspect.
/// @param subvolumeId Requesting non-zero subvolume identifier.
/// @param requestBlocks Block count requested by the write.
/// @return `ReservationStatus::Ok`, `InvalidArgs`, `InsufficientPoolSpace`, or `EncroachesReservation`.
[[nodiscard]] constexpr ReservationStatus canAllocateForSubvolume(
    const SpaceReservationGuard& guard, cow::SubvolumeId subvolumeId, uint64_t requestBlocks) noexcept
{
    if ((subvolumeId.value == 0ULL) || (guard.totalPoolBlocks == 0ULL)
        || (guard.totalUsedBlocks > guard.totalPoolBlocks)) {
        return ReservationStatus::InvalidArgs;
    }
    const uint64_t freePool = guard.totalPoolBlocks - guard.totalUsedBlocks;
    if (requestBlocks > freePool) {
        return ReservationStatus::InsufficientPoolSpace;
    }
    uint64_t ownUnmet = 0ULL;
    for (size_t i = 0U; i < kMaxReservationEntries; ++i) {
        if (guard.entries[i].active && (guard.entries[i].subvolumeId.value == subvolumeId.value)) {
            ownUnmet = (guard.entries[i].guaranteedBlocks > guard.entries[i].usedBlocks)
                ? (guard.entries[i].guaranteedBlocks - guard.entries[i].usedBlocks)
                : 0ULL;
            break;
        }
    }
    const uint64_t totalUnmet = unmetReservedBlocks(guard);
    const uint64_t peerUnmet  = (totalUnmet > ownUnmet) ? (totalUnmet - ownUnmet) : 0ULL;
    const uint64_t unreserved = (freePool > peerUnmet) ? (freePool - peerUnmet) : 0ULL;
    return (requestBlocks <= unreserved) ? ReservationStatus::Ok : ReservationStatus::EncroachesReservation;
}

/// @brief Charge `requestBlocks` to `subvolumeId` only when peer reservations remain shielded.
/// @satisfies REQ-ID-005-06
/// @param guard Reservation guard updated atomically on success.
/// @param subvolumeId Requesting non-zero subvolume identifier.
/// @param requestBlocks Number of blocks to allocate.
/// @return `ReservationStatus::Ok` or fail-closed rejection status.
// clean-allow: CC-004
[[nodiscard]] constexpr ReservationStatus allocateWithReservation(
    SpaceReservationGuard& guard, cow::SubvolumeId subvolumeId, uint64_t requestBlocks) noexcept
{
    const ReservationStatus check = canAllocateForSubvolume(guard, subvolumeId, requestBlocks);
    if (check != ReservationStatus::Ok) {
        return check;
    }
    size_t idx      = kMaxReservationEntries;
    size_t freeSlot = kMaxReservationEntries;
    for (size_t i = 0U; i < kMaxReservationEntries; ++i) {
        if (guard.entries[i].active && (guard.entries[i].subvolumeId.value == subvolumeId.value)) {
            idx = i;
        } else if (!guard.entries[i].active && (freeSlot == kMaxReservationEntries)) {
            freeSlot = i;
        } else {
            // Continue searching entries.
        }
    }
    const size_t targetSlot = (idx != kMaxReservationEntries) ? idx : freeSlot;
    if (targetSlot == kMaxReservationEntries) {
        return ReservationStatus::TableFull;
    }
    if (idx == kMaxReservationEntries) {
        guard.entries[targetSlot].subvolumeId      = subvolumeId;
        guard.entries[targetSlot].guaranteedBlocks = 0ULL;
        guard.entries[targetSlot].usedBlocks       = 0ULL;
        guard.entries[targetSlot].active           = true;
        ++guard.count;
    }
    guard.entries[targetSlot].usedBlocks += requestBlocks;
    guard.totalUsedBlocks += requestBlocks;
    return ReservationStatus::Ok;
}

/// @brief Release allocated blocks tracked for `subvolumeId` without underflow.
/// @satisfies REQ-ID-005-06
/// @param guard Reservation guard updated atomically on valid release.
/// @param subvolumeId Target non-zero subvolume identifier.
/// @param releaseBlocks Number of blocks released.
/// @return `ReservationStatus::Ok`, `InvalidArgs`, `NotFound`, or `Underflow`.
[[nodiscard]] constexpr ReservationStatus releaseReservedUsage(
    SpaceReservationGuard& guard, cow::SubvolumeId subvolumeId, uint64_t releaseBlocks) noexcept
{
    if ((subvolumeId.value == 0ULL) || (guard.totalPoolBlocks == 0ULL)
        || (guard.totalUsedBlocks > guard.totalPoolBlocks)) {
        return ReservationStatus::InvalidArgs;
    }
    for (size_t i = 0U; i < kMaxReservationEntries; ++i) {
        if (guard.entries[i].active && (guard.entries[i].subvolumeId.value == subvolumeId.value)) {
            if ((releaseBlocks > guard.entries[i].usedBlocks) || (releaseBlocks > guard.totalUsedBlocks)) {
                return ReservationStatus::Underflow;
            }
            guard.entries[i].usedBlocks -= releaseBlocks;
            guard.totalUsedBlocks -= releaseBlocks;
            if ((guard.entries[i].usedBlocks == 0ULL) && (guard.entries[i].guaranteedBlocks == 0ULL)) {
                guard.entries[i].active      = false;
                guard.entries[i].subvolumeId = { 0ULL };
                --guard.count;
            }
            return ReservationStatus::Ok;
        }
    }
    return ReservationStatus::NotFound;
}

/// @brief Remove a zero-usage reservation record and release its table slot.
/// @satisfies REQ-ID-005-06
/// @param guard Reservation guard updated in place.
/// @param subvolumeId Target non-zero subvolume identifier to remove.
/// @return `ReservationStatus::Ok`, `InvalidArgs`, `NotFound`, or `Underflow`.
[[nodiscard]] constexpr ReservationStatus removeReservationEntry(
    SpaceReservationGuard& guard, cow::SubvolumeId subvolumeId) noexcept
{
    if ((subvolumeId.value == 0ULL) || (guard.totalPoolBlocks == 0ULL)
        || (guard.totalUsedBlocks > guard.totalPoolBlocks)) {
        return ReservationStatus::InvalidArgs;
    }
    for (size_t i = 0U; i < kMaxReservationEntries; ++i) {
        if (guard.entries[i].active && (guard.entries[i].subvolumeId.value == subvolumeId.value)) {
            if (guard.entries[i].usedBlocks > 0ULL) {
                return ReservationStatus::Underflow;
            }
            guard.entries[i].active           = false;
            guard.entries[i].subvolumeId      = { 0ULL };
            guard.entries[i].guaranteedBlocks = 0ULL;
            guard.entries[i].usedBlocks       = 0ULL;
            --guard.count;
            return ReservationStatus::Ok;
        }
    }
    return ReservationStatus::NotFound;
}

} // namespace ironduke::access
