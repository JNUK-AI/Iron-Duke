#pragma once

#include "ironduke/posix/InodeRecord.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Capability badges, POSIX DAC, dual authority gate, advisory locks, quotas, and reservations.
namespace ironduke::access {

/// @brief Maximum active byte-range advisory lock intervals stored simultaneously.
inline constexpr size_t kMaxAdvisoryLocks = 64U;

/// @brief Advisory lock mode applied to a half-open byte range.
/// @satisfies REQ-ID-005-04
enum class LockKind : uint8_t {
    /// @brief Shared reader lock compatible with peer shared locks.
    Shared = 1U,
    /// @brief Exclusive writer lock conflicting with any overlapping peer lock.
    Exclusive = 2U,
    /// @brief Unlock operation splitting or removing caller-owned intervals.
    Unlock = 3U,
};

/// @brief Status codes returned by byte-range advisory lock operations.
/// @satisfies REQ-ID-005-04
enum class LockStatus : uint8_t {
    /// @brief Lock interval update succeeded cleanly.
    Ok = 0U,
    /// @brief Target scope carried zero identifiers or empty byte range.
    InvalidRange = 1U,
    /// @brief Overlapping peer lock prevented shared or exclusive acquisition.
    LockConflict = 2U,
    /// @brief Fixed lock table lacked slots for split intervals.
    TableFull = 3U,
};

/// @brief Half-open advisory byte-range lock `[startOffset, endOffset)`.
/// @satisfies REQ-ID-005-04
struct ByteRangeLock {
    /// @brief Owning subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Owning inode identifier inside the subvolume.
    posix::InodeId inodeId { };
    /// @brief Owning process identifier holding the lock.
    uint64_t ownerPid { 0ULL };
    /// @brief Inclusive start byte offset.
    uint64_t startOffset { 0ULL };
    /// @brief Exclusive end byte offset (`> startOffset`).
    uint64_t endOffset { 0ULL };
    /// @brief Shared or exclusive lock kind.
    LockKind kind { LockKind::Shared };
    /// @brief True while this lock interval remains active.
    bool active { false };
};

/// @brief Bounded advisory byte-range lock table supporting split, coalesce, and close cleanup.
/// @satisfies REQ-ID-005-04
struct AdvisoryLockTable {
    /// @brief Active and unused byte-range lock slots.
    ByteRangeLock locks[kMaxAdvisoryLocks] { };
    /// @brief Count of currently active lock intervals.
    size_t count { 0U };
};

/// @brief Test whether two half-open byte intervals overlap.
/// @satisfies REQ-ID-005-04
/// @param startA Inclusive start of first interval.
/// @param endA Exclusive end of first interval.
/// @param startB Inclusive start of second interval.
/// @param endB Exclusive end of second interval.
/// @return True when intervals share at least one byte.
[[nodiscard]] constexpr bool intervalsOverlap(uint64_t startA, uint64_t endA, uint64_t startB, uint64_t endB) noexcept
{
    return (startA < endB) && (startB < endA);
}

/// @brief Test whether two lock records share the same subvolume, inode, and owner process.
/// @satisfies REQ-ID-005-04
/// @param a First lock record.
/// @param b Second lock record.
/// @return True when subvolume, inode, and process identifiers all match.
[[nodiscard]] constexpr bool isSameOwnerTarget(const ByteRangeLock& a, const ByteRangeLock& b) noexcept
{
    return (a.subvolumeId == b.subvolumeId) && (a.inodeId.value == b.inodeId.value) && (a.ownerPid == b.ownerPid);
}

/// @brief Test whether any active peer lock conflicts with `req`.
/// @satisfies REQ-ID-005-04
/// @param table Advisory lock table to inspect.
/// @param req Candidate shared or exclusive lock request.
/// @return True when an overlapping peer lock blocks `req`.
[[nodiscard]] constexpr bool hasConflictingPeerLock(const AdvisoryLockTable& table, const ByteRangeLock& req) noexcept
{
    if (req.kind == LockKind::Unlock) {
        return false;
    }
    for (size_t i = 0U; i < kMaxAdvisoryLocks; ++i) {
        const ByteRangeLock& cur = table.locks[i];
        if (!cur.active || (cur.subvolumeId != req.subvolumeId) || (cur.inodeId.value != req.inodeId.value)) {
            continue;
        }
        if (cur.ownerPid == req.ownerPid) {
            continue;
        }
        const bool exclusiveConflict = (cur.kind == LockKind::Exclusive) || (req.kind == LockKind::Exclusive);
        if (exclusiveConflict && intervalsOverlap(cur.startOffset, cur.endOffset, req.startOffset, req.endOffset)) {
            return true;
        }
    }
    return false;
}

/// @brief Merge overlapping or adjacent intervals owned by the same process and kind.
/// @satisfies REQ-ID-005-04
/// @param scratch Staged lock interval buffer compacted in place.
/// @param count Current entry count updated with final merged count.
// clean-allow: CC-004
constexpr void coalesceScratchLocks(ByteRangeLock* scratch, size_t& count) noexcept
{
    bool merged = true;
    while (merged) {
        merged = false;
        for (size_t i = 0U; i < count; ++i) {
            if (!scratch[i].active) {
                continue;
            }
            for (size_t j = i + 1U; j < count; ++j) {
                const bool same = scratch[j].active && isSameOwnerTarget(scratch[i], scratch[j])
                    && (scratch[i].kind == scratch[j].kind);
                const bool touches = (scratch[i].startOffset <= scratch[j].endOffset)
                    && (scratch[j].startOffset <= scratch[i].endOffset);
                if (same && touches) {
                    scratch[i].startOffset = (scratch[i].startOffset < scratch[j].startOffset) ? scratch[i].startOffset
                                                                                               : scratch[j].startOffset;
                    scratch[i].endOffset
                        = (scratch[i].endOffset > scratch[j].endOffset) ? scratch[i].endOffset : scratch[j].endOffset;
                    scratch[j].active = false;
                    merged            = true;
                }
            }
        }
    }
    size_t write = 0U;
    for (size_t i = 0U; i < count; ++i) {
        if (scratch[i].active) {
            scratch[write] = scratch[i];
            ++write;
        }
    }
    count = write;
}

/// @brief Apply, split, coalesce, or unlock a byte-range lock atomically within fixed capacity.
/// @satisfies REQ-ID-005-04
/// @param table Advisory lock table updated only after capacity succeeds.
/// @param req Lock or unlock request descriptor.
/// @return `LockStatus::Ok`, `InvalidRange`, `LockConflict`, or `TableFull`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr LockStatus applyLock(AdvisoryLockTable& table, const ByteRangeLock& req) noexcept
{
    if ((req.subvolumeId == 0ULL) || (req.inodeId.value == 0ULL) || (req.ownerPid == 0ULL)
        || (req.startOffset >= req.endOffset)
        || ((req.kind != LockKind::Shared) && (req.kind != LockKind::Exclusive) && (req.kind != LockKind::Unlock))) {
        return LockStatus::InvalidRange;
    }
    if (hasConflictingPeerLock(table, req)) {
        return LockStatus::LockConflict;
    }
    constexpr size_t kScratchCap = (2U * kMaxAdvisoryLocks) + 2U;
    ByteRangeLock scratch[kScratchCap] { };
    size_t sCount = 0U;
    for (size_t i = 0U; i < kMaxAdvisoryLocks; ++i) {
        const ByteRangeLock& cur = table.locks[i];
        if (!cur.active) {
            continue;
        }
        const bool sameOwner = isSameOwnerTarget(cur, req);
        if (!sameOwner || !intervalsOverlap(cur.startOffset, cur.endOffset, req.startOffset, req.endOffset)) {
            if (sCount >= kScratchCap) {
                return LockStatus::TableFull;
            }
            scratch[sCount] = cur;
            ++sCount;
            continue;
        }
        if (cur.startOffset < req.startOffset) {
            if (sCount >= kScratchCap) {
                return LockStatus::TableFull;
            }
            scratch[sCount]           = cur;
            scratch[sCount].endOffset = req.startOffset;
            ++sCount;
        }
        if (cur.endOffset > req.endOffset) {
            if (sCount >= kScratchCap) {
                return LockStatus::TableFull;
            }
            scratch[sCount]             = cur;
            scratch[sCount].startOffset = req.endOffset;
            ++sCount;
        }
    }
    if (req.kind != LockKind::Unlock) {
        if (sCount >= kScratchCap) {
            return LockStatus::TableFull;
        }
        scratch[sCount]        = req;
        scratch[sCount].active = true;
        ++sCount;
    }
    coalesceScratchLocks(scratch, sCount);
    if (sCount > kMaxAdvisoryLocks) {
        return LockStatus::TableFull;
    }
    for (size_t i = 0U; i < kMaxAdvisoryLocks; ++i) {
        if (i < sCount) {
            table.locks[i] = scratch[i];
        } else {
            table.locks[i].active = false;
        }
    }
    table.count = sCount;
    return LockStatus::Ok;
}

/// @brief Release all advisory locks owned by `ownerPid` upon descriptor closure.
/// @satisfies REQ-ID-005-04
/// @param table Advisory lock table updated in place.
/// @param subvolumeId Target subvolume filter (`0` clears locks across all subvolumes).
/// @param inodeId Target inode filter (`0` clears locks across all inodes).
/// @param ownerPid Closing process identifier.
/// @return Count of lock intervals released.
[[nodiscard]] constexpr size_t releaseProcessLocks(
    AdvisoryLockTable& table, uint64_t subvolumeId, posix::InodeId inodeId, uint64_t ownerPid) noexcept
{
    size_t released = 0U;
    for (size_t i = 0U; i < kMaxAdvisoryLocks; ++i) {
        if (!table.locks[i].active || (table.locks[i].ownerPid != ownerPid)) {
            continue;
        }
        const bool subMatch = (subvolumeId == 0ULL) || (table.locks[i].subvolumeId == subvolumeId);
        const bool inoMatch = (inodeId.value == 0ULL) || (table.locks[i].inodeId.value == inodeId.value);
        if (subMatch && inoMatch) {
            table.locks[i].active = false;
            --table.count;
            ++released;
        }
    }
    return released;
}

} // namespace ironduke::access
