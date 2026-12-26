#pragma once

#include "ironduke/cow/ExtentAllocator.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Content-addressed deduplication, GGUF tensor alignment, immutable pins, and shared windows.
namespace ironduke::cas {

/// @brief Maximum simultaneously pinned tensor extents tracked per volume.
inline constexpr size_t kMaxPinnedExtents = 64U;

/// @brief Status codes returned by immutable extent pinning and write redirection.
/// @satisfies REQ-ID-006-04
enum class PinStatus : uint8_t {
    /// @brief Operation completed without error.
    Ok = 0U,
    /// @brief Subvolume identifier or extent bounds failed validation.
    InvalidExtent = 1U,
    /// @brief Pin tracking table reached `kMaxPinnedExtents`.
    TableFull = 2U,
    /// @brief Extent pin count reached `UINT32_MAX` and refused wraparound.
    PinOverflow = 3U,
    /// @brief Target extent held no active pin record to release.
    NotPinned = 4U,
    /// @brief In-place mutation was rejected because a live pin protects the extent.
    InPlaceDenied = 5U,
    /// @brief Allocator lacked free blocks for shadow copy-on-write redirection.
    OutOfSpace = 6U,
};

/// @brief Active pin record freezing one physical extent against in-place mutation.
/// @satisfies REQ-ID-006-04
struct ExtentPinRecord {
    /// @brief Owning non-zero subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Physical contiguous block extent frozen while `pinCount > 0`.
    cow::ExtentRange extent { };
    /// @brief Number of live mapped windows referencing this extent.
    uint32_t pinCount { 0U };
    /// @brief True while this slot holds an active pin record.
    bool active { false };
};

/// @brief Decision returned when resolving a concurrent write against a possibly pinned extent.
/// @satisfies REQ-ID-006-04
struct WriteRedirectResult {
    /// @brief Outcome status code.
    PinStatus status { PinStatus::InvalidExtent };
    /// @brief Target extent receiving the write (fresh shadow blocks when redirected).
    cow::ExtentRange targetExtent { };
    /// @brief True when a live pin forced redirection to new shadow blocks.
    bool redirectedToShadow { false };
};

/// @brief Fixed-capacity tracker recording immutable pins on mapped tensor extents.
/// @satisfies REQ-ID-006-04
struct ImmutableExtentPinTable {
    /// @brief Count of active pin entries currently tracked.
    size_t activeCount { 0U };
    /// @brief Fixed-capacity array of extent pin slots.
    ExtentPinRecord records[kMaxPinnedExtents] { };
};

/// @brief Test whether two half-open physical block extents overlap without overflow.
/// @satisfies REQ-ID-006-04
/// @param lhs First extent range.
/// @param rhs Second extent range.
/// @return True when both ranges are valid and share at least one logical block.
[[nodiscard]] constexpr bool extentsOverlap(const cow::ExtentRange& lhs, const cow::ExtentRange& rhs) noexcept
{
    if ((lhs.blockCount == 0ULL) || (rhs.blockCount == 0ULL)) {
        return false;
    }
    if ((lhs.startBlock > (UINT64_MAX - lhs.blockCount)) || (rhs.startBlock > (UINT64_MAX - rhs.blockCount))) {
        return false;
    }
    const uint64_t lhsEnd = lhs.startBlock + lhs.blockCount;
    const uint64_t rhsEnd = rhs.startBlock + rhs.blockCount;
    return (lhs.startBlock < rhsEnd) && (rhs.startBlock < lhsEnd);
}

/// @brief Check whether any active immutable pin overlaps `query` in `subvolumeId`.
/// @satisfies REQ-ID-006-04
/// @param table Pin table to inspect.
/// @param subvolumeId Target non-zero subvolume identifier.
/// @param query Candidate block extent to check for pin overlap.
/// @return True when at least one active pin protects overlapping blocks.
[[nodiscard]] constexpr bool isExtentPinned(
    const ImmutableExtentPinTable& table, uint64_t subvolumeId, const cow::ExtentRange& query) noexcept
{
    if (subvolumeId == 0ULL) {
        return false;
    }
    for (size_t i = 0U; i < kMaxPinnedExtents; ++i) {
        if (table.records[i].active && (table.records[i].pinCount > 0U)
            && (table.records[i].subvolumeId == subvolumeId)) {
            if (extentsOverlap(table.records[i].extent, query)) {
                return true;
            }
        }
    }
    return false;
}

/// @brief Increment or create an immutable pin record for one tensor extent.
/// @satisfies REQ-ID-006-04
/// @param table Pin table updated in place.
/// @param subvolumeId Owning non-zero subvolume identifier.
/// @param extent Valid physical extent to freeze against in-place mutation.
/// @return `PinStatus::Ok`, `InvalidExtent`, `PinOverflow`, or `TableFull`.
// clean-allow: CC-004
[[nodiscard]] constexpr PinStatus pinExtent(
    ImmutableExtentPinTable& table, uint64_t subvolumeId, const cow::ExtentRange& extent) noexcept
{
    if ((subvolumeId == 0ULL) || (extent.startBlock < cow::kFirstAllocatableBlock) || (extent.blockCount == 0ULL)) {
        return PinStatus::InvalidExtent;
    }
    if (extent.startBlock > (UINT64_MAX - extent.blockCount)) {
        return PinStatus::InvalidExtent;
    }
    size_t freeSlot = kMaxPinnedExtents;
    for (size_t i = 0U; i < kMaxPinnedExtents; ++i) {
        const bool match = table.records[i].active && (table.records[i].subvolumeId == subvolumeId)
            && (table.records[i].extent.startBlock == extent.startBlock)
            && (table.records[i].extent.blockCount == extent.blockCount);
        if (match) {
            if (table.records[i].pinCount == UINT32_MAX) {
                return PinStatus::PinOverflow;
            }
            ++table.records[i].pinCount;
            return PinStatus::Ok;
        }
        if (!table.records[i].active && (freeSlot == kMaxPinnedExtents)) {
            freeSlot = i;
        }
    }
    if (freeSlot == kMaxPinnedExtents) {
        return PinStatus::TableFull;
    }
    table.records[freeSlot].subvolumeId = subvolumeId;
    table.records[freeSlot].extent      = extent;
    table.records[freeSlot].pinCount    = 1U;
    table.records[freeSlot].active      = true;
    ++table.activeCount;
    return PinStatus::Ok;
}

/// @brief Decrement a live pin reference count and clear the slot at zero references.
/// @satisfies REQ-ID-006-04
/// @param table Pin table updated in place.
/// @param subvolumeId Owning non-zero subvolume identifier.
/// @param extent Exact pinned physical extent to release.
/// @return `PinStatus::Ok`, `InvalidExtent`, or `NotPinned`.
[[nodiscard]] constexpr PinStatus unpinExtent(
    ImmutableExtentPinTable& table, uint64_t subvolumeId, const cow::ExtentRange& extent) noexcept
{
    if ((subvolumeId == 0ULL) || (extent.blockCount == 0ULL)) {
        return PinStatus::InvalidExtent;
    }
    for (size_t i = 0U; i < kMaxPinnedExtents; ++i) {
        const bool match = table.records[i].active && (table.records[i].subvolumeId == subvolumeId)
            && (table.records[i].extent.startBlock == extent.startBlock)
            && (table.records[i].extent.blockCount == extent.blockCount);
        if (match) {
            if (table.records[i].pinCount > 1U) {
                --table.records[i].pinCount;
                return PinStatus::Ok;
            }
            table.records[i].subvolumeId = 0ULL;
            table.records[i].extent      = cow::ExtentRange { };
            table.records[i].pinCount    = 0U;
            table.records[i].active      = false;
            --table.activeCount;
            return PinStatus::Ok;
        }
    }
    return PinStatus::NotPinned;
}

/// @brief Reject direct in-place mutations targeting any pinned tensor extent.
/// @satisfies REQ-ID-006-04
/// @param table Pin table protecting active tensor mappings.
/// @param subvolumeId Owning non-zero subvolume identifier.
/// @param target Proposed in-place write range.
/// @return `PinStatus::Ok`, `InvalidExtent`, or `InPlaceDenied`.
[[nodiscard]] constexpr PinStatus guardInPlaceMutation(
    const ImmutableExtentPinTable& table, uint64_t subvolumeId, const cow::ExtentRange& target) noexcept
{
    if ((subvolumeId == 0ULL) || (target.startBlock < cow::kFirstAllocatableBlock) || (target.blockCount == 0ULL)) {
        return PinStatus::InvalidExtent;
    }
    if (isExtentPinned(table, subvolumeId, target)) {
        return PinStatus::InPlaceDenied;
    }
    return PinStatus::Ok;
}

/// @brief Redirect concurrent file writes to new shadow blocks when an extent holds a live pin.
/// @satisfies REQ-ID-006-04
/// @param table Pin table protecting live mapped tensor extents.
/// @param alloc Extent allocator supplying fresh shadow blocks on redirection.
/// @param subvolumeId Owning non-zero subvolume identifier.
/// @param currentExtent Existing extent targeted by the concurrent writer.
/// @param outResult Output target extent and shadow-redirection flag.
/// @return `PinStatus::Ok`, `InvalidExtent`, or `OutOfSpace`.
[[nodiscard]] constexpr PinStatus resolveConcurrentWrite(const ImmutableExtentPinTable& table,
    cow::ExtentAllocator& alloc, uint64_t subvolumeId, const cow::ExtentRange& currentExtent,
    WriteRedirectResult& outResult) noexcept
{
    outResult = WriteRedirectResult { };
    if ((subvolumeId == 0ULL) || (currentExtent.startBlock < cow::kFirstAllocatableBlock)
        || (currentExtent.blockCount == 0ULL)) {
        outResult.status = PinStatus::InvalidExtent;
        return outResult.status;
    }
    if (currentExtent.startBlock > (UINT64_MAX - currentExtent.blockCount)) {
        outResult.status = PinStatus::InvalidExtent;
        return outResult.status;
    }
    if (!isExtentPinned(table, subvolumeId, currentExtent)) {
        outResult.status             = PinStatus::Ok;
        outResult.targetExtent       = currentExtent;
        outResult.redirectedToShadow = false;
        return outResult.status;
    }
    cow::ExtentRange shadowRange { };
    if (cow::allocateExtent(alloc, currentExtent.blockCount, shadowRange) != cow::AllocStatus::Ok) {
        outResult.status = PinStatus::OutOfSpace;
        return outResult.status;
    }
    outResult.status             = PinStatus::Ok;
    outResult.targetExtent       = shadowRange;
    outResult.redirectedToShadow = true;
    return outResult.status;
}

} // namespace ironduke::cas
