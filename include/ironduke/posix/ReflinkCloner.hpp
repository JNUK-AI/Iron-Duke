#pragma once

#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/InodeRecord.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief POSIX.1-2024 inodes, B+tree directories, sparse files, streams, paths, portals, and reflinks.
namespace ironduke::posix {

/// @brief Status codes returned by zero-copy file reflink cloning operations.
/// @satisfies REQ-ID-004-08
enum class ReflinkStatus : uint8_t {
    /// @brief Reflink cloned file metadata and shared extent references with zero block copies.
    Ok = 0U,
    /// @brief Source or destination inode parameters failed validation.
    InvalidArgs = 1U,
    /// @brief Source or destination inode was not a regular file.
    NotRegularFile = 2U,
    /// @brief Shared extent reference increment failed or overflowed.
    ExtentError = 3U,
};

/// @brief Outcome descriptor reporting shared extent count and zero copied data blocks.
/// @satisfies REQ-ID-004-08
struct ReflinkResult {
    /// @brief Terminal status code of the clone operation.
    ReflinkStatus status { ReflinkStatus::InvalidArgs };
    /// @brief Number of external extents shared using reference-count increments.
    uint64_t sharedExtentsLinked { 0ULL };
    /// @brief Physical data blocks copied (always zero for reflink clones).
    uint64_t blocksCopied { 0ULL };
};

/// @brief Validate source and destination inodes before executing a reflink clone.
/// @satisfies REQ-ID-004-08
/// @param srcInode Source regular file inode.
/// @param dstInode Destination regular file inode inside the same or another subvolume.
/// @return `ReflinkStatus::Ok`, `InvalidArgs`, or `NotRegularFile`.
[[nodiscard]] constexpr ReflinkStatus validateReflinkSource(
    const InodeRecord& srcInode, const InodeRecord& dstInode) noexcept
{
    if ((srcInode.kind != PosixNodeKind::Regular) || (dstInode.kind != PosixNodeKind::Regular)) {
        return ReflinkStatus::NotRegularFile;
    }
    if ((srcInode.id.value == 0ULL) || (dstInode.id.value == 0ULL)) {
        return ReflinkStatus::InvalidArgs;
    }
    return ReflinkStatus::Ok;
}

/// @brief Roll back previously incremented extent references when a later increment fails.
/// @satisfies REQ-ID-004-08
/// @param alloc Extent allocator tracking shared reference counts.
/// @param map Extent map containing previously incremented entries.
/// @param count Number of active entries already incremented.
/// @param generation Retirement generation passed to `releaseExtent`.
constexpr void rollbackClonedRefs(
    cow::ExtentAllocator& alloc, const FileExtentMap& map, size_t count, uint64_t generation) noexcept
{
    size_t seen = 0U;
    for (size_t i = 0U; (i < kMaxFileExtents) && (seen < count); ++i) {
        if (map.extents[i].active) {
            if (cow::releaseExtent(alloc, map.extents[i].physical, generation) != cow::AllocStatus::Ok) {
                break;
            }
            ++seen;
        }
    }
}

/// @brief Clone a regular file within or across subvolumes by sharing extent references.
/// @satisfies REQ-ID-004-08
/// @param alloc Backing extent allocator managing shared reference counts.
/// @param srcInode Source regular inode.
/// @param srcMap Source extent map updated to mark cloned extents shared.
/// @param dstInode Destination regular inode updated with cloned length and inline bytes.
/// @param dstMap Destination extent map receiving shared extent references.
/// @return `ReflinkResult` verifying zero copied physical data blocks.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr ReflinkResult cloneFileExtents(cow::ExtentAllocator& alloc, const InodeRecord& srcInode,
    FileExtentMap& srcMap, InodeRecord& dstInode, FileExtentMap& dstMap) noexcept
{
    const ReflinkStatus valid = validateReflinkSource(srcInode, dstInode);
    if (valid != ReflinkStatus::Ok) {
        return { valid, 0ULL, 0ULL };
    }
    if ((&srcMap == &dstMap)
        || ((srcInode.id.value == dstInode.id.value) && (srcInode.subvolumeId == dstInode.subvolumeId))) {
        return { ReflinkStatus::Ok, 0ULL, 0ULL };
    }
    const uint64_t cGen      = alloc.committedGeneration;
    const uint64_t rbGen     = (cGen < UINT64_MAX) ? (cGen + 1ULL) : UINT64_MAX;
    const bool hadDstExtents = !dstMap.isInline && (dstMap.extentCount > 0U);
    FileExtentMap oldDst     = hadDstExtents ? dstMap : FileExtentMap { };
    if (srcMap.isInline) {
        const size_t inlineLen = static_cast<size_t>(srcInode.inlineLength);
        if (storeInlinePayload(dstInode, dstMap, srcMap.inlineData, inlineLen) != ExtentMapStatus::Ok) {
            return { ReflinkStatus::InvalidArgs, 0ULL, 0ULL };
        }
        if (hadDstExtents) {
            rollbackClonedRefs(alloc, oldDst, oldDst.extentCount, rbGen);
        }
        return { ReflinkStatus::Ok, 0ULL, 0ULL };
    }
    size_t incremented = 0U;
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        if (!srcMap.extents[i].active) {
            continue;
        }
        if (cow::incrementExtentRef(alloc, srcMap.extents[i].physical) != cow::AllocStatus::Ok) {
            rollbackClonedRefs(alloc, srcMap, incremented, rbGen);
            return { ReflinkStatus::ExtentError, 0ULL, 0ULL };
        }
        ++incremented;
    }
    if (hadDstExtents) {
        rollbackClonedRefs(alloc, oldDst, oldDst.extentCount, rbGen);
    }
    dstMap.isInline    = false;
    dstMap.byteLength  = srcMap.byteLength;
    dstMap.extentCount = srcMap.extentCount;
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        dstMap.extents[i] = srcMap.extents[i];
        if (srcMap.extents[i].active) {
            srcMap.extents[i].shared = true;
            dstMap.extents[i].shared = true;
        }
    }
    dstInode.byteLength    = srcInode.byteLength;
    dstInode.hasInlineData = false;
    dstInode.inlineLength  = 0U;
    return { ReflinkStatus::Ok, static_cast<uint64_t>(incremented), 0ULL };
}

} // namespace ironduke::posix
