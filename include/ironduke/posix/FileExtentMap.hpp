#pragma once

#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/disk/CheckedArithmetic.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/posix/InodeRecord.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief POSIX.1-2024 inodes, B+tree directories, sparse files, streams, paths, portals, and reflinks.
namespace ironduke::posix {

/// @brief Maximum inline payload bytes held directly inside an inode (`256 B`).
inline constexpr size_t kMaxInlineBytes = 256U;

/// @brief Maximum external extent entries mapped inside one file extent table.
inline constexpr size_t kMaxFileExtents = 64U;

/// @brief Status codes returned by inline and sparse file extent map operations.
/// @satisfies REQ-ID-004-03
enum class ExtentMapStatus : uint8_t {
    /// @brief Operation completed cleanly.
    Ok = 0U,
    /// @brief Arguments violated inline size, block count, or alignment limits.
    InvalidArgs = 1U,
    /// @brief Extent table reached `kMaxFileExtents`.
    MapFull = 2U,
    /// @brief Requested read span extended outside file bounds.
    OutOfBounds = 3U,
    /// @brief Requested read hit an external block requiring pool-backed I/O.
    ExternalBlockRequired = 4U,
};

/// @brief Single mapping from a logical `4096 B` block offset to a physical extent.
/// @satisfies REQ-ID-004-03
struct FileExtentEntry {
    /// @brief Starting logical `4096 B` block index inside the file.
    uint64_t logicalBlockOffset { 0ULL };
    /// @brief Physical contiguous block extent owned or shared in the pool.
    cow::ExtentRange physical { };
    /// @brief True when shared across snapshots or reflink clones.
    bool shared { false };
    /// @brief True while this extent slot remains active.
    bool active { false };
};

/// @brief File extent table holding either `<= 256 B` inline bytes or block extents.
/// @satisfies REQ-ID-004-03
struct FileExtentMap {
    /// @brief True while payload bytes stay inline inside `inlineData`.
    bool isInline { true };
    /// @brief Logical file length in bytes.
    uint64_t byteLength { 0ULL };
    /// @brief Inline payload storage for tiny files up to `256 B`.
    uint8_t inlineData[kMaxInlineBytes] { };
    /// @brief Count of currently active external extents.
    size_t extentCount { 0U };
    /// @brief Fixed table of mapped external extents.
    FileExtentEntry extents[kMaxFileExtents] { };
};

/// @brief Lookup result resolving one logical `4096 B` file block index.
/// @satisfies REQ-ID-004-03
struct BlockLookupResult {
    /// @brief True when the logical block maps to an unallocated sparse hole.
    bool isHole { true };
    /// @brief True when the file stores bytes inline instead of external blocks.
    bool isInline { false };
    /// @brief Physical `4096 B` block index when allocated externally.
    uint64_t physicalBlock { 0ULL };
    /// @brief True when the resolved extent is shared across clones.
    bool shared { false };
};

/// @brief Store a payload up to `256 B` inline inside both inode and extent map.
/// @satisfies REQ-ID-004-03
/// @param inode Inode record updated with inline metadata and bytes.
/// @param map Extent map switched to inline mode.
/// @param data Source byte pointer (nullable only when `len == 0`).
/// @param len Payload length in bytes (`<= 256 B`).
/// @return `ExtentMapStatus::Ok` or `InvalidArgs`.
[[nodiscard]] constexpr ExtentMapStatus storeInlinePayload(
    InodeRecord& inode, FileExtentMap& map, const uint8_t* data, size_t len) noexcept
{
    if ((len > kMaxInlineBytes) || ((len > 0U) && (data == nullptr))) {
        return ExtentMapStatus::InvalidArgs;
    }
    map.isInline        = true;
    map.byteLength      = static_cast<uint64_t>(len);
    map.extentCount     = 0U;
    inode.hasInlineData = true;
    inode.inlineLength  = static_cast<uint16_t>(len);
    inode.byteLength    = static_cast<uint64_t>(len);
    for (size_t i = 0U; i < kMaxInlineBytes; ++i) {
        const uint8_t val    = (i < len) ? data[i] : static_cast<uint8_t>(0U);
        map.inlineData[i]    = val;
        inode.inlineBytes[i] = val;
    }
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        map.extents[i].active = false;
    }
    return ExtentMapStatus::Ok;
}

/// @brief Copy inline payload bytes into a zero-padded `4096 B` block buffer for promotion.
/// @satisfies REQ-ID-004-03
/// @param map Source inline extent map.
/// @param outBlock Destination `4096 B` block buffer.
constexpr void promoteInlineToBlock(const FileExtentMap& map, disk::BlockBuffer& outBlock) noexcept
{
    for (size_t i = 0U; i < static_cast<size_t>(disk::kBlockBytes); ++i) {
        const bool within = map.isInline && (i < kMaxInlineBytes) && (static_cast<uint64_t>(i) < map.byteLength);
        outBlock.bytes[i] = within ? map.inlineData[i] : static_cast<uint8_t>(0U);
    }
}

/// @brief Bind or split an external physical extent covering `logicalBlockOffset`.
/// @satisfies REQ-ID-004-03
/// @param map Extent map updated in place.
/// @param logicalBlockOffset Starting logical `4096 B` block index.
/// @param physical Contiguous physical block range (`blockCount >= 1`).
/// @param shared True when the extent is shared across clones.
/// @return `ExtentMapStatus::Ok`, `InvalidArgs`, or `MapFull`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr ExtentMapStatus bindBlockExtent(
    FileExtentMap& map, uint64_t logicalBlockOffset, const cow::ExtentRange& physical, bool shared) noexcept
{
    if ((physical.blockCount == 0ULL) || (logicalBlockOffset > (UINT64_MAX - physical.blockCount))
        || (physical.startBlock > (UINT64_MAX - physical.blockCount)) || (physical.startBlock > disk::kMaxVolumeBlocks)
        || (physical.blockCount > (disk::kMaxVolumeBlocks - physical.startBlock))) {
        return ExtentMapStatus::InvalidArgs;
    }
    const uint64_t newStart = logicalBlockOffset;
    const uint64_t newEnd   = logicalBlockOffset + physical.blockCount;
    size_t adds             = 0U;
    size_t removes          = 0U;
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        const FileExtentEntry& cur = map.extents[i];
        if (!cur.active) {
            continue;
        }
        const uint64_t eStart = cur.logicalBlockOffset;
        const uint64_t eEnd   = eStart + cur.physical.blockCount;
        if ((eEnd <= newStart) || (eStart >= newEnd)) {
            continue;
        }
        if ((eStart >= newStart) && (eEnd <= newEnd)) {
            ++removes;
        } else if ((eStart < newStart) && (eEnd > newEnd)) {
            ++adds;
        } else {
            // Prefix or suffix trim reuses the existing slot.
        }
    }
    if ((map.extentCount + adds + 1U) > (kMaxFileExtents + removes)) {
        return ExtentMapStatus::MapFull;
    }
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        FileExtentEntry& cur = map.extents[i];
        if (!cur.active) {
            continue;
        }
        const uint64_t eStart = cur.logicalBlockOffset;
        const uint64_t eEnd   = eStart + cur.physical.blockCount;
        if ((eEnd <= newStart) || (eStart >= newEnd)) {
            continue;
        }
        if ((eStart >= newStart) && (eEnd <= newEnd)) {
            cur.active = false;
            --map.extentCount;
        } else if ((eStart < newStart) && (eEnd > newEnd)) {
            size_t tailSlot = 0U;
            while (map.extents[tailSlot].active) {
                ++tailSlot;
            }
            const uint64_t tailOffset = newEnd - eStart;
            map.extents[tailSlot]     = FileExtentEntry {
                newEnd,
                { cur.physical.startBlock + tailOffset, eEnd - newEnd },
                cur.shared,
                true,
            };
            ++map.extentCount;
            cur.physical.blockCount = newStart - eStart;
        } else if (eStart < newStart) {
            cur.physical.blockCount = newStart - eStart;
        } else {
            const uint64_t cut      = newEnd - eStart;
            cur.logicalBlockOffset  = newEnd;
            cur.physical.startBlock = cur.physical.startBlock + cut;
            cur.physical.blockCount = cur.physical.blockCount - cut;
        }
    }
    size_t freeSlot = kMaxFileExtents;
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        if (!map.extents[i].active) {
            freeSlot = i;
            break;
        }
    }
    if (freeSlot == kMaxFileExtents) {
        return ExtentMapStatus::MapFull;
    }
    map.extents[freeSlot] = FileExtentEntry { logicalBlockOffset, physical, shared, true };
    map.isInline          = false;
    ++map.extentCount;
    return ExtentMapStatus::Ok;
}

/// @brief Resolve one logical `4096 B` block index to either a physical block or sparse hole.
/// @satisfies REQ-ID-004-03
/// @param map Extent map to inspect.
/// @param logicalBlock Logical `4096 B` file block index.
/// @return `BlockLookupResult` marking inline, mapped block, or sparse hole.
[[nodiscard]] constexpr BlockLookupResult lookupLogicalBlock(const FileExtentMap& map, uint64_t logicalBlock) noexcept
{
    BlockLookupResult res { };
    if (map.isInline) {
        res.isHole   = (logicalBlock != 0ULL);
        res.isInline = (logicalBlock == 0ULL);
        return res;
    }
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        if (!map.extents[i].active) {
            continue;
        }
        const uint64_t start = map.extents[i].logicalBlockOffset;
        const uint64_t end   = start + map.extents[i].physical.blockCount;
        if ((logicalBlock >= start) && (logicalBlock < end)) {
            res.isHole        = false;
            res.physicalBlock = map.extents[i].physical.startBlock + (logicalBlock - start);
            res.shared        = map.extents[i].shared;
            return res;
        }
    }
    res.isHole = true;
    return res;
}

/// @brief Read inline bytes or zero-fill sparse holes while rejecting external blocks.
/// @satisfies REQ-ID-004-03
/// @param map Source extent map.
/// @param offset Starting byte offset inside the file.
/// @param outBuf Destination byte buffer.
/// @param len Requested read length in bytes.
/// @return `Ok`, `InvalidArgs`, `OutOfBounds`, or `ExternalBlockRequired`.
// clean-allow: CC-004
[[nodiscard]] constexpr ExtentMapStatus readInlineOrExtent(
    const FileExtentMap& map, uint64_t offset, uint8_t* outBuf, size_t len) noexcept
{
    if ((len > 0U) && (outBuf == nullptr)) {
        return ExtentMapStatus::InvalidArgs;
    }
    if (!disk::isValidRange(offset, static_cast<uint64_t>(len), map.byteLength)) {
        return ExtentMapStatus::OutOfBounds;
    }
    const uint64_t blkBytes = static_cast<uint64_t>(disk::kBlockBytes);
    size_t done             = 0U;
    while (done < len) {
        const uint64_t pos = offset + static_cast<uint64_t>(done);
        if (map.isInline) {
            const size_t avail = (pos < kMaxInlineBytes) ? static_cast<size_t>(kMaxInlineBytes - pos) : 0U;
            const size_t step  = (avail == 0U) ? (len - done) : (((len - done) < avail) ? (len - done) : avail);
            for (size_t k = 0U; k < step; ++k) {
                outBuf[done + k] = ((pos + k) < kMaxInlineBytes) ? map.inlineData[pos + k] : static_cast<uint8_t>(0U);
            }
            done += step;
            continue;
        }
        const uint64_t blkOff = pos % blkBytes;
        const size_t blkRem   = static_cast<size_t>(blkBytes - blkOff);
        const size_t step     = ((len - done) < blkRem) ? (len - done) : blkRem;
        if (!lookupLogicalBlock(map, pos / blkBytes).isHole) {
            for (size_t z = 0U; z < len; ++z) {
                outBuf[z] = 0U;
            }
            return ExtentMapStatus::ExternalBlockRequired;
        }
        for (size_t k = 0U; k < step; ++k) {
            outBuf[done + k] = 0U;
        }
        done += step;
    }
    return ExtentMapStatus::Ok;
}

/// @brief Adjust logical file length and drop or trim external extents past the new end.
/// @satisfies REQ-ID-004-03
/// @param map Extent map updated in place.
/// @param newByteLength New logical file size in bytes.
constexpr void truncateExtentMap(FileExtentMap& map, uint64_t newByteLength) noexcept
{
    const uint64_t oldLen = map.byteLength;
    map.byteLength        = newByteLength;
    if (map.isInline) {
        if (newByteLength > kMaxInlineBytes) {
            if (oldLen == 0ULL) {
                map.isInline = false;
                return;
            }
            map.byteLength = oldLen;
            return;
        }
        const uint64_t zeroFrom = (newByteLength < oldLen) ? newByteLength : oldLen;
        for (size_t i = 0U; i < kMaxInlineBytes; ++i) {
            if (static_cast<uint64_t>(i) >= zeroFrom) {
                map.inlineData[i] = 0U;
            }
        }
        return;
    }
    const uint64_t blkBytes = static_cast<uint64_t>(disk::kBlockBytes);
    uint64_t keepBlks       = 0ULL;
    if (!disk::checkedCeilDiv(newByteLength, blkBytes, keepBlks)) {
        return;
    }
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        if (!map.extents[i].active) {
            continue;
        }
        const uint64_t start = map.extents[i].logicalBlockOffset;
        const uint64_t end   = start + map.extents[i].physical.blockCount;
        if (start >= keepBlks) {
            map.extents[i].active = false;
            --map.extentCount;
        } else if (end > keepBlks) {
            map.extents[i].physical.blockCount = keepBlks - start;
        } else {
            // Extent stays completely inside the truncated file length.
        }
    }
}

} // namespace ironduke::posix
