#pragma once

#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/disk/DiskGeometry.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Content-addressed deduplication, GGUF tensor alignment, immutable pins, and shared windows.
namespace ironduke::cas {

/// @brief Mandatory byte alignment for `GGUF` and model tensor payload extents.
inline constexpr size_t kTensorAlignBytes = 4096U;

/// @brief Maximum tensor slices planned in one bounded alignment pass.
inline constexpr size_t kMaxAlignedTensors = 32U;

/// @brief Fixed byte width of the `GGUF` header prefix (`magic`, `version`, counts).
inline constexpr size_t kGgufHeaderPrefixBytes = 24U;

/// @brief Maximum accepted `GGUF` metadata key-value entry count inside a header prefix.
inline constexpr uint64_t kMaxGgufMetadataKvCount = 65536ULL;

/// @brief Little-endian magic tag identifying a `GGUF` model container (`"GGUF"`).
inline constexpr uint32_t kGgufMagicLe = 0x46554747U;

/// @brief Status codes returned by `GGUF` header checks and tensor alignment planning.
/// @satisfies REQ-ID-006-03
enum class AlignStatus : uint8_t {
    /// @brief Tensor layout aligned cleanly onto `4096 B` block boundaries.
    Ok = 0U,
    /// @brief `GGUF` magic, version, header length, or pointer failed validation.
    InvalidHeader = 1U,
    /// @brief Requested tensor slice carried a zero byte length.
    EmptyTensor = 2U,
    /// @brief Offset alignment or file length calculation overflowed `uint64_t`.
    Overflow = 3U,
    /// @brief Requested tensor count exceeded `kMaxAlignedTensors`.
    TooManyTensors = 4U,
    /// @brief Extent allocator lacked free blocks for the aligned plan.
    OutOfSpace = 5U,
};

/// @brief Input specification describing one model tensor slice to align on disk.
/// @satisfies REQ-ID-006-03
struct TensorSliceSpec {
    /// @brief Caller-assigned stable tensor identifier.
    uint64_t tensorId { 0ULL };
    /// @brief Optional raw unaligned byte offset hint inside the source file.
    uint64_t rawOffsetHint { 0ULL };
    /// @brief Unpadded byte length of the tensor payload.
    uint64_t byteLength { 0ULL };
};

/// @brief Block-aligned placement descriptor produced for one tensor slice.
/// @satisfies REQ-ID-006-03
struct AlignedTensorPlacement {
    /// @brief Tensor identifier copied from the input slice specification.
    uint64_t tensorId { 0ULL };
    /// @brief Resulting file offset rounded up to a `4096 B` boundary.
    uint64_t alignedFileOffset { 0ULL };
    /// @brief Original unpadded tensor payload length in bytes.
    uint64_t byteLength { 0ULL };
    /// @brief Padding bytes inserted between the prior cursor and `alignedFileOffset`.
    uint64_t leadingPadBytes { 0ULL };
    /// @brief Allocated contiguous physical extent backing the aligned tensor.
    cow::ExtentRange physicalExtent { };
};

/// @brief Complete bounded alignment plan covering one `GGUF` model container.
/// @satisfies REQ-ID-006-03
struct AlignedExtentPlan {
    /// @brief Unaligned `GGUF` metadata header byte size.
    uint64_t headerBytes { 0ULL };
    /// @brief First `4096 B`-aligned byte offset where tensor payloads begin.
    uint64_t dataSectionOffset { 0ULL };
    /// @brief Total aligned file byte length across all placed tensors.
    uint64_t totalFileBytes { 0ULL };
    /// @brief Number of valid entries populated inside `placements`.
    size_t tensorCount { 0U };
    /// @brief Fixed-capacity array of aligned tensor placement descriptors.
    AlignedTensorPlacement placements[kMaxAlignedTensors] { };
};

/// @brief Fixed `24 B` wire buffer holding the leading `GGUF` container header fields.
/// @satisfies REQ-ID-006-03
struct GgufHeaderPrefixWire {
    /// @brief Raw little-endian header prefix bytes.
    uint8_t bytes[kGgufHeaderPrefixBytes] { };
};

static_assert(sizeof(GgufHeaderPrefixWire) == 24U, "GgufHeaderPrefixWire must equal 24 B");

/// @brief Round a byte offset upward to the next `4096 B` block boundary without overflow.
/// @satisfies REQ-ID-006-03
/// @param byteOffset Arbitrary byte offset to align.
/// @param outAligned Destination `4096 B`-aligned offset.
/// @return True when rounding completed without `uint64_t` overflow.
[[nodiscard]] constexpr bool alignUpToBlockBoundary(uint64_t byteOffset, uint64_t& outAligned) noexcept
{
    const uint64_t mask = static_cast<uint64_t>(kTensorAlignBytes - 1U);
    if (byteOffset > (UINT64_MAX - mask)) {
        return false;
    }
    outAligned = (byteOffset + mask) & (~mask);
    return true;
}

/// @brief Validate the `24 B` `GGUF` prefix magic, format version, tensor count, and metadata count.
/// @satisfies REQ-ID-006-03
/// @param wire Fixed `24 B` header prefix bytes.
/// @param outTensorCount Destination decoded tensor count when valid.
/// @param outMetadataKvCount Optional destination receiving decoded metadata key-value count.
/// @return `AlignStatus::Ok`, `InvalidHeader`, or `TooManyTensors`.
[[nodiscard]] constexpr AlignStatus validateGgufPrefix(
    const GgufHeaderPrefixWire& wire, uint64_t& outTensorCount, uint64_t* outMetadataKvCount = nullptr) noexcept
{
    outTensorCount = 0ULL;
    if (outMetadataKvCount != nullptr) {
        *outMetadataKvCount = 0ULL;
    }
    auto readLe32 = [&](size_t off) constexpr noexcept -> uint32_t {
        uint32_t value = 0U;
        for (size_t b = 0U; b < 4U; ++b) {
            value = value | (static_cast<uint32_t>(wire.bytes[off + b]) << (b * 8U));
        }
        return value;
    };
    auto readLe64 = [&](size_t off) constexpr noexcept -> uint64_t {
        uint64_t value = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            value = value | (static_cast<uint64_t>(wire.bytes[off + b]) << (b * 8U));
        }
        return value;
    };
    const uint32_t magic           = readLe32(0U);
    const uint32_t version         = readLe32(4U);
    const uint64_t tensorCount     = readLe64(8U);
    const uint64_t metadataKvCount = readLe64(16U);
    if ((magic != kGgufMagicLe) || ((version != 2U) && (version != 3U))
        || (metadataKvCount > kMaxGgufMetadataKvCount)) {
        return AlignStatus::InvalidHeader;
    }
    if (tensorCount > static_cast<uint64_t>(kMaxAlignedTensors)) {
        return AlignStatus::TooManyTensors;
    }
    outTensorCount = tensorCount;
    if (outMetadataKvCount != nullptr) {
        *outMetadataKvCount = metadataKvCount;
    }
    return AlignStatus::Ok;
}

/// @brief Place one tensor payload onto a `4096 B`-aligned offset and allocate its extent.
/// @satisfies REQ-ID-006-03
/// @param cursorOffset Current end-of-file byte cursor before placing this tensor.
/// @param spec Input tensor identifier, offset hint, and byte length.
/// @param alloc Extent allocator supplying contiguous physical blocks.
/// @param outPlacement Output placement record populated on success.
/// @return `AlignStatus::Ok`, `EmptyTensor`, `Overflow`, or `OutOfSpace`.
[[nodiscard]] constexpr AlignStatus planAlignedTensor(uint64_t cursorOffset, const TensorSliceSpec& spec,
    cow::ExtentAllocator& alloc, AlignedTensorPlacement& outPlacement) noexcept
{
    outPlacement = AlignedTensorPlacement { };
    if (spec.byteLength == 0ULL) {
        return AlignStatus::EmptyTensor;
    }
    const uint64_t baseOffset = (spec.rawOffsetHint > cursorOffset) ? spec.rawOffsetHint : cursorOffset;
    uint64_t alignedOffset    = 0ULL;
    if (!alignUpToBlockBoundary(baseOffset, alignedOffset)) {
        return AlignStatus::Overflow;
    }
    uint64_t paddedBytes = 0ULL;
    if (!alignUpToBlockBoundary(spec.byteLength, paddedBytes)) {
        return AlignStatus::Overflow;
    }
    if (alignedOffset > (UINT64_MAX - paddedBytes)) {
        return AlignStatus::Overflow;
    }
    const uint64_t blocks = paddedBytes / static_cast<uint64_t>(kTensorAlignBytes);
    cow::ExtentRange range { };
    if (cow::allocateExtent(alloc, blocks, range) != cow::AllocStatus::Ok) {
        return AlignStatus::OutOfSpace;
    }
    outPlacement.tensorId          = spec.tensorId;
    outPlacement.alignedFileOffset = alignedOffset;
    outPlacement.byteLength        = spec.byteLength;
    outPlacement.leadingPadBytes   = alignedOffset - cursorOffset;
    outPlacement.physicalExtent    = range;
    return AlignStatus::Ok;
}

/// @brief Pre-validate offsets, overflow bounds, and total block demand for a tensor plan.
/// @satisfies REQ-ID-006-03
/// @param dataStart Aligned byte offset where tensor payloads begin.
/// @param specs Array of tensor slice specifications.
/// @param specCount Number of tensor specifications inside `specs`.
/// @param outTotalBlocks Output total `4096 B` blocks needed for all slices.
/// @return `AlignStatus::Ok`, `EmptyTensor`, or `Overflow`.
[[nodiscard]] constexpr AlignStatus prevalidateTensorPlan(
    uint64_t dataStart, const TensorSliceSpec* specs, size_t specCount, uint64_t& outTotalBlocks) noexcept
{
    uint64_t simCursor = dataStart;
    outTotalBlocks     = 0ULL;
    for (size_t i = 0U; i < specCount; ++i) {
        if (specs[i].byteLength == 0ULL) {
            return AlignStatus::EmptyTensor;
        }
        const uint64_t base  = (specs[i].rawOffsetHint > simCursor) ? specs[i].rawOffsetHint : simCursor;
        uint64_t alignedOff  = 0ULL;
        uint64_t paddedBytes = 0ULL;
        if (!alignUpToBlockBoundary(base, alignedOff) || !alignUpToBlockBoundary(specs[i].byteLength, paddedBytes)
            || (alignedOff > (UINT64_MAX - paddedBytes))) {
            return AlignStatus::Overflow;
        }
        const uint64_t blocks = paddedBytes / static_cast<uint64_t>(kTensorAlignBytes);
        if (blocks > (UINT64_MAX - outTotalBlocks)) {
            return AlignStatus::Overflow;
        }
        outTotalBlocks += blocks;
        simCursor = alignedOff + paddedBytes;
    }
    return AlignStatus::Ok;
}

/// @brief Pre-validate and plan contiguous `4096 B`-aligned extents for a `GGUF` tensor set.
/// @satisfies REQ-ID-006-03
/// @param headerBytes Unaligned `GGUF` metadata header byte size.
/// @param specs Array of tensor slice specifications.
/// @param specCount Number of tensor specifications inside `specs`.
/// @param alloc Extent allocator providing physical blocks atomically.
/// @param outPlan Output complete alignment plan populated on success.
/// @return `AlignStatus::Ok` or fail-closed status leaving `alloc` unmodified.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr AlignStatus planGgufTensorLayout(uint64_t headerBytes, const TensorSliceSpec* specs,
    size_t specCount, cow::ExtentAllocator& alloc, AlignedExtentPlan& outPlan) noexcept
{
    outPlan = AlignedExtentPlan { };
    if ((headerBytes == 0ULL) || ((specCount > 0U) && (specs == nullptr))) {
        return AlignStatus::InvalidHeader;
    }
    if (specCount > kMaxAlignedTensors) {
        return AlignStatus::TooManyTensors;
    }
    uint64_t dataStart = 0ULL;
    if (!alignUpToBlockBoundary(headerBytes, dataStart)) {
        return AlignStatus::Overflow;
    }
    uint64_t totalBlocks  = 0ULL;
    const AlignStatus pre = prevalidateTensorPlan(dataStart, specs, specCount, totalBlocks);
    if (pre != AlignStatus::Ok) {
        return pre;
    }
    if (totalBlocks > cow::freeBlockCount(alloc)) {
        return AlignStatus::OutOfSpace;
    }
    outPlan.headerBytes       = headerBytes;
    outPlan.dataSectionOffset = dataStart;
    uint64_t cursor           = dataStart;
    size_t placedCount        = 0U;
    AlignStatus failRc        = AlignStatus::Ok;
    for (size_t i = 0U; i < specCount; ++i) {
        const AlignStatus rc = planAlignedTensor(cursor, specs[i], alloc, outPlan.placements[i]);
        if (rc != AlignStatus::Ok) {
            failRc = rc;
            break;
        }
        ++placedCount;
        cursor = outPlan.placements[i].alignedFileOffset
            + (outPlan.placements[i].physicalExtent.blockCount * static_cast<uint64_t>(kTensorAlignBytes));
    }
    if (failRc != AlignStatus::Ok) {
        while (placedCount > 0U) {
            --placedCount;
            const cow::ExtentRange ext = outPlan.placements[placedCount].physicalExtent;
            const bool isTail          = ((ext.startBlock + ext.blockCount) == alloc.nextFreeBlock);
            for (size_t e = 0U; e < alloc.entryCount; ++e) {
                if (!alloc.entries[e].active || (alloc.entries[e].range.startBlock != ext.startBlock)
                    || (alloc.entries[e].range.blockCount != ext.blockCount) || (alloc.entries[e].refCount != 1ULL)) {
                    continue;
                }
                if (isTail) {
                    alloc.entries[e]    = cow::ExtentRefEntry { };
                    alloc.nextFreeBlock = ext.startBlock;
                } else {
                    alloc.entries[e].active           = false;
                    alloc.entries[e].quarantined      = false;
                    alloc.entries[e].refCount         = 0ULL;
                    alloc.entries[e].retireGeneration = 0ULL;
                }
                break;
            }
            while ((alloc.entryCount > 0U) && !alloc.entries[alloc.entryCount - 1U].active
                && !alloc.entries[alloc.entryCount - 1U].quarantined
                && (alloc.entries[alloc.entryCount - 1U].range.blockCount == 0ULL)) {
                --alloc.entryCount;
            }
        }
        outPlan = AlignedExtentPlan { };
        return failRc;
    }
    outPlan.totalFileBytes = cursor;
    outPlan.tensorCount    = specCount;
    return AlignStatus::Ok;
}

} // namespace ironduke::cas
