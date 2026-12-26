#pragma once

#include <stddef.h>
#include <stdint.h>

/// @brief Atomic disk geometry, sector transport, superblock ring, commits, and mount recovery.
namespace ironduke::disk {

/// @brief Fixed logical filesystem block size in bytes (`4 kB`).
inline constexpr uint64_t kBlockBytes = 4096ULL;

/// @brief Minimum supported volume size in `4096 B` blocks (`1 MB`).
inline constexpr uint64_t kMinVolumeBlocks = 256ULL;

/// @brief Maximum supported volume size in `4096 B` blocks (`256 TB`).
inline constexpr uint64_t kMaxVolumeBlocks = 68719476736ULL;

/// @brief Byte width of a little-endian `64`-bit encoded block index.
inline constexpr size_t kEncodedBlockIndexBytes = 8U;

/// @brief Byte mask isolating one octet during little-endian coding.
inline constexpr uint64_t kByteMask = 0xFFULL;

/// @brief Logical `64`-bit filesystem block index.
/// @satisfies REQ-ID-001-01
struct BlockIndex {
    /// @brief Zero-based logical block number on a volume.
    uint64_t value { 0ULL };
};

/// @brief Validated logical block capacity for one `Iron Duke` volume.
/// @satisfies REQ-ID-001-01
struct VolumeGeometry {
    /// @brief Total addressable `4096 B` logical blocks on the volume.
    uint64_t totalBlocks { 0ULL };
};

/// @brief Fixed `8 B` little-endian wire buffer for a `64`-bit block index.
/// @satisfies REQ-ID-001-01
struct EncodedLe64 {
    /// @brief Serialised little-endian bytes representing one unsigned `64`-bit integer.
    uint8_t bytes[kEncodedBlockIndexBytes] { };
};

static_assert(sizeof(EncodedLe64) == kEncodedBlockIndexBytes, "EncodedLe64 must equal 8 B");

/// @brief Return true when `totalBlocks` falls inside the `1 MB` to `256 TB` volume bounds.
/// @satisfies REQ-ID-001-01
/// @param totalBlocks Candidate count of `4096 B` blocks.
/// @return True when `totalBlocks` stays within inclusive minimum and maximum limits.
[[nodiscard]] constexpr bool isValidVolumeBlocks(uint64_t totalBlocks) noexcept
{
    return (totalBlocks >= kMinVolumeBlocks) && (totalBlocks <= kMaxVolumeBlocks);
}

/// @brief Return true when `index` addresses a block inside a valid `geometry`.
/// @satisfies REQ-ID-001-01
/// @param geometry Target volume capacity descriptor.
/// @param index Candidate logical block index.
/// @return True when volume bounds hold and `index` stays below `totalBlocks`.
[[nodiscard]] constexpr bool validateBlockIndex(const VolumeGeometry& geometry, BlockIndex index) noexcept
{
    if (!isValidVolumeBlocks(geometry.totalBlocks)) {
        return false;
    }
    return index.value < geometry.totalBlocks;
}

/// @brief Serialise a `64`-bit unsigned block index into little-endian bytes.
/// @satisfies REQ-ID-001-01
/// @param index Input logical block index.
/// @return Fixed `8 B` little-endian wire buffer.
[[nodiscard]] constexpr EncodedLe64 encodeBlockIndexLe64(BlockIndex index) noexcept
{
    EncodedLe64 out { };
    for (size_t i = 0U; i < kEncodedBlockIndexBytes; ++i) {
        const unsigned int shift = static_cast<unsigned int>(i * kEncodedBlockIndexBytes);
        out.bytes[i]             = static_cast<uint8_t>((index.value >> shift) & kByteMask);
    }
    return out;
}

/// @brief Deserialise a little-endian `8 B` buffer into a validated `BlockIndex`.
/// @satisfies REQ-ID-001-01
/// @param encoded Source little-endian byte buffer.
/// @param geometry Target volume capacity descriptor.
/// @param outIndex Destination block index updated on success.
/// @return True when the decoded index lies within `geometry`.
[[nodiscard]] constexpr bool decodeBlockIndexLe64(
    const EncodedLe64& encoded, const VolumeGeometry& geometry, BlockIndex& outIndex) noexcept
{
    uint64_t value = 0ULL;
    for (size_t i = 0U; i < kEncodedBlockIndexBytes; ++i) {
        const unsigned int shift = static_cast<unsigned int>(i * kEncodedBlockIndexBytes);
        value                    = value | (static_cast<uint64_t>(encoded.bytes[i]) << shift);
    }
    const BlockIndex candidate { value };
    if (!validateBlockIndex(geometry, candidate)) {
        return false;
    }
    outIndex = candidate;
    return true;
}

} // namespace ironduke::disk
