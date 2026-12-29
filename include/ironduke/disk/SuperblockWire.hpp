#pragma once

#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Atomic disk geometry, sector transport, superblock ring, commits, and mount recovery.
namespace ironduke::disk {

/// @brief ASCII signature `"IRONDUKE"` stored in little-endian order.
inline constexpr uint64_t kSuperblockMagic = 0x454B55444E4F5249ULL;

/// @brief Normative Phase 001 superblock wire format version.
inline constexpr uint32_t kFormatVersion = 1U;

/// @brief Fixed byte size of the encoded superblock header prefix.
inline constexpr size_t kSuperblockHeaderBytes = 160U;

/// @brief Fixed byte size of the superblock integrity digest trailer.
inline constexpr size_t kSuperblockDigestBytes = 32U;

/// @brief Offset where the integrity digest begins inside a `4096 B` superblock.
inline constexpr size_t kSuperblockDigestOffset = static_cast<size_t>(kBlockBytes) - kSuperblockDigestBytes;

/// @brief Fixed byte size of zeroed reserved space inside one superblock.
inline constexpr size_t kSuperblockReservedBytes = kSuperblockDigestOffset - kSuperblockHeaderBytes;

/// @brief Bit-shift widths used when packing `32`-bit version and flags words.
inline constexpr unsigned int kUpperWordShift = 32U;

/// @brief Mask isolating the lower `32` bits of a packed header word.
inline constexpr uint64_t kLowerWordMask = 0xFFFFFFFFULL;

/// @brief Number of `64`-bit little-endian words inside `SuperblockHeader`.
inline constexpr size_t kSuperblockHeaderWords = 8U;

/// @brief Number of `64`-bit little-endian lanes inside the superblock integrity digest.
inline constexpr size_t kDigestLanes = 4U;

/// @brief Initialisation seeds for the four-lane `ARX` superblock integrity checksum.
inline constexpr uint64_t kDigestSeed0 = 0x9E3779B97F4A7C15ULL;

/// @brief Second initialisation seed for the four-lane `ARX` integrity checksum.
inline constexpr uint64_t kDigestSeed1 = 0xBF58476D1CE4E5B9ULL;

/// @brief Third initialisation seed for the four-lane `ARX` integrity checksum.
inline constexpr uint64_t kDigestSeed2 = 0x94D049BB133111EBULL;

/// @brief Fourth initialisation seed for the four-lane `ARX` integrity checksum.
inline constexpr uint64_t kDigestSeed3 = 0x517CC1B727220A95ULL;

/// @brief Odd mixing multiplier used inside the `ARX` checksum accumulator.
inline constexpr uint64_t kDigestMixPrime = 0xFF51AFD7ED558CCDULL;

/// @brief Bit rotation counts for the four-lane `ARX` integrity mixer.
inline constexpr unsigned int kDigestRotA = 13U;

/// @brief Secondary bit rotation count for the four-lane `ARX` mixer.
inline constexpr unsigned int kDigestRotB = 17U;

/// @brief Total width in bits of a `64`-bit digest lane.
inline constexpr unsigned int kLaneBits = 64U;

/// @brief Decoded `160 B` header fields stored at the start of every superblock.
/// @satisfies REQ-ID-001-04
struct SuperblockHeader {
    /// @brief Fixed `"IRONDUKE"` magic signature.
    uint64_t magic { kSuperblockMagic };
    /// @brief On-disk superblock wire format version.
    uint32_t formatVersion { kFormatVersion };
    /// @brief Reserved feature flags word (`0` for Phase 001 baseline).
    uint32_t flags { 0U };
    /// @brief Monotonic `64`-bit checkpoint commit generation.
    uint64_t generation { 0ULL };
    /// @brief Total addressable `4096 B` blocks on the volume.
    uint64_t totalBlocks { 0ULL };
    /// @brief Block pointer to the subvolume root `B+tree`.
    uint64_t subvolumeTreeRoot { 0ULL };
    /// @brief Block pointer to the extent allocation `B+tree`.
    uint64_t extentTreeRoot { 0ULL };
    /// @brief Block pointer to the content-addressed digest `B+tree`.
    uint64_t casTreeRoot { 0ULL };
    /// @brief Identifier of the active Boot Environment subvolume.
    uint64_t activeBootSubvolId { 0ULL };
    /// @brief Parent `256`-bit `BLAKE3` digest authenticating `subvolumeTreeRoot`.
    uint8_t subvolumeTreeRootDigest[kSuperblockDigestBytes] { };
    /// @brief Parent `256`-bit `BLAKE3` digest authenticating `extentTreeRoot`.
    uint8_t extentTreeRootDigest[kSuperblockDigestBytes] { };
    /// @brief Parent `256`-bit `BLAKE3` digest authenticating `casTreeRoot`.
    uint8_t casTreeRootDigest[kSuperblockDigestBytes] { };
};

static_assert(sizeof(SuperblockHeader) == kSuperblockHeaderBytes, "SuperblockHeader must equal 160 B");

/// @brief Fixed `4096 B` on-disk superblock layout with header, reserved pad, and digest.
/// @satisfies REQ-ID-001-04
struct Superblock {
    /// @brief Structured `160 B` superblock header fields.
    SuperblockHeader header { };
    /// @brief Zero-filled reserved bytes separating header and digest trailer.
    uint8_t reserved[kSuperblockReservedBytes] { };
    /// @brief Integrity digest protecting bytes `0` through `4063`.
    uint8_t digest[kSuperblockDigestBytes] { };
};

static_assert(sizeof(Superblock) == 4096U, "Superblock must equal 4096 B");

/// @brief Validate superblock signature, version, volume size, and root block bounds.
/// @satisfies REQ-ID-001-04
/// @param header Candidate superblock header to validate.
/// @return True when every field satisfies Phase 001 invariants.
[[nodiscard]] constexpr bool validateSuperblockFields(const SuperblockHeader& header) noexcept
{
    if ((header.magic != kSuperblockMagic) || (header.formatVersion != kFormatVersion)) {
        return false;
    }
    if ((header.generation == 0ULL) || !isValidVolumeBlocks(header.totalBlocks)) {
        return false;
    }
    const VolumeGeometry geom { header.totalBlocks };
    const uint64_t dataMin = 18ULL;
    const uint64_t dataMax = header.totalBlocks - 2ULL;
    const auto isValidRoot = [&](uint64_t root) noexcept {
        return (root == 0ULL) || (validateBlockIndex(geom, { root }) && (root >= dataMin) && (root < dataMax));
    };
    const bool subOk = isValidRoot(header.subvolumeTreeRoot);
    const bool extOk = isValidRoot(header.extentTreeRoot);
    const bool casOk = isValidRoot(header.casTreeRoot);
    return subOk && extOk && casOk;
}

/// @brief Serialise a validated `SuperblockHeader` into `160 B` little-endian wire format.
/// @satisfies REQ-ID-001-04
/// @param header Source superblock header fields.
/// @param outBytes Destination `160 B` buffer.
/// @return True when `header` passes validation and encodes cleanly.
[[nodiscard]] constexpr bool encodeSuperblockHeader(
    const SuperblockHeader& header, uint8_t (&outBytes)[kSuperblockHeaderBytes]) noexcept
{
    if (!validateSuperblockFields(header)) {
        return false;
    }
    const uint64_t packedVersionFlags
        = static_cast<uint64_t>(header.formatVersion) | (static_cast<uint64_t>(header.flags) << kUpperWordShift);
    const uint64_t words[kSuperblockHeaderWords] = {
        header.magic,
        packedVersionFlags,
        header.generation,
        header.totalBlocks,
        header.subvolumeTreeRoot,
        header.extentTreeRoot,
        header.casTreeRoot,
        header.activeBootSubvolId,
    };
    for (size_t b = 0U; b < kSuperblockDigestBytes; ++b) {
        outBytes[64U + b]  = header.subvolumeTreeRootDigest[b];
        outBytes[96U + b]  = header.extentTreeRootDigest[b];
        outBytes[128U + b] = header.casTreeRootDigest[b];
    }
    for (size_t w = 0U; w < kSuperblockHeaderWords; ++w) {
        const EncodedLe64 le = encodeBlockIndexLe64({ words[w] });
        for (size_t b = 0U; b < kEncodedBlockIndexBytes; ++b) {
            outBytes[(w * kEncodedBlockIndexBytes) + b] = le.bytes[b];
        }
    }
    return true;
}

/// @brief Deserialise and validate a `160 B` little-endian header buffer.
/// @satisfies REQ-ID-001-04
/// @param rawBytes Source `160 B` header bytes.
/// @param outHeader Destination header updated on success.
/// @return True when decoded fields satisfy all superblock invariants.
[[nodiscard]] constexpr bool decodeSuperblockHeader(
    const uint8_t (&rawBytes)[kSuperblockHeaderBytes], SuperblockHeader& outHeader) noexcept
{
    uint64_t words[kSuperblockHeaderWords] { };
    for (size_t w = 0U; w < kSuperblockHeaderWords; ++w) {
        uint64_t acc = 0ULL;
        for (size_t b = 0U; b < kEncodedBlockIndexBytes; ++b) {
            const unsigned int shift = static_cast<unsigned int>(b * kEncodedBlockIndexBytes);
            acc = acc | (static_cast<uint64_t>(rawBytes[(w * kEncodedBlockIndexBytes) + b]) << shift);
        }
        words[w] = acc;
    }
    const SuperblockHeader candidate {
        words[0],
        static_cast<uint32_t>(words[1] & kLowerWordMask),
        static_cast<uint32_t>((words[1] >> kUpperWordShift) & kLowerWordMask),
        words[2],
        words[3],
        words[4],
        words[5],
        words[6],
        words[7],
        { },
        { },
        { },
    };
    if (!validateSuperblockFields(candidate)) {
        return false;
    }
    outHeader = candidate;
    for (size_t b = 0U; b < kSuperblockDigestBytes; ++b) {
        outHeader.subvolumeTreeRootDigest[b] = rawBytes[64U + b];
        outHeader.extentTreeRootDigest[b]    = rawBytes[96U + b];
        outHeader.casTreeRootDigest[b]       = rawBytes[128U + b];
    }
    return true;
}

/// @brief Compute a deterministic `32 B` `ARX` checksum over the superblock body.
/// @satisfies REQ-ID-001-04
/// @param buffer Full `4096 B` block buffer holding header and reserved bytes.
/// @param outDigest Destination `32 B` digest buffer.
constexpr void computeSuperblockDigest(const BlockBuffer& buffer, uint8_t (&outDigest)[kSuperblockDigestBytes]) noexcept
{
    uint64_t lanes[kDigestLanes] = { kDigestSeed0, kDigestSeed1, kDigestSeed2, kDigestSeed3 };
    for (size_t i = 0U; i < kSuperblockDigestOffset; ++i) {
        const size_t idx  = i & 3U;
        const uint64_t x  = lanes[idx] ^ (static_cast<uint64_t>(buffer.bytes[i]) + (i * kDigestMixPrime));
        const uint64_t r1 = (x << kDigestRotA) | (x >> (kLaneBits - kDigestRotA));
        lanes[idx]        = (r1 * kDigestMixPrime) ^ lanes[(idx + 1U) & 3U];
    }
    const uint64_t finalSeeds[kDigestLanes] = { kDigestSeed0, kDigestSeed1, kDigestSeed2, kDigestSeed3 };
    for (size_t lane = 0U; lane < kDigestLanes; ++lane) {
        const unsigned int rot = kDigestRotB + static_cast<unsigned int>(lane * 7U);
        const uint64_t prev    = lanes[(lane + 3U) & 3U];
        const uint64_t next    = lanes[(lane + 1U) & 3U];
        const uint64_t mixed   = (lanes[lane] ^ next ^ finalSeeds[lane]) + (prev * kDigestMixPrime);
        const uint64_t spun    = (mixed << rot) | (mixed >> (kLaneBits - rot));
        lanes[lane]            = (spun * kDigestMixPrime) ^ (prev >> (lane + 1U));
    }
    for (size_t lane = 0U; lane < kDigestLanes; ++lane) {
        const uint64_t final = lanes[lane] ^ (lanes[(lane + 3U) & 3U] >> (lane + 1U)) ^ finalSeeds[lane];
        const EncodedLe64 le = encodeBlockIndexLe64({ final });
        for (size_t b = 0U; b < kEncodedBlockIndexBytes; ++b) {
            outDigest[(lane * kEncodedBlockIndexBytes) + b] = le.bytes[b];
        }
    }
}

/// @brief Encode a `SuperblockHeader` and integrity trailer into one fixed `4096 B` block.
/// @satisfies REQ-ID-001-04
/// @param header Source superblock header fields.
/// @param outBuffer Destination `4096 B` block buffer.
/// @return True when encoding and trailer sealing succeed.
[[nodiscard]] constexpr bool encodeSuperblock(const SuperblockHeader& header, BlockBuffer& outBuffer) noexcept
{
    uint8_t headerWire[kSuperblockHeaderBytes] { };
    if (!encodeSuperblockHeader(header, headerWire)) {
        return false;
    }
    for (size_t i = 0U; i < kSuperblockHeaderBytes; ++i) {
        outBuffer.bytes[i] = headerWire[i];
    }
    for (size_t i = kSuperblockHeaderBytes; i < kSuperblockDigestOffset; ++i) {
        outBuffer.bytes[i] = 0U;
    }
    uint8_t digest[kSuperblockDigestBytes] { };
    computeSuperblockDigest(outBuffer, digest);
    for (size_t i = 0U; i < kSuperblockDigestBytes; ++i) {
        outBuffer.bytes[kSuperblockDigestOffset + i] = digest[i];
    }
    return true;
}

/// @brief Decode and verify a fixed `4096 B` superblock block in constant time.
/// @satisfies REQ-ID-001-04
/// @param buffer Source `4096 B` block buffer.
/// @param outHeader Destination header updated when every check passes.
/// @return True when header fields, zeroed reserved pad, and digest match.
[[nodiscard]] constexpr bool decodeSuperblock(const BlockBuffer& buffer, SuperblockHeader& outHeader) noexcept
{
    uint8_t headerWire[kSuperblockHeaderBytes] { };
    for (size_t i = 0U; i < kSuperblockHeaderBytes; ++i) {
        headerWire[i] = buffer.bytes[i];
    }
    SuperblockHeader candidate { };
    if (!decodeSuperblockHeader(headerWire, candidate)) {
        return false;
    }
    uint32_t padOr = 0U;
    for (size_t i = kSuperblockHeaderBytes; i < kSuperblockDigestOffset; ++i) {
        padOr = padOr | static_cast<uint32_t>(buffer.bytes[i]);
    }
    uint8_t expected[kSuperblockDigestBytes] { };
    computeSuperblockDigest(buffer, expected);
    uint32_t diff = 0U;
    for (size_t i = 0U; i < kSuperblockDigestBytes; ++i) {
        const uint32_t actualByte   = static_cast<uint32_t>(buffer.bytes[kSuperblockDigestOffset + i]);
        const uint32_t expectedByte = static_cast<uint32_t>(expected[i]);
        diff                        = diff | (actualByte ^ expectedByte);
    }
    if ((padOr != 0U) || (diff != 0U)) {
        return false;
    }
    outHeader = candidate;
    return true;
}

} // namespace ironduke::disk
