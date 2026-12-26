#pragma once

#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/VolatileZeroiser.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Cryptographic hashing, Merkle verification, encryption, zeroing, parity, and scrubbing.
namespace ironduke::security {

/// @brief Byte size of the encoded `(subvolumeId, blockIdx, generation)` identity tuple.
inline constexpr size_t kBlockIdentityWireBytes = 24U;

/// @brief Context string separating Merkle block digests from raw hashes.
inline constexpr char kMerkleContext[] = "ironduke merkle block identity v1";

/// @brief Length of `kMerkleContext` excluding the trailing null terminator.
inline constexpr size_t kMerkleContextLen = sizeof(kMerkleContext) - 1U;

/// @brief Logical identity binding a block to one subvolume, address, and generation.
/// @satisfies REQ-ID-002-02
struct BlockIdentity {
    /// @brief Owning subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Logical `4096 B` block index inside the volume.
    uint64_t blockIdx { 0ULL };
    /// @brief Monotonic commit generation of the block.
    uint64_t generation { 0ULL };
};

static_assert(sizeof(BlockIdentity) == 24U, "BlockIdentity must equal 24 B");

/// @brief Parent-stored Merkle reference pairing expected identity with `BLAKE3` digest.
/// @satisfies REQ-ID-002-02
struct ParentPointer {
    /// @brief Expected owning subvolume, block index, and generation.
    BlockIdentity identity { };
    /// @brief Expected `256`-bit domain-separated `BLAKE3` digest.
    Digest256 expectedDigest { };
};

static_assert(sizeof(ParentPointer) == 56U, "ParentPointer must equal 56 B");

/// @brief Outcome codes returned by Merkle block verification.
/// @satisfies REQ-ID-002-02
enum class VerifyStatus : uint8_t {
    /// @brief Identity and `256`-bit `BLAKE3` digest matched.
    Ok = 0U,
    /// @brief Parent or actual block identity fell outside valid bounds.
    InvalidIdentity = 1U,
    /// @brief Actual identity differed from the parent-stored identity.
    IdentityMismatch = 2U,
    /// @brief Computed digest differed from the parent-stored digest.
    DigestMismatch = 3U,
};

/// @brief Compare two `32 B` digests in constant time without early exit.
/// @satisfies REQ-ID-002-02
/// @param lhs First `256`-bit digest.
/// @param rhs Second `256`-bit digest.
/// @return True when every byte matches identically.
[[nodiscard]] constexpr bool constantTimeDigestEqual(const Digest256& lhs, const Digest256& rhs) noexcept
{
    uint32_t diff = 0U;
    for (size_t i = 0U; i < kBlake3DigestBytes; ++i) {
        const uint32_t a = static_cast<uint32_t>(lhs.bytes[i]);
        const uint32_t b = static_cast<uint32_t>(rhs.bytes[i]);
        diff             = diff | (a ^ b);
    }
    return diff == 0U;
}

/// @brief Validate that a block identity stays within volume and generation bounds.
/// @satisfies REQ-ID-002-02
/// @param identity Candidate block identity tuple.
/// @return True when `blockIdx` fits volume limits and `generation` is positive.
[[nodiscard]] constexpr bool isValidBlockIdentity(const BlockIdentity& identity) noexcept
{
    return (identity.blockIdx < disk::kMaxVolumeBlocks) && (identity.generation >= 1ULL);
}

/// @brief Compute an identity-bound `256`-bit `BLAKE3` Merkle digest for one block.
/// @satisfies REQ-ID-002-02
/// @param block Source `4096 B` block buffer.
/// @param identity Logical block identity bound into the derived key.
/// @return Identity-bound `32 B` Merkle digest.
[[nodiscard]] constexpr Digest256 computeBlockMerkleDigest(
    const disk::BlockBuffer& block, const BlockIdentity& identity) noexcept
{
    uint8_t idWire[kBlockIdentityWireBytes] { };
    const uint64_t fields[3] = { identity.subvolumeId, identity.blockIdx, identity.generation };
    for (size_t f = 0U; f < 3U; ++f) {
        const disk::EncodedLe64 le = disk::encodeBlockIndexLe64({ fields[f] });
        for (size_t b = 0U; b < disk::kEncodedBlockIndexBytes; ++b) {
            idWire[(f * disk::kEncodedBlockIndexBytes) + b] = le.bytes[b];
        }
    }
    const Digest256 idKey = deriveKey(kMerkleContext, kMerkleContextLen, idWire, kBlockIdentityWireBytes);
    return keyedHash(idKey, block.bytes, static_cast<size_t>(disk::kBlockBytes));
}

/// @brief Validate parent identity match and digest equality in constant time.
/// @satisfies REQ-ID-002-02
/// @param parent Parent-stored identity and expected digest.
/// @param actualIdentity Observed identity for the candidate block.
/// @param actualDigest Computed Merkle digest for the candidate block.
/// @return `VerifyStatus::Ok` when valid identity and digest match exactly.
[[nodiscard]] constexpr VerifyStatus verifyIdentityAndDigest(
    const ParentPointer& parent, const BlockIdentity& actualIdentity, const Digest256& actualDigest) noexcept
{
    const bool digestOk = constantTimeDigestEqual(parent.expectedDigest, actualDigest);
    if (!isValidBlockIdentity(parent.identity) || !isValidBlockIdentity(actualIdentity)) {
        return VerifyStatus::InvalidIdentity;
    }
    const bool sameSub = parent.identity.subvolumeId == actualIdentity.subvolumeId;
    const bool sameBlk = parent.identity.blockIdx == actualIdentity.blockIdx;
    const bool sameGen = parent.identity.generation == actualIdentity.generation;
    if (!sameSub || !sameBlk || !sameGen) {
        return VerifyStatus::IdentityMismatch;
    }
    if (!digestOk) {
        return VerifyStatus::DigestMismatch;
    }
    return VerifyStatus::Ok;
}

/// @brief Verify one `4096 B` block against its parent pointer before exposing bytes.
/// @satisfies REQ-ID-002-02
/// @param sourceBlock Candidate `4096 B` metadata or data block.
/// @param parent Parent-stored Merkle identity and expected digest.
/// @param actualIdentity Observed block identity.
/// @param outVerifiedBlock Output buffer populated on success or scrubbed on failure.
/// @return Verification outcome code.
[[nodiscard]] inline VerifyStatus verifyBlock(const disk::BlockBuffer& sourceBlock, const ParentPointer& parent,
    const BlockIdentity& actualIdentity, disk::BlockBuffer& outVerifiedBlock) noexcept
{
    const Digest256 actualDigest = computeBlockMerkleDigest(sourceBlock, actualIdentity);
    const VerifyStatus status    = verifyIdentityAndDigest(parent, actualIdentity, actualDigest);
    if (status != VerifyStatus::Ok) {
        volatileZero(outVerifiedBlock.bytes, sizeof(outVerifiedBlock.bytes));
        return status;
    }
    for (size_t i = 0U; i < static_cast<size_t>(disk::kBlockBytes); ++i) {
        outVerifiedBlock.bytes[i] = sourceBlock.bytes[i];
    }
    return VerifyStatus::Ok;
}

} // namespace ironduke::security
