#pragma once

#include "ironduke/boot/UefiBlockAdapter.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/VolatileZeroiser.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Read-only GPT discovery, UEFI block translation, boot fallback, verified loading, and handoff.
namespace ironduke::boot {

/// @brief Maximum `4096 B` blocks loaded for one pre-kernel boot artefact descriptor.
inline constexpr size_t kMaxBootArtefactBlocks = 32U;

/// @brief Boot artefact classes permitted during pre-kernel verified loading.
/// @satisfies REQ-ID-011-04
enum class BootArtefactKind : uint8_t {
    /// @brief `VictoriOS` microkernel executable image (`kernel.elf`).
    KernelElf = 1U,
    /// @brief `Iron Duke` `Ring-3` server executable image (`ironduke.elf`).
    IronDukeServerElf = 2U,
};

/// @brief Status codes returned by Merkle-verified boot artefact loading.
/// @satisfies REQ-ID-011-04
enum class BootLoadStatus : uint8_t {
    /// @brief Every block and the full artefact digest passed verification.
    Ok = 0U,
    /// @brief Artefact specification violated kind, length, or block bounds.
    InvalidSpec = 1U,
    /// @brief Underlying read-only `UEFI` block transfer failed.
    ReadFailed = 2U,
    /// @brief Per-block `BLAKE3` Merkle verification failed and output was scrubbed.
    MerkleMismatch = 3U,
    /// @brief Whole-image `BLAKE3` digest failed and output was scrubbed.
    ImageDigestMismatch = 4U,
    /// @brief Caller output buffer was smaller than `byteLength`.
    BufferTooSmall = 5U,
};

/// @brief Expected parent Merkle metadata binding one artefact block to its digest.
/// @satisfies REQ-ID-011-04
struct BootBlockExpectation {
    /// @brief Logical `4096 B` block index inside the boot partition.
    uint64_t fsBlockIdx { 0ULL };
    /// @brief Expected commit generation bound into the Merkle key.
    uint64_t generation { 0ULL };
    /// @brief Expected identity-bound `256`-bit `BLAKE3` Merkle digest.
    security::Digest256 expectedMerkleDigest { };
};

/// @brief Specification describing one boot artefact and its expected Merkle block list.
/// @satisfies REQ-ID-011-04
struct BootArtefactSpec {
    /// @brief Artefact class (`KernelElf` or `IronDukeServerElf`).
    BootArtefactKind kind { BootArtefactKind::KernelElf };
    /// @brief Owning boot environment subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Exact logical byte length of the executable image.
    uint64_t byteLength { 0ULL };
    /// @brief Count of `4096 B` blocks covering `byteLength`.
    uint32_t blockCount { 0U };
    /// @brief Ordered list of expected block Merkle digests.
    BootBlockExpectation blocks[kMaxBootArtefactBlocks] { };
    /// @brief Expected whole-artefact `256`-bit `BLAKE3` digest.
    security::Digest256 expectedImageDigest { };
};

/// @brief Outcome descriptor reporting verified bytes, blocks, and execution readiness.
/// @satisfies REQ-ID-011-04
struct LoadedArtefactSummary {
    /// @brief Terminal load verification status.
    BootLoadStatus status { BootLoadStatus::InvalidSpec };
    /// @brief Exact byte count placed inside the verified buffer (`0` on failure).
    size_t bytesLoaded { 0U };
    /// @brief Count of `4096 B` blocks that passed Merkle verification.
    uint32_t verifiedBlocks { 0U };
    /// @brief True only after every block and full image digest pass verification.
    bool executableReady { false };
};

/// @brief Validate artefact kind, subvolume, length, and block coverage invariants.
/// @satisfies REQ-ID-011-04
/// @param spec Candidate boot artefact specification.
/// @return True when block count covers `byteLength` inside bounded limits.
[[nodiscard]] constexpr bool isValidBootArtefactSpec(const BootArtefactSpec& spec) noexcept
{
    const uint32_t kVal = static_cast<uint32_t>(spec.kind);
    const bool kindOk   = (kVal == static_cast<uint32_t>(BootArtefactKind::KernelElf))
        || (kVal == static_cast<uint32_t>(BootArtefactKind::IronDukeServerElf));
    const bool countOk = (spec.blockCount >= 1U) && (spec.blockCount <= static_cast<uint32_t>(kMaxBootArtefactBlocks));
    if (!kindOk || !countOk || (spec.subvolumeId == 0ULL) || (spec.byteLength == 0ULL)) {
        return false;
    }
    const uint64_t blkSz  = static_cast<uint64_t>(disk::kBlockBytes);
    const uint64_t needed = (spec.byteLength + blkSz - 1ULL) / blkSz;
    return needed == static_cast<uint64_t>(spec.blockCount);
}

/// @brief Verify one loaded `4096 B` boot block against its expected Merkle identity and digest.
/// @satisfies REQ-ID-011-04
/// @param subvolumeId Owning boot environment subvolume identifier.
/// @param expected Expected block index, generation, and `BLAKE3` Merkle digest.
/// @param candidate Candidate `4096 B` block read from firmware media.
/// @param outVerified Verified output block scrubbed on failure.
/// @return True when identity and `256`-bit Merkle digest match identically.
[[nodiscard]] inline bool verifyBootBlockMerkle(uint64_t subvolumeId, const BootBlockExpectation& expected,
    const disk::BlockBuffer& candidate, disk::BlockBuffer& outVerified) noexcept
{
    const security::BlockIdentity id { subvolumeId, expected.fsBlockIdx, expected.generation };
    const security::ParentPointer ptr { id, expected.expectedMerkleDigest };
    return security::verifyBlock(candidate, ptr, id, outVerified) == security::VerifyStatus::Ok;
}

/// @brief Load and Merkle-verify a boot artefact, scrubbing output on any failure.
/// @satisfies REQ-ID-011-04
/// @tparam Reader Const read-only `UEFI` firmware block reader type.
/// @param reader Const read-only firmware reader instance.
/// @param media Partition-bounded firmware media descriptor.
/// @param spec Expected artefact blocks, Merkle digests, and whole-image digest.
/// @param outBuffer Destination buffer receiving verified executable bytes.
/// @param outCapacity Byte capacity of `outBuffer`.
/// @return `LoadedArtefactSummary` marking `executableReady` only on full verification.
// clean-allow: CC-002, CC-004
template <typename Reader>
[[nodiscard]] inline LoadedArtefactSummary loadVerifiedArtefact(const Reader& reader,
    const FirmwareMediaDescriptor& media, const BootArtefactSpec& spec, uint8_t* outBuffer, size_t outCapacity) noexcept
{
    LoadedArtefactSummary summary { };
    if (!isValidBootArtefactSpec(spec) || (outBuffer == nullptr)) {
        return summary;
    }
    if (static_cast<uint64_t>(outCapacity) < spec.byteLength) {
        summary.status = BootLoadStatus::BufferTooSmall;
        return summary;
    }
    const size_t totalBytes = static_cast<size_t>(spec.byteLength);
    size_t written          = 0U;
    for (uint32_t i = 0U; i < spec.blockCount; ++i) {
        disk::BlockBuffer raw { };
        if (readPartitionBlock(reader, media, spec.blocks[i].fsBlockIdx, raw) != UefiReadStatus::Ok) {
            security::volatileZero(outBuffer, outCapacity);
            summary.status = BootLoadStatus::ReadFailed;
            return summary;
        }
        disk::BlockBuffer verified { };
        if (!verifyBootBlockMerkle(spec.subvolumeId, spec.blocks[i], raw, verified)) {
            security::volatileZero(outBuffer, outCapacity);
            summary.status = BootLoadStatus::MerkleMismatch;
            return summary;
        }
        const size_t rem = totalBytes - written;
        const size_t chunk
            = (rem < static_cast<size_t>(disk::kBlockBytes)) ? rem : static_cast<size_t>(disk::kBlockBytes);
        for (size_t b = 0U; b < chunk; ++b) {
            outBuffer[written + b] = verified.bytes[b];
        }
        written += chunk;
        ++summary.verifiedBlocks;
    }
    const security::Digest256 actual = security::hashBytes(outBuffer, totalBytes);
    if (!security::constantTimeDigestEqual(actual, spec.expectedImageDigest)) {
        security::volatileZero(outBuffer, outCapacity);
        summary.status = BootLoadStatus::ImageDigestMismatch;
        return summary;
    }
    summary.status          = BootLoadStatus::Ok;
    summary.bytesLoaded     = totalBytes;
    summary.executableReady = true;
    return summary;
}

} // namespace ironduke::boot
