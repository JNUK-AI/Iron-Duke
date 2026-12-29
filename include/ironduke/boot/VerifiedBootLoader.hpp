#pragma once

#include "ironduke/boot/UefiBlockAdapter.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/disk/CheckedArithmetic.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/disk/SuperblockRing.hpp"
#include "ironduke/disk/SuperblockWire.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/VolatileZeroiser.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Read-only GPT discovery, UEFI block translation, boot fallback, verified loading, and handoff.
namespace ironduke::boot {

/// @brief Maximum `4096 B` blocks loaded for one pre-kernel boot artefact descriptor (`1 MB`).
inline constexpr size_t kMaxBootArtefactBlocks = 256U;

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
    const uint64_t blkSz = static_cast<uint64_t>(disk::kBlockBytes);
    uint64_t needed      = 0ULL;
    if (!disk::checkedCeilDiv(spec.byteLength, blkSz, needed)) {
        return false;
    }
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

/// @brief Locate the highest valid superblock in the ring and verify its subvolume `B+tree` root.
/// @satisfies REQ-ID-011-04
/// @tparam Reader Const read-only `UEFI` firmware block reader type.
/// @param reader Const read-only firmware reader instance.
/// @param media Partition-bounded firmware media descriptor.
/// @param outHeader Output winning `SuperblockHeader` on success.
/// @param outTreeRoot Output verified `ShadowTreeRoot` descriptor on success.
/// @return `BootLoadStatus::Ok`, `ReadFailed`, or `MerkleMismatch`.
template <typename Reader>
// clean-allow: CC-001, CC-004
[[nodiscard]] inline BootLoadStatus resolveBootSuperblockAndRoot(const Reader& reader,
    const FirmwareMediaDescriptor& media, disk::SuperblockHeader& outHeader, cow::ShadowTreeRoot& outTreeRoot) noexcept
{
    outHeader   = disk::SuperblockHeader { };
    outTreeRoot = cow::ShadowTreeRoot { };
    if (validateUefiPartitionMedia(media) != UefiReadStatus::Ok) {
        return BootLoadStatus::ReadFailed;
    }
    const uint64_t lbasPerBlock = (media.mediaBlockBytes == static_cast<uint32_t>(kUefiSector512Bytes)) ? 8ULL : 1ULL;
    uint64_t spanLbas           = 0ULL;
    if (!disk::checkedInclusiveSpan(media.partitionFirstLba, media.partitionLastLba, spanLbas)) {
        return BootLoadStatus::ReadFailed;
    }
    const uint64_t totalBlocks = spanLbas / lbasPerBlock;
    disk::SuperblockRingSlots slots { };
    if (!disk::computeRingSlots(disk::VolumeGeometry { totalBlocks }, slots)) {
        return BootLoadStatus::ReadFailed;
    }
    bool foundAny = false;
    disk::SuperblockHeader best { };
    for (uint32_t s = 0U; s < disk::kRingSlotCount; ++s) {
        disk::BlockBuffer sbBuf { };
        if (readPartitionBlock(reader, media, slots.slots[s], sbBuf) != UefiReadStatus::Ok) {
            continue;
        }
        disk::SuperblockHeader cand { };
        if (disk::decodeSuperblock(sbBuf, cand) && (cand.totalBlocks == totalBlocks)
            && (!foundAny || (cand.generation > best.generation))) {
            best     = cand;
            foundAny = true;
        }
    }
    if (!foundAny) {
        return BootLoadStatus::MerkleMismatch;
    }
    if (best.subvolumeTreeRoot != 0ULL) {
        security::Digest256 expectedRootDigest { };
        uint32_t digestOr = 0U;
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            expectedRootDigest.bytes[b] = best.subvolumeTreeRootDigest[b];
            digestOr |= static_cast<uint32_t>(expectedRootDigest.bytes[b]);
        }
        if (digestOr == 0U) {
            return BootLoadStatus::MerkleMismatch;
        }
        disk::BlockBuffer rootBuf { };
        if (readPartitionBlock(reader, media, best.subvolumeTreeRoot, rootBuf) != UefiReadStatus::Ok) {
            return BootLoadStatus::ReadFailed;
        }
        cow::BTreeNode rootNode { };
        if (!cow::decodeNode(rootBuf, rootNode)) {
            return BootLoadStatus::MerkleMismatch;
        }
        if ((rootNode.header.nodeBlockIdx != best.subvolumeTreeRoot) || (rootNode.header.generation > best.generation)
            || !security::constantTimeDigestEqual(rootNode.nodeDigest, expectedRootDigest)) {
            return BootLoadStatus::MerkleMismatch;
        }
        outTreeRoot.subvolumeId = rootNode.header.subvolumeId;
        outTreeRoot.blockIdx    = best.subvolumeTreeRoot;
        outTreeRoot.generation  = rootNode.header.generation;
        outTreeRoot.level       = rootNode.header.level;
        outTreeRoot.rootDigest  = rootNode.nodeDigest;
    }
    outHeader = best;
    return BootLoadStatus::Ok;
}

/// @brief Load and verify a boot artefact across a two-member degraded `RAID-1` mirror.
/// @satisfies REQ-ID-011-04
/// @tparam Reader Const read-only `UEFI` firmware block reader type.
/// @param readers Two const firmware reader pointers (`nullptr` denotes offline member).
/// @param media Shared partition-bounded firmware media descriptor.
/// @param spec Expected artefact blocks, Merkle digests, and whole-image digest.
/// @param outBuffer Destination buffer receiving verified executable bytes.
/// @param outCapacity Byte capacity of `outBuffer`.
/// @return `LoadedArtefactSummary` marking `executableReady` only on full verification.
template <typename Reader>
// clean-allow: CC-001, CC-002, CC-004
[[nodiscard]] inline LoadedArtefactSummary loadVerifiedArtefactDegradedRaid1(const Reader* const (&readers)[2],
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
        bool blockOk = false;
        disk::BlockBuffer verified { };
        for (size_t m = 0U; (m < 2U) && !blockOk; ++m) {
            disk::BlockBuffer raw { };
            if ((readers[m] != nullptr) && readers[m]->isPresent()
                && (readPartitionBlock(*readers[m], media, spec.blocks[i].fsBlockIdx, raw) == UefiReadStatus::Ok)
                && verifyBootBlockMerkle(spec.subvolumeId, spec.blocks[i], raw, verified)) {
                blockOk = true;
            }
        }
        if (!blockOk) {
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
