#pragma once

#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/raid/RaidProfilePolicy.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Multi-device pool topology, redundancy policy, mirror routing, `RAID-Z`, quorum, and resilvering.
namespace ironduke::raid {

/// @brief Maximum member drives supported by one `VDEV` storage pool.
inline constexpr size_t kMaxPoolDevices = 16U;

/// @brief Byte width of one `128`-bit `UUID` identifier.
inline constexpr size_t kUuidBytes = 16U;

/// @brief Fixed wire size in bytes of one `VdevUuidLabel` structure.
inline constexpr size_t kVdevUuidLabelBytes = 96U;

/// @brief Byte width of the `VDEV` label header covered by the `BLAKE3` digest.
inline constexpr size_t kVdevLabelHeaderBytes = 64U;

/// @brief Little-endian magic signature `"EKUDVEDV"` identifying `VDEV` labels.
inline constexpr uint64_t kVdevLabelMagic = 0x5644455644554B45ULL;

/// @brief Fixed `16 B` `UUID` identifying a pool or one member drive.
/// @satisfies REQ-ID-012-01
struct Uuid128 {
    /// @brief Raw `16 B` identifier octets.
    uint8_t bytes[kUuidBytes] { };
};

static_assert(sizeof(Uuid128) == 16U, "Uuid128 must equal 16 B");

/// @brief Fixed `96 B` per-device label enabling order-independent pool assembly.
/// @satisfies REQ-ID-012-01
struct VdevUuidLabel {
    /// @brief Fixed signature marking a valid `VDEV` label record.
    uint64_t magic { kVdevLabelMagic };
    /// @brief Shared `UUID` binding all member drives to one pool.
    Uuid128 poolUuid { };
    /// @brief Unique `UUID` identifying this specific member drive.
    Uuid128 memberUuid { };
    /// @brief Monotonic generation shared across coherent member labels.
    uint64_t labelGeneration { 0ULL };
    /// @brief Usable `4096 B` block capacity on this member drive.
    uint64_t memberBlocks { 0ULL };
    /// @brief Canonical zero-based slot assigned to this drive in the pool.
    uint8_t memberSlot { 0U };
    /// @brief Expected total member count (`1..16`).
    uint8_t expectedMembers { 0U };
    /// @brief Pool metadata redundancy profile.
    RaidProfile metadataProfile { RaidProfile::Single };
    /// @brief Pool data redundancy profile.
    RaidProfile dataProfile { RaidProfile::Single };
    /// @brief Zero-filled reserved alignment bytes.
    uint8_t reserved[4] { };
    /// @brief `256`-bit `BLAKE3` digest protecting bytes `0` through `63`.
    security::Digest256 labelDigest { };
};

static_assert(sizeof(VdevUuidLabel) == 96U, "VdevUuidLabel must equal 96 B");

/// @brief Outcome codes emitted by order-independent `VDEV` pool assembly.
/// @satisfies REQ-ID-012-01
enum class TopologyStatus : uint8_t {
    /// @brief All discovered member labels bound cleanly into canonical slots.
    Ok = 0U,
    /// @brief Null pointer or out-of-range device count supplied.
    InvalidInput = 1U,
    /// @brief Label failed field, magic, zero-padding, or `BLAKE3` digest checks.
    CorruptLabel = 2U,
    /// @brief Discovered drive belonged to a different pool `UUID`.
    PoolUuidMismatch = 3U,
    /// @brief Two drives advertised the same member `UUID`.
    DuplicateMemberUuid = 4U,
    /// @brief Duplicate canonical slot or mismatched label generation detected.
    DuplicateOrStaleSlot = 5U,
    /// @brief Member labels disagreed on member count or redundancy policy.
    PolicyMismatch = 6U,
};

/// @brief Assembled canonical view mapping physical ports to logical pool slots.
/// @satisfies REQ-ID-012-01
struct PoolTopology {
    /// @brief Shared `UUID` of the assembled storage pool.
    Uuid128 poolUuid { };
    /// @brief Verified label generation across all bound members.
    uint64_t activeGeneration { 0ULL };
    /// @brief Minimum `4096 B` block capacity across all bound members.
    uint64_t usableMemberBlocks { 0ULL };
    /// @brief Expected total member count (`1..16`).
    uint8_t expectedMembers { 0U };
    /// @brief Count of member drives bound during discovery.
    uint8_t boundMembers { 0U };
    /// @brief Count of valid older-generation drives excluded from active assembly.
    uint8_t staleMembers { 0U };
    /// @brief Shared split metadata and data redundancy policy.
    PoolRedundancyPolicy policy { };
    /// @brief Flags marking which canonical slots bound a verified drive.
    bool slotPresent[kMaxPoolDevices] { };
    /// @brief Map from canonical slot index to discovered port index.
    uint8_t slotToPortIndex[kMaxPoolDevices] { };
    /// @brief Bound member `UUID` stored for each canonical slot.
    Uuid128 slotMemberUuids[kMaxPoolDevices] { };
};

/// @brief Compare two `128`-bit `UUID` values in constant time.
/// @satisfies REQ-ID-012-01
/// @param lhs First `UUID`.
/// @param rhs Second `UUID`.
/// @return True when all `16` bytes match.
[[nodiscard]] constexpr bool uuidEqual(const Uuid128& lhs, const Uuid128& rhs) noexcept
{
    uint32_t diff = 0U;
    for (size_t i = 0U; i < kUuidBytes; ++i) {
        diff = diff | (static_cast<uint32_t>(lhs.bytes[i]) ^ static_cast<uint32_t>(rhs.bytes[i]));
    }
    return diff == 0U;
}

/// @brief Return true when every octet of `id` equals zero.
/// @satisfies REQ-ID-012-01
/// @param id Candidate `UUID`.
/// @return True for the all-zero `UUID`.
[[nodiscard]] constexpr bool isZeroUuid(const Uuid128& id) noexcept
{
    uint32_t acc = 0U;
    for (size_t i = 0U; i < kUuidBytes; ++i) {
        acc = acc | static_cast<uint32_t>(id.bytes[i]);
    }
    return acc == 0U;
}

/// @brief Validate structural bounds, non-zero `UUID` fields, and policy compatibility.
/// @satisfies REQ-ID-012-01
/// @param label Candidate `VDEV` label record.
/// @return True when every label field satisfies pool invariants.
[[nodiscard]] constexpr bool validateVdevLabelFields(const VdevUuidLabel& label) noexcept
{
    if ((label.magic != kVdevLabelMagic) || (label.labelGeneration == 0ULL)) {
        return false;
    }
    if (isZeroUuid(label.poolUuid) || isZeroUuid(label.memberUuid) || uuidEqual(label.poolUuid, label.memberUuid)) {
        return false;
    }
    if (!disk::isValidVolumeBlocks(label.memberBlocks)) {
        return false;
    }
    if ((label.expectedMembers == 0U) || (label.expectedMembers > kMaxPoolDevices)) {
        return false;
    }
    if (label.memberSlot >= label.expectedMembers) {
        return false;
    }
    return validatePolicy(PoolRedundancyPolicy { label.metadataProfile, label.dataProfile }, label.expectedMembers);
}

/// @brief Serialise a validated `VdevUuidLabel` with its `BLAKE3` digest into one `4096 B` block.
/// @satisfies REQ-ID-012-01
/// @param label Source label fields (digest recomputed on write).
/// @param outBlock Destination `4096 B` block buffer.
/// @return True when `label` passes validation and encodes cleanly.
[[nodiscard]] constexpr bool encodeVdevLabel(const VdevUuidLabel& label, disk::BlockBuffer& outBlock) noexcept
{
    if (!validateVdevLabelFields(label)) {
        return false;
    }
    const disk::EncodedLe64 magicLe = disk::encodeBlockIndexLe64({ label.magic });
    const disk::EncodedLe64 genLe   = disk::encodeBlockIndexLe64({ label.labelGeneration });
    const disk::EncodedLe64 blkLe   = disk::encodeBlockIndexLe64({ label.memberBlocks });
    for (size_t i = 0U; i < 8U; ++i) {
        outBlock.bytes[i]       = magicLe.bytes[i];
        outBlock.bytes[40U + i] = genLe.bytes[i];
        outBlock.bytes[48U + i] = blkLe.bytes[i];
    }
    for (size_t i = 0U; i < kUuidBytes; ++i) {
        outBlock.bytes[8U + i]  = label.poolUuid.bytes[i];
        outBlock.bytes[24U + i] = label.memberUuid.bytes[i];
    }
    outBlock.bytes[56] = label.memberSlot;
    outBlock.bytes[57] = label.expectedMembers;
    outBlock.bytes[58] = static_cast<uint8_t>(label.metadataProfile);
    outBlock.bytes[59] = static_cast<uint8_t>(label.dataProfile);
    for (size_t i = 60U; i < kVdevLabelHeaderBytes; ++i) {
        outBlock.bytes[i] = 0U;
    }
    const security::Digest256 dig = security::hashBytes(outBlock.bytes, kVdevLabelHeaderBytes);
    for (size_t i = 0U; i < security::kBlake3DigestBytes; ++i) {
        outBlock.bytes[kVdevLabelHeaderBytes + i] = dig.bytes[i];
    }
    for (size_t i = kVdevUuidLabelBytes; i < static_cast<size_t>(disk::kBlockBytes); ++i) {
        outBlock.bytes[i] = 0U;
    }
    return true;
}

/// @brief Decode and digest-verify one `VdevUuidLabel` from a `4096 B` label block.
/// @satisfies REQ-ID-012-01
/// @param block Source `4096 B` label block.
/// @param outLabel Destination label record updated only on full pass.
/// @return True when padding, fields, and `BLAKE3` digest match.
[[nodiscard]] constexpr bool decodeVdevLabel(const disk::BlockBuffer& block, VdevUuidLabel& outLabel) noexcept
{
    uint32_t tailOr = 0U;
    for (size_t i = 60U; i < kVdevLabelHeaderBytes; ++i) {
        tailOr = tailOr | static_cast<uint32_t>(block.bytes[i]);
    }
    for (size_t i = kVdevUuidLabelBytes; i < static_cast<size_t>(disk::kBlockBytes); ++i) {
        tailOr = tailOr | static_cast<uint32_t>(block.bytes[i]);
    }
    VdevUuidLabel candidate { };
    uint64_t words[3] { };
    const size_t offsets[3] = { 0U, 40U, 48U };
    for (size_t w = 0U; w < 3U; ++w) {
        uint64_t acc = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            acc = acc | (static_cast<uint64_t>(block.bytes[offsets[w] + b]) << static_cast<unsigned int>(b * 8U));
        }
        words[w] = acc;
    }
    candidate.magic           = words[0];
    candidate.labelGeneration = words[1];
    candidate.memberBlocks    = words[2];
    for (size_t i = 0U; i < kUuidBytes; ++i) {
        candidate.poolUuid.bytes[i]   = block.bytes[8U + i];
        candidate.memberUuid.bytes[i] = block.bytes[24U + i];
    }
    candidate.memberSlot      = block.bytes[56];
    candidate.expectedMembers = block.bytes[57];
    candidate.metadataProfile = static_cast<RaidProfile>(block.bytes[58]);
    candidate.dataProfile     = static_cast<RaidProfile>(block.bytes[59]);
    for (size_t i = 0U; i < security::kBlake3DigestBytes; ++i) {
        candidate.labelDigest.bytes[i] = block.bytes[kVdevLabelHeaderBytes + i];
    }
    const security::Digest256 expected = security::hashBytes(block.bytes, kVdevLabelHeaderBytes);
    if ((tailOr != 0U) || !security::constantTimeDigestEqual(expected, candidate.labelDigest)
        || !validateVdevLabelFields(candidate)) {
        return false;
    }
    outLabel = candidate;
    return true;
}

/// @brief Assemble coherent member labels into canonical slots while tolerating stale drives inside quorum.
/// @satisfies REQ-ID-012-01
/// @param discovered Array of decoded `VDEV` labels in arbitrary port order.
/// @param discoveredCount Number of discovered labels (`1..16`).
/// @param outTopology Destination canonical topology map.
/// @return `TopologyStatus::Ok` when coherent labels satisfy both redundancy quorums.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr TopologyStatus assemblePool(
    const VdevUuidLabel* discovered, size_t discoveredCount, PoolTopology& outTopology) noexcept
{
    outTopology = PoolTopology { };
    if ((discovered == nullptr) || (discoveredCount == 0U) || (discoveredCount > kMaxPoolDevices)) {
        return TopologyStatus::InvalidInput;
    }
    uint64_t maxGen   = 0ULL;
    bool havePoolUuid = false;
    Uuid128 refPoolUuid { };
    for (size_t portIdx = 0U; portIdx < discoveredCount; ++portIdx) {
        const VdevUuidLabel& cur = discovered[portIdx];
        if (!validateVdevLabelFields(cur)) {
            return TopologyStatus::CorruptLabel;
        }
        disk::BlockBuffer tmp { };
        if (!encodeVdevLabel(cur, tmp)) {
            return TopologyStatus::CorruptLabel;
        }
        security::Digest256 expected { };
        for (size_t i = 0U; i < security::kBlake3DigestBytes; ++i) {
            expected.bytes[i] = tmp.bytes[kVdevLabelHeaderBytes + i];
        }
        if (!security::constantTimeDigestEqual(expected, cur.labelDigest)) {
            return TopologyStatus::CorruptLabel;
        }
        if (!havePoolUuid) {
            refPoolUuid  = cur.poolUuid;
            havePoolUuid = true;
        } else if (!uuidEqual(cur.poolUuid, refPoolUuid)) {
            return TopologyStatus::PoolUuidMismatch;
        } else {
            // Matching pool UUID.
        }
        if (cur.labelGeneration > maxGen) {
            maxGen = cur.labelGeneration;
        }
    }
    bool seenSlot[kMaxPoolDevices] { };
    bool haveActivePolicy          = false;
    outTopology.poolUuid           = refPoolUuid;
    outTopology.activeGeneration   = maxGen;
    outTopology.usableMemberBlocks = UINT64_MAX;
    for (size_t portIdx = 0U; portIdx < discoveredCount; ++portIdx) {
        const VdevUuidLabel& cur = discovered[portIdx];
        if (cur.labelGeneration != maxGen) {
            ++outTopology.staleMembers;
            continue;
        }
        if (!haveActivePolicy) {
            outTopology.expectedMembers = cur.expectedMembers;
            outTopology.policy          = PoolRedundancyPolicy { cur.metadataProfile, cur.dataProfile };
            haveActivePolicy            = true;
        } else {
            const bool match = (cur.expectedMembers == outTopology.expectedMembers)
                && (cur.metadataProfile == outTopology.policy.metadataProfile)
                && (cur.dataProfile == outTopology.policy.dataProfile);
            if (!match) {
                outTopology = PoolTopology { };
                return TopologyStatus::PolicyMismatch;
            }
        }
        if (seenSlot[cur.memberSlot]) {
            outTopology = PoolTopology { };
            return TopologyStatus::DuplicateOrStaleSlot;
        }
        for (size_t prev = 0U; prev < portIdx; ++prev) {
            if ((discovered[prev].labelGeneration == maxGen)
                && uuidEqual(discovered[prev].memberUuid, cur.memberUuid)) {
                outTopology = PoolTopology { };
                return TopologyStatus::DuplicateMemberUuid;
            }
        }
        seenSlot[cur.memberSlot] = true;
        if (cur.memberBlocks < outTopology.usableMemberBlocks) {
            outTopology.usableMemberBlocks = cur.memberBlocks;
        }
        outTopology.slotPresent[cur.memberSlot]     = true;
        outTopology.slotToPortIndex[cur.memberSlot] = static_cast<uint8_t>(portIdx);
        outTopology.slotMemberUuids[cur.memberSlot] = cur.memberUuid;
        ++outTopology.boundMembers;
    }
    const RaidProfile profiles[2] = { outTopology.policy.metadataProfile, outTopology.policy.dataProfile };
    for (size_t p = 0U; p < 2U; ++p) {
        const RaidProfile prof = profiles[p];
        const uint8_t missing  = static_cast<uint8_t>(outTopology.expectedMembers - outTopology.boundMembers);
        bool quorumOk          = false;
        if ((prof == RaidProfile::Single) || (prof == RaidProfile::Jbod) || (prof == RaidProfile::Raid0)) {
            quorumOk = (missing == 0U);
        } else if (prof == RaidProfile::Raid1) {
            quorumOk = (outTopology.boundMembers >= 1U);
        } else if (prof == RaidProfile::Raid10) {
            quorumOk = true;
            for (uint8_t m = 0U; m < outTopology.expectedMembers; m = static_cast<uint8_t>(m + 2U)) {
                if (!outTopology.slotPresent[m] && !outTopology.slotPresent[m + 1U]) {
                    quorumOk = false;
                }
            }
        } else {
            quorumOk = (missing <= parityShardsForProfile(prof));
        }
        if (!quorumOk) {
            outTopology = PoolTopology { };
            return TopologyStatus::DuplicateOrStaleSlot;
        }
    }
    return TopologyStatus::Ok;
}

} // namespace ironduke::raid
