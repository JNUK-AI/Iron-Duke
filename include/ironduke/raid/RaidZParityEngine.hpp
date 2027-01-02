#pragma once

#include "ironduke/disk/CheckedArithmetic.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/raid/RaidProfilePolicy.hpp"
#include "ironduke/raid/VdevPoolTopology.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/ReedSolomonParity.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Multi-device pool topology, redundancy policy, mirror routing, `RAID-Z`, quorum, and resilvering.
namespace ironduke::raid {

/// @brief Outcome codes emitted by full-stripe copy-on-write `RAID-Z` operations.
/// @satisfies REQ-ID-012-04
enum class RaidZStatus : uint8_t {
    /// @brief Full-stripe write or verified read completed with zero faults.
    Ok = 0U,
    /// @brief Missing or corrupt shards were reconstructed and re-verified cleanly.
    Reconstructed = 1U,
    /// @brief Profile or member count did not form a valid `RAID-Z` group.
    InvalidProfile = 2U,
    /// @brief One or more member buffers were missing or offline on write.
    NullShard = 3U,
    /// @brief Partial write or stale generation rejected to prevent write holes.
    WriteHoleRejected = 4U,
    /// @brief Failed shard count exceeded the configured parity limit.
    TooManyFailures = 5U,
};

/// @brief State and buffers describing one full-stripe `RAID-Z1`/`Z2`/`Z3` group.
/// @satisfies REQ-ID-012-04
struct RaidZStripe {
    /// @brief Active parity profile (`RaidZ1`, `RaidZ2`, or `RaidZ3`).
    RaidProfile profile { RaidProfile::RaidZ1 };
    /// @brief Total member drives spanning this stripe (`2..16`).
    uint8_t memberCount { 0U };
    /// @brief Logical stripe index driving parity rotation.
    uint64_t stripeIndex { 0ULL };
    /// @brief Highest durably committed generation for this stripe.
    uint64_t committedGeneration { 0ULL };
    /// @brief Expected Merkle pointers for each logical data shard.
    security::ParentPointer dataPointers[security::kMaxDataShards] { };
    /// @brief Expected `BLAKE3` digests for each logical parity shard.
    security::Digest256 parityDigests[security::kMaxParityShards] { };
    /// @brief Non-owning `4096 B` buffers indexed by member slot.
    disk::BlockBuffer* memberBuffers[kMaxPoolDevices] { };
    /// @brief Flags marking which member slots are online.
    bool memberOnline[kMaxPoolDevices] { };
};

/// @brief Derive Reed-Solomon data and parity shard counts for a `RAID-Z` group.
/// @satisfies REQ-ID-012-04
/// @param profile `RAID-Z` profile (`RaidZ1`, `RaidZ2`, or `RaidZ3`).
/// @param memberCount Total drives spanning the stripe.
/// @param outConfig Destination `ParityConfig` record.
/// @return True when profile and member count form a valid parity group.
[[nodiscard]] constexpr bool parityConfigForRaidZ(
    RaidProfile profile, uint8_t memberCount, security::ParityConfig& outConfig) noexcept
{
    if (!isRaidZProfile(profile) || !isProfileCompatible(profile, memberCount)) {
        return false;
    }
    const uint8_t parity   = parityShardsForProfile(profile);
    outConfig.parityShards = parity;
    outConfig.dataShards   = static_cast<uint8_t>(memberCount - parity);
    return security::validateParityConfig(outConfig);
}

/// @brief Map a logical stripe shard onto its rotated physical member slot.
/// @satisfies REQ-ID-012-04
/// @param stripeIndex Logical stripe number driving left-symmetric rotation.
/// @param memberCount Total drives in the `RAID-Z` group.
/// @param logicalShard Zero-based data or parity shard index.
/// @return Physical member slot index within `0..memberCount-1`.
[[nodiscard]] constexpr uint8_t memberIndexForShard(
    uint64_t stripeIndex, uint8_t memberCount, uint8_t logicalShard) noexcept
{
    if (memberCount == 0U) {
        return 0U;
    }
    const uint64_t m64    = static_cast<uint64_t>(memberCount);
    const uint64_t base   = stripeIndex % m64;
    const uint64_t shard  = static_cast<uint64_t>(logicalShard) % m64;
    const uint64_t sum    = base + shard;
    const uint64_t result = (sum >= m64) ? (sum - m64) : sum;
    return static_cast<uint8_t>(result);
}

/// @brief Bind rotated physical member buffers into a `StripeView`.
/// @satisfies REQ-ID-012-04
/// @param stripe Source `RAID-Z` stripe state.
/// @param cfg Derived Reed-Solomon shard configuration.
/// @param outView Destination `StripeView` bound to rotated member pointers.
/// @return True when every member buffer pointer is non-null.
[[nodiscard]] constexpr bool bindRaidZView(
    const RaidZStripe& stripe, const security::ParityConfig& cfg, security::StripeView& outView) noexcept
{
    outView = security::StripeView { };
    if (!security::validateParityConfig(cfg) || (stripe.memberCount == 0U) || (stripe.memberCount > kMaxPoolDevices)
        || ((static_cast<uint16_t>(cfg.dataShards) + static_cast<uint16_t>(cfg.parityShards)) > stripe.memberCount)) {
        return false;
    }
    for (uint8_t d = 0U; d < cfg.dataShards; ++d) {
        const uint8_t m = memberIndexForShard(stripe.stripeIndex, stripe.memberCount, d);
        if (stripe.memberBuffers[m] == nullptr) {
            return false;
        }
        outView.dataBlocks[d]  = stripe.memberBuffers[m];
        outView.dataPresent[d] = stripe.memberOnline[m];
    }
    for (uint8_t p = 0U; p < cfg.parityShards; ++p) {
        const uint8_t m
            = memberIndexForShard(stripe.stripeIndex, stripe.memberCount, static_cast<uint8_t>(cfg.dataShards + p));
        if (stripe.memberBuffers[m] == nullptr) {
            return false;
        }
        outView.parityBlocks[p]  = stripe.memberBuffers[m];
        outView.parityPresent[p] = stripe.memberOnline[m];
    }
    return true;
}

/// @brief Stage full-stripe data and parity shards locally before writing online members.
/// @satisfies REQ-ID-012-04
/// @param stripe Target `RAID-Z` stripe state holding member pointers and online flags.
/// @param cfg Derived Reed-Solomon configuration.
/// @param plainData Input block pointer array.
/// @param outData Local staging array for encoded data shards.
/// @param outParity Local staging array for encoded parity shards.
/// @return `RaidZStatus::Ok`, `NullShard`, or `TooManyFailures`.
// clean-allow: CC-004
[[nodiscard]] constexpr RaidZStatus stageFullStripeData(const RaidZStripe& stripe, const security::ParityConfig& cfg,
    const disk::BlockBuffer* const* plainData, disk::BlockBuffer (&outData)[security::kMaxDataShards],
    disk::BlockBuffer (&outParity)[security::kMaxParityShards]) noexcept
{
    if (!security::validateParityConfig(cfg) || (stripe.memberCount == 0U) || (stripe.memberCount > kMaxPoolDevices)
        || ((static_cast<uint16_t>(cfg.dataShards) + static_cast<uint16_t>(cfg.parityShards)) > stripe.memberCount)) {
        return RaidZStatus::InvalidProfile;
    }
    uint8_t offlineCount = 0U;
    for (uint8_t m = 0U; m < stripe.memberCount; ++m) {
        if (!stripe.memberOnline[m]) {
            ++offlineCount;
        } else if (stripe.memberBuffers[m] == nullptr) {
            return RaidZStatus::NullShard;
        } else {
            // Online member buffer pointer is valid.
        }
    }
    if (offlineCount > cfg.parityShards) {
        return RaidZStatus::TooManyFailures;
    }
    security::StripeView staging { };
    for (uint8_t d = 0U; d < cfg.dataShards; ++d) {
        if (plainData[d] == nullptr) {
            return RaidZStatus::NullShard;
        }
        outData[d]             = *plainData[d];
        staging.dataBlocks[d]  = &outData[d];
        staging.dataPresent[d] = true;
    }
    for (uint8_t p = 0U; p < cfg.parityShards; ++p) {
        outParity[p]             = disk::BlockBuffer { };
        staging.parityBlocks[p]  = &outParity[p];
        staging.parityPresent[p] = false;
    }
    if (security::encodeParity(cfg, staging) != security::ParityStatus::Ok) {
        return RaidZStatus::NullShard;
    }
    return RaidZStatus::Ok;
}

/// @brief Commit a full-stripe copy-on-write `RAID-Z` generation without write holes.
/// @satisfies REQ-ID-012-04
/// @param stripe Target `RAID-Z` stripe state updated atomically on success.
/// @param subvolumeId Owning subvolume identifier for Merkle binding.
/// @param newGeneration Strictly increasing commit generation.
/// @param plainData Array of `dataCount` input `4096 B` block pointers.
/// @param dataCount Must equal `dataShards` for full-stripe commit.
/// @return `RaidZStatus::Ok` when all online data and parity shards commit cleanly.
// clean-allow: CC-004
[[nodiscard]] constexpr RaidZStatus writeFullStripe(RaidZStripe& stripe, uint64_t subvolumeId, uint64_t newGeneration,
    const disk::BlockBuffer* const* plainData, size_t dataCount) noexcept
{
    security::ParityConfig cfg { };
    if (!parityConfigForRaidZ(stripe.profile, stripe.memberCount, cfg)) {
        return RaidZStatus::InvalidProfile;
    }
    if ((plainData == nullptr) || (dataCount != cfg.dataShards) || (newGeneration == 0ULL)
        || (newGeneration <= stripe.committedGeneration)) {
        return RaidZStatus::WriteHoleRejected;
    }
    disk::BlockBuffer stagedData[security::kMaxDataShards] { };
    disk::BlockBuffer stagedParity[security::kMaxParityShards] { };
    const RaidZStatus stageRc = stageFullStripeData(stripe, cfg, plainData, stagedData, stagedParity);
    if (stageRc != RaidZStatus::Ok) {
        return stageRc;
    }
    uint64_t stripeBase = 0ULL;
    if (!disk::checkedMultiply(stripe.stripeIndex, static_cast<uint64_t>(cfg.dataShards), stripeBase)) {
        return RaidZStatus::WriteHoleRejected;
    }
    for (uint8_t d = 0U; d < cfg.dataShards; ++d) {
        uint64_t logicalBlk = 0ULL;
        if (!disk::checkedAdd(stripeBase, static_cast<uint64_t>(d), logicalBlk)) {
            return RaidZStatus::WriteHoleRejected;
        }
        const uint8_t m = memberIndexForShard(stripe.stripeIndex, stripe.memberCount, d);
        if (stripe.memberOnline[m]) {
            *stripe.memberBuffers[m] = stagedData[d];
        }
        const security::BlockIdentity id { subvolumeId, logicalBlk, newGeneration };
        stripe.dataPointers[d] = security::ParentPointer { id, security::computeBlockMerkleDigest(stagedData[d], id) };
    }
    for (uint8_t p = 0U; p < cfg.parityShards; ++p) {
        const uint8_t m
            = memberIndexForShard(stripe.stripeIndex, stripe.memberCount, static_cast<uint8_t>(cfg.dataShards + p));
        if (stripe.memberOnline[m]) {
            *stripe.memberBuffers[m] = stagedParity[p];
        }
        stripe.parityDigests[p] = security::hashBlock(stagedParity[p]);
    }
    stripe.committedGeneration = newGeneration;
    return RaidZStatus::Ok;
}

/// @brief Verify all online data and parity shards inside `ioView` and flag failures.
/// @satisfies REQ-ID-012-04
/// @param stripe Source `RAID-Z` stripe holding expected Merkle digests.
/// @param cfg Derived Reed-Solomon shard configuration.
/// @param ioView Bound `StripeView` whose presence flags are cleared on mismatch.
/// @param outFailedShards Output total count of offline or corrupt shards.
inline void verifyRaidZShards(const RaidZStripe& stripe, const security::ParityConfig& cfg,
    security::StripeView& ioView, uint8_t& outFailedShards) noexcept
{
    outFailedShards = 0U;
    for (uint8_t d = 0U; d < cfg.dataShards; ++d) {
        if (!ioView.dataPresent[d]) {
            ++outFailedShards;
            continue;
        }
        disk::BlockBuffer scratch { };
        const security::VerifyStatus st = security::verifyBlock(
            *ioView.dataBlocks[d], stripe.dataPointers[d], stripe.dataPointers[d].identity, scratch);
        security::volatileZero(scratch.bytes, sizeof(scratch.bytes));
        if (st != security::VerifyStatus::Ok) {
            ioView.dataPresent[d] = false;
            ++outFailedShards;
        }
    }
    for (uint8_t p = 0U; p < cfg.parityShards; ++p) {
        if (!ioView.parityPresent[p]) {
            ++outFailedShards;
            continue;
        }
        const security::Digest256 actual = security::hashBlock(*ioView.parityBlocks[p]);
        if (!security::constantTimeDigestEqual(actual, stripe.parityDigests[p])) {
            ioView.parityPresent[p] = false;
            ++outFailedShards;
        }
    }
}

/// @brief Read a `RAID-Z` stripe, reconstructing up to three failed or corrupt shards.
/// @satisfies REQ-ID-012-04
/// @param stripe Target `RAID-Z` stripe buffers and digests.
/// @param outReconstructedShards Output count of restored shards.
/// @return `Ok`, `Reconstructed`, or fail-closed error status.
// clean-allow: CC-004
[[nodiscard]] inline RaidZStatus readReconstructed(RaidZStripe& stripe, uint8_t& outReconstructedShards) noexcept
{
    outReconstructedShards = 0U;
    security::ParityConfig cfg { };
    if (!parityConfigForRaidZ(stripe.profile, stripe.memberCount, cfg)) {
        return RaidZStatus::InvalidProfile;
    }
    security::StripeView view { };
    if (!bindRaidZView(stripe, cfg, view)) {
        return RaidZStatus::NullShard;
    }
    uint8_t failed = 0U;
    verifyRaidZShards(stripe, cfg, view, failed);
    if (failed == 0U) {
        return RaidZStatus::Ok;
    }
    if (failed > cfg.parityShards) {
        return RaidZStatus::TooManyFailures;
    }
    bool missingData[security::kMaxDataShards] { };
    bool missingParity[security::kMaxParityShards] { };
    for (uint8_t d = 0U; d < cfg.dataShards; ++d) {
        missingData[d] = !view.dataPresent[d];
    }
    for (uint8_t p = 0U; p < cfg.parityShards; ++p) {
        missingParity[p] = !view.parityPresent[p];
    }
    if (security::reconstructShards(cfg, view) != security::ParityStatus::Ok) {
        return RaidZStatus::TooManyFailures;
    }
    uint8_t remaining = 0U;
    verifyRaidZShards(stripe, cfg, view, remaining);
    if (remaining != 0U) {
        for (uint8_t d = 0U; d < cfg.dataShards; ++d) {
            if (missingData[d] && (view.dataBlocks[d] != nullptr)) {
                security::volatileZero(view.dataBlocks[d]->bytes, sizeof(view.dataBlocks[d]->bytes));
            }
        }
        for (uint8_t p = 0U; p < cfg.parityShards; ++p) {
            if (missingParity[p] && (view.parityBlocks[p] != nullptr)) {
                security::volatileZero(view.parityBlocks[p]->bytes, sizeof(view.parityBlocks[p]->bytes));
            }
        }
        return RaidZStatus::TooManyFailures;
    }
    outReconstructedShards = failed;
    return RaidZStatus::Reconstructed;
}

} // namespace ironduke::raid
