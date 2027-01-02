#pragma once

#include "ironduke/disk/BlockDeviceContract.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/disk/SuperblockRing.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/ReedSolomonParity.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Cryptographic hashing, Merkle verification, encryption, zeroing, parity, and scrubbing.
namespace ironduke::security {

/// @brief Maximum stripes processed inside one bounded online scrub batch.
inline constexpr size_t kMaxScrubBatchStripes = 16U;

/// @brief Maximum isolated failure records retained inside one scrub report.
inline constexpr size_t kMaxScrubErrors = 16U;

/// @brief Summary outcome for one bounded online scrub pass.
/// @satisfies REQ-ID-002-07
enum class ScrubOutcome : uint8_t {
    /// @brief Every verified block passed with zero repairs needed.
    Clean = 0U,
    /// @brief Damaged shards were reconstructed and re-verified cleanly.
    Healed = 1U,
    /// @brief At least one stripe failed recovery and was isolated safely.
    IsolatedFailure = 2U,
    /// @brief Caller passed a null pointer or out-of-range batch size.
    InvalidBatch = 3U,
};

/// @brief Fail-closed diagnostic record describing one unrecoverable scrub stripe.
/// @satisfies REQ-ID-002-07
struct ScrubErrorRecord {
    /// @brief Logical stripe identifier that failed healing.
    uint64_t stripeIndex { 0ULL };
    /// @brief Count of corrupt or missing data shards observed.
    uint8_t damagedDataShards { 0U };
    /// @brief Count of corrupt or missing parity shards observed.
    uint8_t damagedParityShards { 0U };
    /// @brief Reed-Solomon reconstruction outcome code.
    ParityStatus parityFailure { ParityStatus::Ok };
    /// @brief True when healed blocks passed checks but rewrite failed.
    bool writebackFailed { false };
};

/// @brief Bounded report emitted by one `scrubBatch` invocation.
/// @satisfies REQ-ID-002-07
struct ScrubBatchReport {
    /// @brief Aggregate outcome across all stripes in the batch.
    ScrubOutcome outcome { ScrubOutcome::Clean };
    /// @brief Total stripes examined in this batch.
    uint32_t stripesScanned { 0U };
    /// @brief Total individual data and parity blocks checked.
    uint32_t blocksVerified { 0U };
    /// @brief Total corrupt blocks healed and re-verified.
    uint32_t blocksHealed { 0U };
    /// @brief Total stripes isolated as unrecoverable.
    uint32_t unrecoverableStripes { 0U };
    /// @brief Valid error entries written inside `errors`.
    uint32_t errorCount { 0U };
    /// @brief Fixed-capacity array of fail-closed error records.
    ScrubErrorRecord errors[kMaxScrubErrors] { };
};

/// @brief Input descriptor binding one stripe to Merkle digests and shard buffers.
/// @satisfies REQ-ID-002-07
struct ScrubStripeDescriptor {
    /// @brief Logical stripe identifier.
    uint64_t stripeIndex { 0ULL };
    /// @brief Configured data and parity shard counts.
    ParityConfig parityConfig { };
    /// @brief Parent Merkle pointers for each data shard.
    ParentPointer dataPointers[kMaxDataShards] { };
    /// @brief Expected `BLAKE3` digests for each parity shard.
    Digest256 parityDigests[kMaxParityShards] { };
    /// @brief Non-owning shard buffers and presence flags.
    StripeView blocks { };
    /// @brief Simulated or device write-back acknowledgement for healed stripes.
    bool rewriteSucceeded { true };
    /// @brief Observed data shard identities enabling misdirected-block checks.
    BlockIdentity actualDataIdentities[kMaxDataShards] { };
    /// @brief True when callers supply observed shard identities in `actualDataIdentities`.
    bool hasActualIdentities { false };
    /// @brief Physical block indices backing each data shard for device write-back.
    uint64_t dataPhysicalBlocks[kMaxDataShards] { };
    /// @brief Physical block indices backing each parity shard for device write-back.
    uint64_t parityPhysicalBlocks[kMaxParityShards] { };
};

/// @brief Verify every data and parity block in `stripe` and clear damaged flags.
/// @satisfies REQ-ID-002-07
/// @param stripe Stripe descriptor inspected and updated with shard integrity state.
/// @param outDamagedData Output count of missing or corrupt data shards.
/// @param outDamagedParity Output count of missing or corrupt parity shards.
/// @return Total count of blocks verified during inspection.
[[nodiscard]] inline uint32_t inspectStripeIntegrity(
    ScrubStripeDescriptor& stripe, uint8_t& outDamagedData, uint8_t& outDamagedParity) noexcept
{
    uint32_t verified = 0U;
    outDamagedData    = 0U;
    outDamagedParity  = 0U;
    if (!validateParityConfig(stripe.parityConfig)) {
        return 0U;
    }
    for (size_t d = 0U; d < stripe.parityConfig.dataShards; ++d) {
        if ((stripe.blocks.dataBlocks[d] == nullptr) || !stripe.blocks.dataPresent[d]) {
            stripe.blocks.dataPresent[d] = false;
            ++outDamagedData;
            continue;
        }
        disk::BlockBuffer scratch { };
        const BlockIdentity actualId
            = stripe.hasActualIdentities ? stripe.actualDataIdentities[d] : stripe.dataPointers[d].identity;
        const VerifyStatus st = verifyBlock(*stripe.blocks.dataBlocks[d], stripe.dataPointers[d], actualId, scratch);
        volatileZero(scratch.bytes, sizeof(scratch.bytes));
        ++verified;
        if (st != VerifyStatus::Ok) {
            stripe.blocks.dataPresent[d] = false;
            ++outDamagedData;
        }
    }
    for (size_t p = 0U; p < stripe.parityConfig.parityShards; ++p) {
        if ((stripe.blocks.parityBlocks[p] == nullptr) || !stripe.blocks.parityPresent[p]) {
            stripe.blocks.parityPresent[p] = false;
            ++outDamagedParity;
            continue;
        }
        const Digest256 actual = hashBlock(*stripe.blocks.parityBlocks[p]);
        ++verified;
        if (!constantTimeDigestEqual(actual, stripe.parityDigests[p])) {
            stripe.blocks.parityPresent[p] = false;
            ++outDamagedParity;
        }
    }
    return verified;
}

/// @brief Reconstruct missing shards in `stripe` and re-verify every restored block.
/// @satisfies REQ-ID-002-07
/// @param stripe Stripe descriptor with damaged shard presence flags cleared.
/// @param outHealedBlocks Output count of shards restored and verified.
/// @return `ParityStatus::Ok` only when reconstruction and re-verification pass.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline ParityStatus healVerifiedStripe(ScrubStripeDescriptor& stripe, uint32_t& outHealedBlocks) noexcept
{
    outHealedBlocks = 0U;
    if (!validateParityConfig(stripe.parityConfig)) {
        return ParityStatus::InvalidConfig;
    }
    uint32_t missingCount = 0U;
    bool wasMissing[kMaxDataShards] { };
    bool wasMissingParity[kMaxParityShards] { };
    BlockIdentity savedIds[kMaxDataShards] { };
    for (size_t d = 0U; d < stripe.parityConfig.dataShards; ++d) {
        savedIds[d] = stripe.actualDataIdentities[d];
        if (!stripe.blocks.dataPresent[d]) {
            wasMissing[d] = true;
            ++missingCount;
        }
    }
    for (size_t p = 0U; p < stripe.parityConfig.parityShards; ++p) {
        if (!stripe.blocks.parityPresent[p]) {
            wasMissingParity[p] = true;
            ++missingCount;
        }
    }
    const ParityStatus status = reconstructShards(stripe.parityConfig, stripe.blocks);
    if (status != ParityStatus::Ok) {
        return status;
    }
    if (stripe.hasActualIdentities) {
        for (size_t d = 0U; d < stripe.parityConfig.dataShards; ++d) {
            if (wasMissing[d]) {
                stripe.actualDataIdentities[d] = stripe.dataPointers[d].identity;
            }
        }
    }
    uint8_t remData            = 0U;
    uint8_t remParity          = 0U;
    const size_t verifiedAfter = inspectStripeIntegrity(stripe, remData, remParity);
    if ((verifiedAfter == 0U) || (remData != 0U) || (remParity != 0U)) {
        for (size_t d = 0U; d < stripe.parityConfig.dataShards; ++d) {
            stripe.actualDataIdentities[d] = savedIds[d];
            if (wasMissing[d] && (stripe.blocks.dataBlocks[d] != nullptr)) {
                volatileZero(stripe.blocks.dataBlocks[d]->bytes, sizeof(stripe.blocks.dataBlocks[d]->bytes));
            }
        }
        for (size_t p = 0U; p < stripe.parityConfig.parityShards; ++p) {
            if (wasMissingParity[p] && (stripe.blocks.parityBlocks[p] != nullptr)) {
                volatileZero(stripe.blocks.parityBlocks[p]->bytes, sizeof(stripe.blocks.parityBlocks[p]->bytes));
            }
        }
        return ParityStatus::TooManyErasures;
    }
    outHealedBlocks = missingCount;
    return ParityStatus::Ok;
}

/// @brief Append one fail-closed error record into `report` within fixed bounds.
/// @satisfies REQ-ID-002-07
/// @param report Target scrub batch report.
/// @param record Failure record to append when room remains.
constexpr void appendScrubError(ScrubBatchReport& report, const ScrubErrorRecord& record) noexcept
{
    if (report.errorCount < kMaxScrubErrors) {
        report.errors[report.errorCount] = record;
        ++report.errorCount;
    }
    ++report.unrecoverableStripes;
    report.outcome = ScrubOutcome::IsolatedFailure;
}

/// @brief Inspect, heal, re-verify, and account for one stripe inside `report`.
/// @satisfies REQ-ID-002-07
/// @param stripe Target stripe descriptor.
/// @param report Accumulating batch scrub report.
inline void scrubSingleStripe(ScrubStripeDescriptor& stripe, ScrubBatchReport& report) noexcept
{
    ++report.stripesScanned;
    if (!validateParityConfig(stripe.parityConfig)) {
        appendScrubError(report, ScrubErrorRecord { stripe.stripeIndex, 0U, 0U, ParityStatus::InvalidConfig, false });
        return;
    }
    uint8_t badData   = 0U;
    uint8_t badParity = 0U;
    report.blocksVerified += inspectStripeIntegrity(stripe, badData, badParity);
    if ((badData == 0U) && (badParity == 0U)) {
        return;
    }
    uint32_t healed      = 0U;
    const ParityStatus s = healVerifiedStripe(stripe, healed);
    if (s != ParityStatus::Ok) {
        appendScrubError(report, ScrubErrorRecord { stripe.stripeIndex, badData, badParity, s, false });
        return;
    }
    if (!stripe.rewriteSucceeded) {
        appendScrubError(report, ScrubErrorRecord { stripe.stripeIndex, badData, badParity, ParityStatus::Ok, true });
        return;
    }
    report.blocksHealed += healed;
    if (report.outcome == ScrubOutcome::Clean) {
        report.outcome = ScrubOutcome::Healed;
    }
}

/// @brief Scrub a bounded batch of stripes (`1..16`), healing or isolating faults.
/// @satisfies REQ-ID-002-07
/// @param stripes Array of stripe descriptors to inspect.
/// @param stripeCount Number of stripes (`1..kMaxScrubBatchStripes`).
/// @param outReport Output aggregate report for the batch.
/// @return Batch summary outcome code.
[[nodiscard]] inline ScrubOutcome scrubBatch(
    ScrubStripeDescriptor* stripes, size_t stripeCount, ScrubBatchReport& outReport) noexcept
{
    outReport = ScrubBatchReport { };
    if ((stripes == nullptr) || (stripeCount == 0U) || (stripeCount > kMaxScrubBatchStripes)) {
        outReport.outcome = ScrubOutcome::InvalidBatch;
        return ScrubOutcome::InvalidBatch;
    }
    for (size_t i = 0U; i < stripeCount; ++i) {
        scrubSingleStripe(stripes[i], outReport);
    }
    return outReport.outcome;
}

/// @brief Return true when every data and parity physical block lies outside protected metadata regions.
/// @satisfies REQ-ID-002-08
/// @param geom Validated volume geometry guarding boot pad and superblock ring slots.
/// @param st Candidate stripe descriptor holding physical block addresses.
/// @return True when every shard block index is valid and unprotected.
[[nodiscard]] constexpr bool areStripePhysicalBlocksWritable(
    const disk::VolumeGeometry& geom, const ScrubStripeDescriptor& st) noexcept
{
    if (!validateParityConfig(st.parityConfig)) {
        return false;
    }
    uint64_t seen[kMaxDataShards + kMaxParityShards] { };
    size_t seenCount = 0U;
    for (size_t d = 0U; d < st.parityConfig.dataShards; ++d) {
        const disk::BlockIndex idx { st.dataPhysicalBlocks[d] };
        if (!disk::validateBlockIndex(geom, idx) || disk::isMetadataProtectedBlock(geom, idx)) {
            return false;
        }
        for (size_t s = 0U; s < seenCount; ++s) {
            if (seen[s] == idx.value) {
                return false;
            }
        }
        seen[seenCount] = idx.value;
        ++seenCount;
    }
    for (size_t p = 0U; p < st.parityConfig.parityShards; ++p) {
        const disk::BlockIndex idx { st.parityPhysicalBlocks[p] };
        if (!disk::validateBlockIndex(geom, idx) || disk::isMetadataProtectedBlock(geom, idx)) {
            return false;
        }
        for (size_t s = 0U; s < seenCount; ++s) {
            if (seen[s] == idx.value) {
                return false;
            }
        }
        seen[seenCount] = idx.value;
        ++seenCount;
    }
    return true;
}

/// @brief Scrub a batch of stripes and persist healed shards onto `dev`.
/// @satisfies REQ-ID-002-07
/// @tparam Dev Block device adapter satisfying `disk::BlockDevice`.
/// @param dev Target block device receiving healed shard writes and flush barriers.
/// @param stripes Array of stripe descriptors (`1..kMaxScrubBatchStripes`).
/// @param stripeCount Number of stripes in `stripes`.
/// @param outReport Output aggregate report for the batch.
/// @return Batch summary outcome code.
template <disk::BlockDevice Dev>
// clean-allow: CC-001, CC-004
[[nodiscard]] inline ScrubOutcome scrubBatchOnDevice(
    Dev& dev, ScrubStripeDescriptor* stripes, size_t stripeCount, ScrubBatchReport& outReport) noexcept
{
    outReport = ScrubBatchReport { };
    const disk::DeviceGeometry devGeom { dev.sectorCount(), dev.sectorBytes(), dev.isInitialised() };
    disk::VolumeGeometry volGeom { };
    if ((stripes == nullptr) || (stripeCount == 0U) || (stripeCount > kMaxScrubBatchStripes)
        || (disk::deriveVolumeGeometry(devGeom, volGeom) != disk::DeviceStatus::Ok)) {
        outReport.outcome = ScrubOutcome::InvalidBatch;
        return ScrubOutcome::InvalidBatch;
    }
    for (size_t i = 0U; i < stripeCount; ++i) {
        if (!validateParityConfig(stripes[i].parityConfig) || !areStripePhysicalBlocksWritable(volGeom, stripes[i])) {
            outReport.outcome = ScrubOutcome::InvalidBatch;
            return ScrubOutcome::InvalidBatch;
        }
    }
    for (size_t i = 0U; i < stripeCount; ++i) {
        ScrubStripeDescriptor& st = stripes[i];
        ++outReport.stripesScanned;
        if (!validateParityConfig(st.parityConfig)) {
            appendScrubError(
                outReport, ScrubErrorRecord { st.stripeIndex, 0U, 0U, ParityStatus::InvalidConfig, false });
            continue;
        }
        uint8_t badData   = 0U;
        uint8_t badParity = 0U;
        outReport.blocksVerified += inspectStripeIntegrity(st, badData, badParity);
        if ((badData == 0U) && (badParity == 0U)) {
            continue;
        }
        bool needData[kMaxDataShards] { };
        bool needPar[kMaxParityShards] { };
        for (size_t d = 0U; d < st.parityConfig.dataShards; ++d) {
            needData[d] = !st.blocks.dataPresent[d];
        }
        for (size_t p = 0U; p < st.parityConfig.parityShards; ++p) {
            needPar[p] = !st.blocks.parityPresent[p];
        }
        uint32_t healed       = 0U;
        const ParityStatus ps = healVerifiedStripe(st, healed);
        if (ps != ParityStatus::Ok) {
            appendScrubError(outReport, ScrubErrorRecord { st.stripeIndex, badData, badParity, ps, false });
            continue;
        }
        bool writeOk = true;
        for (size_t d = 0U; d < st.parityConfig.dataShards; ++d) {
            if (needData[d] && (st.blocks.dataBlocks[d] != nullptr)) {
                writeOk = writeOk
                    && (disk::writeBlock(dev, { st.dataPhysicalBlocks[d] }, *st.blocks.dataBlocks[d])
                        == disk::TransferStatus::Ok);
            }
        }
        for (size_t p = 0U; p < st.parityConfig.parityShards; ++p) {
            if (needPar[p] && (st.blocks.parityBlocks[p] != nullptr)) {
                writeOk = writeOk
                    && (disk::writeBlock(dev, { st.parityPhysicalBlocks[p] }, *st.blocks.parityBlocks[p])
                        == disk::TransferStatus::Ok);
            }
        }
        writeOk             = writeOk && dev.flush();
        st.rewriteSucceeded = writeOk;
        if (!writeOk) {
            appendScrubError(
                outReport, ScrubErrorRecord { st.stripeIndex, badData, badParity, ParityStatus::Ok, true });
            continue;
        }
        outReport.blocksHealed += healed;
        if (outReport.outcome == ScrubOutcome::Clean) {
            outReport.outcome = ScrubOutcome::Healed;
        }
    }
    return outReport.outcome;
}

} // namespace ironduke::security
