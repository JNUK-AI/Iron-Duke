#pragma once

#include "ironduke/boot/BootEnvironmentSelector.hpp"
#include "ironduke/disk/MountRecovery.hpp"
#include "ironduke/meta/ProvenanceLedger.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/ReedSolomonParity.hpp"
#include "ironduke/workspace/SnapshotSendReceive.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Operator command routing, rootless image formatting, accessible diagnostics, exit codes, and conformance.
namespace ironduke::cli {

/// @brief Number of conformance checks executed by `FaultConformanceRunner`.
inline constexpr size_t kConformanceCheckCount = 5U;

/// @brief Individual conformance check outcome entry.
/// @satisfies REQ-ID-010-05
struct ConformanceCheck {
    /// @brief True when this fault-injection check passed cleanly.
    bool passed { false };
};

/// @brief Summary report covering all five bounded conformance checks.
/// @satisfies REQ-ID-010-05
struct ConformanceReport {
    /// @brief Individual check pass flags (`0..4`).
    ConformanceCheck checks[kConformanceCheckCount] { };
    /// @brief Count of passing checks (`0..5`).
    size_t passedCount { 0U };
    /// @brief True only when every conformance check passed.
    bool allPassed { false };
};

/// @brief Verify highest-generation superblock recovery ignores torn or invalid slots.
/// @satisfies REQ-ID-010-05
/// @return True when valid recovery selects slot `2` with generation `9`.
[[nodiscard]] constexpr bool runTornWriteCheck() noexcept
{
    const bool valid[disk::kRingSlotCount]    = { true, false, true, true };
    const uint64_t gens[disk::kRingSlotCount] = { 5ULL, 99ULL, 9ULL, 8ULL };
    uint32_t selected                         = 0U;
    uint32_t validCount                       = 0U;
    const bool ok                             = disk::selectHighestGenerationSlot(valid, gens, selected, validCount);
    return ok && (selected == 2U) && (validCount == 3U);
}

/// @brief Verify `GF(256)` Reed-Solomon parity reconstructs an erased data shard.
/// @satisfies REQ-ID-010-05
/// @return True when reconstructed bytes match the original shard identically.
[[nodiscard]] constexpr bool runReedSolomonCheck() noexcept
{
    disk::BlockBuffer d0 { };
    disk::BlockBuffer d1 { };
    disk::BlockBuffer p0 { };
    for (size_t i = 0U; i < 16U; ++i) {
        d0.bytes[i] = static_cast<uint8_t>(0x30U + i);
        d1.bytes[i] = static_cast<uint8_t>(0xA0U + i);
    }
    const uint8_t orig0 = d0.bytes[7];
    security::ParityConfig cfg { 2U, 1U };
    security::StripeView view { };
    view.dataBlocks[0]   = &d0;
    view.dataBlocks[1]   = &d1;
    view.parityBlocks[0] = &p0;
    view.dataPresent[0]  = true;
    view.dataPresent[1]  = true;
    if (security::encodeParity(cfg, view, 16U) != security::ParityStatus::Ok) {
        return false;
    }
    d0.bytes[7]         = 0U;
    view.dataPresent[0] = false;
    if (security::reconstructShards(cfg, view, 16U) != security::ParityStatus::Ok) {
        return false;
    }
    return d0.bytes[7] == orig0;
}

/// @brief Verify tampered `BLAKE3` digests and broken provenance chains fail closed.
/// @satisfies REQ-ID-010-05
/// @return True when altered bytes are rejected with zero false accepts.
[[nodiscard]] constexpr bool runTamperCheck() noexcept
{
    uint8_t data[16] { };
    for (size_t i = 0U; i < 16U; ++i) {
        data[i] = static_cast<uint8_t>(i + 1U);
    }
    const security::Digest256 d1 = security::hashBytes(data, 16U);
    data[4] ^= 0xFFU;
    const security::Digest256 d2 = security::hashBytes(data, 16U);
    if (security::constantTimeDigestEqual(d1, d2)) {
        return false;
    }
    meta::ProvenanceLedger ledger { };
    if (meta::initLedger(ledger, 1ULL) != meta::LedgerVerifyStatus::Ok) {
        return false;
    }
    meta::ProvenanceRecord rec { };
    rec.subvolumeId = 1ULL;
    rec.runId       = 1ULL;
    rec.sequence    = 1ULL;
    security::Digest256 head { };
    if (meta::appendRecord(ledger, rec, head) != meta::LedgerVerifyStatus::Ok) {
        return false;
    }
    ledger.records[0].bytes[192U] ^= 0x01U;
    size_t failIdx = 99U;
    return meta::verifyChain(ledger, failIdx) == meta::LedgerVerifyStatus::ChainBroken;
}

/// @brief Verify authenticated snapshot stream rejects forged or invalid packets.
/// @satisfies REQ-ID-010-05
/// @return True when forged packet validation fails closed.
[[nodiscard]] constexpr bool runReplicationCheck() noexcept
{
    security::Digest256 key { };
    key.bytes[0] = 0x22U;
    workspace::SnapshotStreamPacket pkt { };
    size_t deltaCount = 0U;
    return workspace::validateStreamPacket(key, pkt, deltaCount) != workspace::StreamStatus::Ok;
}

/// @brief Verify Boot Environment selection falls back from unhealthy active to fallback.
/// @satisfies REQ-ID-010-05
/// @return True when the fallback subvolume is selected cleanly.
[[nodiscard]] constexpr bool runBootFallbackCheck() noexcept
{
    cow::SubvolumeRootTree tree { };
    tree.count                   = 2U;
    tree.entries[0].active       = true;
    tree.entries[0].id           = cow::SubvolumeId { 2ULL };
    tree.entries[0].rootBlockIdx = 20ULL;
    tree.entries[0].generation   = 2ULL;
    tree.entries[1].active       = true;
    tree.entries[1].id           = cow::SubvolumeId { 3ULL };
    tree.entries[1].rootBlockIdx = 30ULL;
    tree.entries[1].generation   = 1ULL;
    boot::BootEnvPins pins { };
    pins.activeSubvolume          = cow::SubvolumeId { 2ULL };
    pins.fallbackSubvolume        = cow::SubvolumeId { 3ULL };
    const boot::BootSelection sel = boot::selectBootSubvolume(tree, pins, false, false, true);
    return (sel.status == boot::BootSelectStatus::Selected) && (sel.chosenRole == boot::BootSlotRole::Fallback)
        && (sel.subvolumeId.value == 3ULL);
}

/// @brief Execute all five bounded conformance checks and populate `ConformanceReport`.
/// @satisfies REQ-ID-010-05
/// @return Completed `ConformanceReport` aggregating pass counts.
[[nodiscard]] constexpr ConformanceReport runAllChecks() noexcept
{
    ConformanceReport report { };
    report.checks[0].passed = runTornWriteCheck();
    report.checks[1].passed = runReedSolomonCheck();
    report.checks[2].passed = runTamperCheck();
    report.checks[3].passed = runReplicationCheck();
    report.checks[4].passed = runBootFallbackCheck();
    for (size_t i = 0U; i < kConformanceCheckCount; ++i) {
        if (report.checks[i].passed) {
            ++report.passedCount;
        }
    }
    report.allPassed = (report.passedCount == kConformanceCheckCount);
    return report;
}

} // namespace ironduke::cli
