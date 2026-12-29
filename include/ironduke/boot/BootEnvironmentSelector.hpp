#pragma once

#include "ironduke/boot/VerifiedBootLoader.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"
#include "ironduke/security/Blake3Hasher.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Read-only GPT discovery, UEFI block translation, boot fallback, verified loading, and handoff.
namespace ironduke::boot {

/// @brief Maximum distinct Boot Environment slots evaluated per boot sequence.
inline constexpr size_t kMaxBootAttempts = 3U;

/// @brief Boot Environment slot role selected by the pre-kernel boot loader.
/// @satisfies REQ-ID-011-03
enum class BootSlotRole : uint8_t {
    /// @brief Zero value indicating no healthy slot matched.
    None = 0U,
    /// @brief One-shot trial upgrade subvolume evaluated before active.
    Trial = 1U,
    /// @brief Primary default active boot subvolume.
    Active = 2U,
    /// @brief Known-good fallback boot subvolume.
    Fallback = 3U,
};

/// @brief Outcome codes emitted by Boot Environment selection.
/// @satisfies REQ-ID-011-03
enum class BootSelectStatus : uint8_t {
    /// @brief A verified healthy Boot Environment subvolume matched.
    Selected = 0U,
    /// @brief Boot pins violated non-zero active or armed trial rules.
    InvalidPins = 1U,
    /// @brief All configured trial, active, and fallback slots failed health checks.
    AllEnvironmentsFailed = 2U,
};

/// @brief Pinned subvolume identifiers guiding trial-to-active-to-fallback boot selection.
/// @satisfies REQ-ID-011-03
struct BootEnvPins {
    /// @brief Optional one-shot trial subvolume identifier.
    cow::SubvolumeId trialSubvolume { };
    /// @brief Required primary active boot subvolume identifier.
    cow::SubvolumeId activeSubvolume { };
    /// @brief Optional known-good fallback boot subvolume identifier.
    cow::SubvolumeId fallbackSubvolume { };
    /// @brief True while the one-shot trial slot awaits evaluation.
    bool trialArmed { false };
};

/// @brief Selection result reporting chosen subvolume, role, generation, and root digest.
/// @satisfies REQ-ID-011-03
struct BootSelection {
    /// @brief Terminal selection status code.
    BootSelectStatus status { BootSelectStatus::AllEnvironmentsFailed };
    /// @brief Role of the selected Boot Environment slot.
    BootSlotRole chosenRole { BootSlotRole::None };
    /// @brief Selected `64`-bit subvolume identifier.
    cow::SubvolumeId subvolumeId { };
    /// @brief Root generation recorded inside the subvolume root directory.
    uint64_t generation { 0ULL };
    /// @brief Root `256`-bit `BLAKE3` digest bound to the selected subvolume.
    security::Digest256 rootDigest { };
    /// @brief Number of distinct candidate environments tested (`0..3`).
    uint32_t attemptsTried { 0U };
    /// @brief True when this selection consumed an armed one-shot trial pin.
    bool trialConsumed { false };
};

/// @brief Validate non-zero active pin and optional armed trial pin invariants.
/// @satisfies REQ-ID-011-03
/// @param pins Boot Environment pin configuration.
/// @return True when `activeSubvolume` and any armed `trialSubvolume` are non-zero.
[[nodiscard]] constexpr bool isValidBootEnvPins(const BootEnvPins& pins) noexcept
{
    if (pins.activeSubvolume.value == 0ULL) {
        return false;
    }
    if (pins.trialArmed && (pins.trialSubvolume.value == 0ULL)) {
        return false;
    }
    return true;
}

/// @brief Map one Boot Environment slot role to its caller-reported verification health.
/// @satisfies REQ-ID-011-03
/// @param role Candidate slot role.
/// @param trialHealthy True when the trial subvolume passed integrity checks.
/// @param activeHealthy True when the active subvolume passed integrity checks.
/// @param fallbackHealthy True when the fallback subvolume passed integrity checks.
/// @return True when `role` is healthy and eligible for boot.
[[nodiscard]] constexpr bool isRoleHealthy(
    BootSlotRole role, bool trialHealthy, bool activeHealthy, bool fallbackHealthy) noexcept
{
    switch (role) {
    case BootSlotRole::Trial:
        return trialHealthy;
    case BootSlotRole::Active:
        return activeHealthy;
    case BootSlotRole::Fallback:
        return fallbackHealthy;
    default:
        return false;
    }
}

/// @brief Select the first healthy Boot Environment following `Trial -> Active -> Fallback`.
/// @satisfies REQ-ID-011-03
/// @param tree Subvolume root directory locating candidate roots.
/// @param ioPins Boot Environment pins; disarms `trialArmed` once tried.
/// @param trialHealthy True when trial kernel and root passed verification.
/// @param activeHealthy True when active kernel and root passed verification.
/// @param fallbackHealthy True when fallback kernel and root passed verification.
/// @return `BootSelection` naming the winning slot or `AllEnvironmentsFailed`.
// clean-allow: CC-004
[[nodiscard]] constexpr BootSelection selectBootSubvolume(const cow::SubvolumeRootTree& tree, BootEnvPins& ioPins,
    bool trialHealthy, bool activeHealthy, bool fallbackHealthy) noexcept
{
    BootSelection out { };
    if (!isValidBootEnvPins(ioPins)) {
        out.status = BootSelectStatus::InvalidPins;
        return out;
    }
    const BootSlotRole roles[kMaxBootAttempts] = { BootSlotRole::Trial, BootSlotRole::Active, BootSlotRole::Fallback };
    const cow::SubvolumeId ids[kMaxBootAttempts]
        = { ioPins.trialSubvolume, ioPins.activeSubvolume, ioPins.fallbackSubvolume };
    const bool armed[kMaxBootAttempts] = { ioPins.trialArmed, true, ioPins.fallbackSubvolume.value != 0ULL };
    for (size_t i = 0U; i < kMaxBootAttempts; ++i) {
        if (!armed[i]) {
            continue;
        }
        bool duplicate = false;
        for (size_t prev = 0U; prev < i; ++prev) {
            if (armed[prev] && (ids[prev].value == ids[i].value)) {
                duplicate = true;
            }
        }
        if (duplicate) {
            continue;
        }
        if (roles[i] == BootSlotRole::Trial) {
            ioPins.trialArmed = false;
            out.trialConsumed = true;
        }
        ++out.attemptsTried;
        cow::SubvolumeRootEntry rootEntry { };
        if (cow::findRoot(tree, ids[i], rootEntry) != cow::SubvolumeStatus::Ok) {
            continue;
        }
        if (!isRoleHealthy(roles[i], trialHealthy, activeHealthy, fallbackHealthy)) {
            continue;
        }
        out.status      = BootSelectStatus::Selected;
        out.chosenRole  = roles[i];
        out.subvolumeId = ids[i];
        out.generation  = rootEntry.generation;
        out.rootDigest  = rootEntry.rootDigest;
        return out;
    }
    out.status = BootSelectStatus::AllEnvironmentsFailed;
    return out;
}

/// @brief Candidate kernel image specification and destination buffer for verified boot selection.
/// @satisfies REQ-ID-011-03
struct BootEnvCandidate {
    /// @brief Expected kernel artefact layout and Merkle digests for this slot.
    BootArtefactSpec kernelSpec { };
    /// @brief Destination buffer receiving verified executable bytes.
    uint8_t* outImage { nullptr };
    /// @brief Byte capacity of `outImage`.
    size_t outCapacity { 0U };
};

/// @brief Select the first slot whose kernel passes real Merkle and digest verification.
/// @satisfies REQ-ID-011-03
/// @tparam Reader Const read-only `UEFI` firmware block reader type.
/// @param reader Const read-only firmware reader instance.
/// @param media Partition-bounded firmware media descriptor.
/// @param tree Subvolume root directory locating candidate roots.
/// @param ioPins Boot Environment pins; disarms `trialArmed` once tried.
/// @param candidates Per-role (`Trial`, `Active`, `Fallback`) kernel load descriptors.
/// @return `BootSelection` naming the winning verified slot or `AllEnvironmentsFailed`.
template <typename Reader>
// clean-allow: CC-001, CC-004
[[nodiscard]] inline BootSelection selectVerifiedBootSubvolume(const Reader& reader,
    const FirmwareMediaDescriptor& media, const cow::SubvolumeRootTree& tree, BootEnvPins& ioPins,
    const BootEnvCandidate (&candidates)[kMaxBootAttempts]) noexcept
{
    BootSelection out { };
    if (!isValidBootEnvPins(ioPins)) {
        out.status = BootSelectStatus::InvalidPins;
        return out;
    }
    const BootSlotRole roles[kMaxBootAttempts] = { BootSlotRole::Trial, BootSlotRole::Active, BootSlotRole::Fallback };
    const cow::SubvolumeId ids[kMaxBootAttempts]
        = { ioPins.trialSubvolume, ioPins.activeSubvolume, ioPins.fallbackSubvolume };
    const bool armed[kMaxBootAttempts] = { ioPins.trialArmed, true, ioPins.fallbackSubvolume.value != 0ULL };
    for (size_t i = 0U; i < kMaxBootAttempts; ++i) {
        if (!armed[i]) {
            continue;
        }
        bool duplicate = false;
        for (size_t prev = 0U; prev < i; ++prev) {
            if (armed[prev] && (ids[prev].value == ids[i].value)) {
                duplicate = true;
            }
        }
        if (duplicate) {
            continue;
        }
        if (roles[i] == BootSlotRole::Trial) {
            ioPins.trialArmed = false;
            out.trialConsumed = true;
        }
        ++out.attemptsTried;
        cow::SubvolumeRootEntry rootEntry { };
        if (cow::findRoot(tree, ids[i], rootEntry) != cow::SubvolumeStatus::Ok) {
            continue;
        }
        if ((candidates[i].kernelSpec.subvolumeId != ids[i].value)
            || (candidates[i].kernelSpec.kind != BootArtefactKind::KernelElf)) {
            continue;
        }
        uint32_t rootDigestOr = 0U;
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            rootDigestOr |= static_cast<uint32_t>(rootEntry.rootDigest.bytes[b]);
        }
        if ((rootEntry.rootBlockIdx == 0ULL) || (rootDigestOr == 0U)) {
            continue;
        }
        const LoadedArtefactSummary loaded = loadVerifiedArtefact(
            reader, media, candidates[i].kernelSpec, candidates[i].outImage, candidates[i].outCapacity);
        if (!loaded.executableReady) {
            continue;
        }
        out.status      = BootSelectStatus::Selected;
        out.chosenRole  = roles[i];
        out.subvolumeId = ids[i];
        out.generation  = rootEntry.generation;
        out.rootDigest  = rootEntry.rootDigest;
        return out;
    }
    out.status = BootSelectStatus::AllEnvironmentsFailed;
    return out;
}

} // namespace ironduke::boot
