#pragma once

#include <stddef.h>
#include <stdint.h>

/// @brief Operator command routing, rootless image formatting, accessible diagnostics, exit codes, and conformance.
namespace ironduke::cli {

/// @brief Deterministic exit code taxonomy emitted by `irondukectl` (`0..4`).
/// @satisfies REQ-ID-010-04
enum class IronDukeExitCode : uint8_t {
    /// @brief Operation completed without errors.
    Ok = 0U,
    /// @brief Invalid command flags, arguments, or usage syntax.
    UsageError = 1U,
    /// @brief Cryptographic digest, authentication tag, or chain verification failed.
    IntegrityError = 2U,
    /// @brief Concurrent state conflict, lock refusal, or existing entry collision.
    ConflictError = 3U,
    /// @brief Storage capacity, disconnected device, or flush barrier failure.
    StorageFault = 4U,
};

/// @brief High-level operation outcomes mapped onto `IronDukeExitCode`.
/// @satisfies REQ-ID-010-04
enum class CliOutcomeKind : uint8_t {
    /// @brief Command succeeded cleanly.
    Success = 0U,
    /// @brief Caller supplied malformed or missing arguments.
    BadUsage = 1U,
    /// @brief Integrity check, digest, or authentication tag failed.
    ChecksumMismatch = 2U,
    /// @brief Operation conflicted with current snapshot, lock, or path state.
    StateConflict = 3U,
    /// @brief Underlying storage device reported an I/O or space fault.
    DeviceFault = 4U,
};

/// @brief Return true when `rawCode` lies within the defined exit code range (`0..4`).
/// @satisfies REQ-ID-010-04
/// @param rawCode Candidate numeric exit code.
/// @return True for exit codes `0` through `4`.
[[nodiscard]] constexpr bool isValidExitCode(uint8_t rawCode) noexcept
{
    return rawCode <= static_cast<uint8_t>(IronDukeExitCode::StorageFault);
}

/// @brief Map a command outcome deterministically onto exit codes `0` through `4`.
/// @satisfies REQ-ID-010-04
/// @param outcome High-level operation outcome.
/// @return Deterministic `IronDukeExitCode` value (`0..4`).
[[nodiscard]] constexpr IronDukeExitCode classifyOutcome(CliOutcomeKind outcome) noexcept
{
    switch (outcome) {
    case CliOutcomeKind::Success:
        return IronDukeExitCode::Ok;
    case CliOutcomeKind::BadUsage:
        return IronDukeExitCode::UsageError;
    case CliOutcomeKind::ChecksumMismatch:
        return IronDukeExitCode::IntegrityError;
    case CliOutcomeKind::StateConflict:
        return IronDukeExitCode::ConflictError;
    case CliOutcomeKind::DeviceFault:
        return IronDukeExitCode::StorageFault;
    default:
        return IronDukeExitCode::UsageError;
    }
}

/// @brief Return a plain-text British English label describing `code`.
/// @satisfies REQ-ID-010-04
/// @param code Classified exit code.
/// @return Static null-terminated description string.
[[nodiscard]] constexpr const char* exitCodeLabel(IronDukeExitCode code) noexcept
{
    switch (code) {
    case IronDukeExitCode::Ok:
        return "ok";
    case IronDukeExitCode::UsageError:
        return "usage-error";
    case IronDukeExitCode::IntegrityError:
        return "integrity-error";
    case IronDukeExitCode::ConflictError:
        return "conflict-error";
    case IronDukeExitCode::StorageFault:
        return "storage-fault";
    default:
        return "usage-error";
    }
}

} // namespace ironduke::cli
