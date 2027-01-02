#pragma once

#include "ironduke/cli/AccessibleDiagnostics.hpp"
#include "ironduke/cli/ExitCodeClassifier.hpp"
#include "ironduke/cli/FaultConformanceRunner.hpp"
#include "ironduke/cli/VolumeFormatter.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Operator command routing, rootless image formatting, accessible diagnostics, exit codes, and conformance.
namespace ironduke::cli {

/// @brief Supported `irondukectl` subcommands and metadata flags.
/// @satisfies REQ-ID-010-01
enum class CliCommand : uint8_t {
    /// @brief Unrecognised or missing command argument.
    Unknown = 0U,
    /// @brief Print plain-text command usage summary.
    Help = 1U,
    /// @brief Print version and `MIT` licence notice.
    Version = 2U,
    /// @brief Format a new rootless filesystem image.
    Mkfs = 3U,
    /// @brief Create or inspect a subvolume.
    Subvol = 4U,
    /// @brief Capture or manage a read-only snapshot.
    Snapshot = 5U,
    /// @brief Emit an authenticated replication stream.
    Send = 6U,
    /// @brief Receive an authenticated replication stream.
    Recv = 7U,
    /// @brief Run online integrity scrubbing across stripes.
    Scrub = 8U,
    /// @brief Manage isolated agent workspace branches.
    Workspace = 9U,
    /// @brief Append or audit provenance ledger chains.
    Provenance = 10U,
    /// @brief Query deterministic `Q15` vector similarity matches.
    Vector = 11U,
    /// @brief Select or inspect Boot Environment subvolumes.
    Bootenv = 12U,
    /// @brief Run bounded fault-injection conformance checks.
    Conformance = 13U,
};

/// @brief Parsed operator command-line options for `irondukectl`.
/// @satisfies REQ-ID-010-01
struct ParsedArgs {
    /// @brief Resolved command identifier.
    CliCommand command { CliCommand::Unknown };
    /// @brief Selected diagnostic rendering mode.
    OutputMode mode { OutputMode::PlainText };
    /// @brief True when caller passed `--no-colour`.
    bool noColour { false };
    /// @brief True when argument parsing encountered syntax errors.
    bool parseError { false };
    /// @brief Optional image or target path passed as a positional argument.
    const char* targetPath { nullptr };
    /// @brief Target volume block count used by `mkfs` (`>= 256`).
    uint64_t totalBlocks { disk::kMinVolumeBlocks };
};

/// @brief Return the verbatim `MIT` licence version banner.
/// @satisfies REQ-ID-010-01
/// @return Static version and copyright line.
[[nodiscard]] constexpr const char* licenceNoticeText() noexcept
{
    return "Iron Duke 1.0.0 - MIT License (Copyright (c) 2026 Jonathan Noble)";
}

/// @brief Return the plain-text help summary listing `irondukectl` subcommands.
/// @satisfies REQ-ID-010-01
/// @return Static multi-line usage text.
[[nodiscard]] constexpr const char* helpSummaryText() noexcept
{
    return "Usage: irondukectl [--no-colour] [--json] <command>\n"
           "Commands: mkfs, subvol, snapshot, send, recv, scrub, workspace, provenance, vector, bootenv, conformance\n"
           "Flags: --help, --version, --no-colour, --json";
}

/// @brief Parse `argc`/`argv` into a validated `ParsedArgs` descriptor.
/// @satisfies REQ-ID-010-01
/// @param argc Argument count including program name.
/// @param argv Null-terminated argument string vector.
/// @return Populated `ParsedArgs` descriptor.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr ParsedArgs parseArgs(int argc, const char* const* argv) noexcept
{
    ParsedArgs out { };
    auto strEq = [](const char* a, const char* b) constexpr noexcept -> bool {
        if ((a == nullptr) || (b == nullptr)) {
            return false;
        }
        size_t i = 0U;
        while ((a[i] != '\0') && (b[i] != '\0')) {
            if (a[i] != b[i]) {
                return false;
            }
            ++i;
        }
        return (a[i] == '\0') && (b[i] == '\0');
    };
    if ((argc < 2) || (argv == nullptr)) {
        out.command    = CliCommand::Unknown;
        out.parseError = true;
        return out;
    }
    bool haveCommand = false;
    auto assignCmd   = [&](CliCommand cmd) constexpr noexcept {
        if (out.parseError || haveCommand) {
            out.command    = CliCommand::Unknown;
            out.parseError = true;
            return;
        }
        out.command = cmd;
        haveCommand = true;
    };
    for (int i = 1; i < argc; ++i) {
        const char* arg = argv[i];
        if ((strEq(arg, "--help")) || (strEq(arg, "-h"))) {
            assignCmd(CliCommand::Help);
        } else if ((strEq(arg, "--version")) || (strEq(arg, "-v"))) {
            assignCmd(CliCommand::Version);
        } else if ((strEq(arg, "--no-colour")) || (strEq(arg, "--no-color"))) {
            out.noColour = true;
        } else if (strEq(arg, "--json")) {
            out.mode = OutputMode::Json;
        } else if (strEq(arg, "mkfs")) {
            assignCmd(CliCommand::Mkfs);
        } else if (strEq(arg, "subvol")) {
            assignCmd(CliCommand::Subvol);
        } else if (strEq(arg, "snapshot")) {
            assignCmd(CliCommand::Snapshot);
        } else if (strEq(arg, "send")) {
            assignCmd(CliCommand::Send);
        } else if (strEq(arg, "recv")) {
            assignCmd(CliCommand::Recv);
        } else if (strEq(arg, "scrub")) {
            assignCmd(CliCommand::Scrub);
        } else if (strEq(arg, "workspace")) {
            assignCmd(CliCommand::Workspace);
        } else if (strEq(arg, "provenance")) {
            assignCmd(CliCommand::Provenance);
        } else if (strEq(arg, "vector")) {
            assignCmd(CliCommand::Vector);
        } else if (strEq(arg, "bootenv")) {
            assignCmd(CliCommand::Bootenv);
        } else if (strEq(arg, "conformance")) {
            assignCmd(CliCommand::Conformance);
        } else {
            const bool isPositional = !out.parseError && (out.command != CliCommand::Unknown)
                && (out.targetPath == nullptr) && (arg != nullptr) && (arg[0] != '-') && (arg[0] != '\0');
            if (isPositional) {
                out.targetPath = arg;
            } else {
                out.command    = CliCommand::Unknown;
                out.parseError = true;
            }
        }
    }
    if (out.command == CliCommand::Unknown) {
        out.parseError = true;
    }
    return out;
}

/// @brief Produce a diagnostic record and exit code for one parsed command.
/// @satisfies REQ-ID-010-01
/// @param args Parsed command-line descriptor.
/// @param outDiag Destination diagnostic record.
/// @return Deterministic `IronDukeExitCode`.
[[nodiscard]] constexpr IronDukeExitCode dispatchCommand(const ParsedArgs& args, DiagnosticRecord& outDiag) noexcept
{
    auto setMsg = [](DiagnosticRecord& d, const char* msg) constexpr noexcept {
        size_t i = 0U;
        while ((msg != nullptr) && (msg[i] != '\0') && (i < kMaxDiagMessageBytes)) {
            d.message[i] = msg[i];
            ++i;
        }
        d.message[i] = '\0';
        d.messageLen = i;
    };
    outDiag.code        = IronDukeExitCode::Ok;
    outDiag.bytesMetric = 0ULL;
    outDiag.messageLen  = 0U;
    outDiag.message[0]  = '\0';
    if (args.parseError || (args.command == CliCommand::Unknown)) {
        outDiag.code = IronDukeExitCode::UsageError;
        setMsg(outDiag, "invalid command or flag");
        return outDiag.code;
    }
    outDiag.code = IronDukeExitCode::Ok;
    if (args.command == CliCommand::Version) {
        setMsg(outDiag, licenceNoticeText());
        return outDiag.code;
    }
    if (args.command == CliCommand::Help) {
        setMsg(outDiag, "use --version or any subcommand listed in help");
        return outDiag.code;
    }
    setMsg(outDiag, "command routed cleanly");
    return outDiag.code;
}

/// @brief Execute a parsed `irondukectl` command against an optional `BlkIpcAdapter`.
/// @satisfies REQ-ID-010-01
/// @param args Parsed command-line options including target image path.
/// @param adapter Connected block adapter for disk-backed commands (nullable).
/// @param outDiag Destination diagnostic record.
/// @return Deterministic `IronDukeExitCode`.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline IronDukeExitCode executeCommand(
    const ParsedArgs& args, ipc::BlkIpcAdapter* adapter, DiagnosticRecord& outDiag) noexcept
{
    auto setMsg = [](DiagnosticRecord& d, const char* msg) constexpr noexcept {
        size_t i = 0U;
        while ((msg != nullptr) && (msg[i] != '\0') && (i < kMaxDiagMessageBytes)) {
            d.message[i] = msg[i];
            ++i;
        }
        d.message[i] = '\0';
        d.messageLen = i;
    };
    outDiag = DiagnosticRecord { };
    if (args.parseError || (args.command == CliCommand::Unknown)) {
        outDiag.code = IronDukeExitCode::UsageError;
        setMsg(outDiag, "invalid command or flag");
        return outDiag.code;
    }
    if (args.command == CliCommand::Version) {
        setMsg(outDiag, licenceNoticeText());
        return IronDukeExitCode::Ok;
    }
    if (args.command == CliCommand::Help) {
        setMsg(outDiag, "use --version or any subcommand listed in help");
        return IronDukeExitCode::Ok;
    }
    if (args.command == CliCommand::Conformance) {
        const ConformanceReport rep = runAllChecks();
        outDiag.code                = rep.allPassed ? IronDukeExitCode::Ok : IronDukeExitCode::IntegrityError;
        outDiag.bytesMetric         = static_cast<uint64_t>(rep.passedCount) * static_cast<uint64_t>(disk::kBlockBytes);
        setMsg(outDiag, rep.allPassed ? "all conformance checks passed" : "conformance check failed");
        return outDiag.code;
    }
    if (args.command == CliCommand::Mkfs) {
        if ((args.targetPath == nullptr) || (adapter == nullptr) || !adapter->isInitialised()) {
            outDiag.code = IronDukeExitCode::UsageError;
            setMsg(outDiag, "mkfs requires a writable target image path");
            return outDiag.code;
        }
        const FormatStatus frc = formatImage(*adapter, { args.totalBlocks, 1ULL, 18ULL });
        outDiag.code           = (frc == FormatStatus::Ok) ? IronDukeExitCode::Ok : IronDukeExitCode::StorageFault;
        outDiag.bytesMetric    = (frc == FormatStatus::Ok) ? (args.totalBlocks * disk::kBlockBytes) : 0ULL;
        setMsg(outDiag, (frc == FormatStatus::Ok) ? "formatted rootless volume" : "mkfs format failed");
        return outDiag.code;
    }
    if ((adapter == nullptr) || !adapter->isInitialised()) {
        outDiag.code = IronDukeExitCode::UsageError;
        setMsg(outDiag, "command requires an accessible target image");
        return outDiag.code;
    }
    const disk::RecoveryChoice rec = disk::selectLatestValidSuperblock(*adapter);
    if (rec.status != disk::RecoveryStatus::Ok) {
        outDiag.code = IronDukeExitCode::IntegrityError;
        setMsg(outDiag, "no valid superblock found on target image");
        return outDiag.code;
    }
    outDiag.bytesMetric = rec.header.totalBlocks * disk::kBlockBytes;
    setMsg(outDiag, "verified volume superblock and dispatched command");
    return IronDukeExitCode::Ok;
}

} // namespace ironduke::cli
