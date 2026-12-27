#include "ironduke/cli/AccessibleDiagnostics.hpp"
#include "ironduke/cli/CommandRouter.hpp"

#include <cstdio>
#include <cstdlib>

/// @brief Execute the `irondukectl` command-line entrypoint with accessible output.
/// @satisfies REQ-ID-010-01
/// @param argc Argument count passed by the host or `VictoriOS` runtime.
/// @param argv Argument vector passed by the host or `VictoriOS` runtime.
/// @return Structured `IronDukeExitCode` converted to process status.
int main(int argc, char** argv)
{
    const ironduke::cli::ParsedArgs args = ironduke::cli::parseArgs(argc, argv);
    const char* noColorEnv               = std::getenv("NO_COLOR");
    const bool monochrome                = ironduke::cli::shouldDisableColour(noColorEnv, args.noColour);
    static_cast<void>(monochrome);

    if (args.command == ironduke::cli::CliCommand::Help) {
        std::puts(ironduke::cli::helpSummaryText());
        return 0;
    }
    if (args.command == ironduke::cli::CliCommand::Version) {
        std::puts(ironduke::cli::licenceNoticeText());
        return 0;
    }
    ironduke::cli::DiagnosticRecord diag { };
    const ironduke::cli::IronDukeExitCode code = ironduke::cli::dispatchCommand(args, diag);
    char outBuf[ironduke::cli::kMaxDiagOutputBytes] { };
    size_t outLen = 0U;
    const bool ok = (args.mode == ironduke::cli::OutputMode::Json)
        ? ironduke::cli::renderJson(diag, outBuf, outLen)
        : ironduke::cli::renderPlainText(diag, outBuf, outLen);
    if (!ok) {
        return static_cast<int>(ironduke::cli::IronDukeExitCode::StorageFault);
    }
    std::fputs(outBuf, stdout);
    return static_cast<int>(code);
}
