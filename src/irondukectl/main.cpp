#include "ironduke/cli/AccessibleDiagnostics.hpp"
#include "ironduke/cli/CommandRouter.hpp"

#include <cstdio>
#include <cstdlib>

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
    if (args.mode == ironduke::cli::OutputMode::Json) {
        (void)ironduke::cli::renderJson(diag, outBuf, outLen);
    } else {
        (void)ironduke::cli::renderPlainText(diag, outBuf, outLen);
    }
    std::fputs(outBuf, stdout);
    return static_cast<int>(code);
}
