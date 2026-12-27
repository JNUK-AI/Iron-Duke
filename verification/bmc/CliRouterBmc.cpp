// @esbmc-extra-flags: --unwind 132
#include "ironduke/cli/CommandRouter.hpp"
#include "ironduke/cli/ExitCodeClassifier.hpp"
#include "ironduke/cli/FaultConformanceRunner.hpp"
#include "ironduke/cli/VolumeFormatter.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned char __VERIFIER_nondet_uchar(void);

using ironduke::cli::classifyOutcome;
using ironduke::cli::CliCommand;
using ironduke::cli::CliOutcomeKind;
using ironduke::cli::DiagnosticRecord;
using ironduke::cli::dispatchCommand;
using ironduke::cli::IronDukeExitCode;
using ironduke::cli::isValidExitCode;
using ironduke::cli::ParsedArgs;

int main()
{
    const unsigned char rawOutcome = __VERIFIER_nondet_uchar();
    if (rawOutcome <= 4U) {
        const IronDukeExitCode mapped = classifyOutcome(static_cast<CliOutcomeKind>(rawOutcome));
        assert(isValidExitCode(static_cast<uint8_t>(mapped)));
    }
    ParsedArgs args { };
    args.command = CliCommand::Version;
    DiagnosticRecord diag { };
    assert(dispatchCommand(args, diag) == IronDukeExitCode::Ok);

    args.command    = CliCommand::Unknown;
    args.parseError = true;
    assert(dispatchCommand(args, diag) == IronDukeExitCode::UsageError);

    assert(ironduke::cli::kTarBlockBytes == 512U);
    assert(ironduke::cli::kMaxImportEntries == 32U);
    assert(ironduke::cli::kConformanceCheckCount == 5U);
    assert(ironduke::cli::runTornWriteCheck());
    ironduke::ipc::BlkIpcAdapter disc { };
    assert(ironduke::cli::formatImage(disc, { 256ULL, 1ULL, 18ULL }) == ironduke::cli::FormatStatus::DeviceFault);
    assert(ironduke::cli::formatImage(disc, { 256ULL, 1ULL, 254ULL }) == ironduke::cli::FormatStatus::InvalidArgs);
    ironduke::posix::MutableNamespace bmcNs { };
    ironduke::posix::InodeId bmcLeaf { };
    const char badDot[2] = { '.', '.' };
    assert(!ironduke::cli::ensureTarPath(bmcNs, badDot, 2U, ironduke::posix::PosixNodeKind::Regular, bmcLeaf));

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
