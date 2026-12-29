#include "ironduke/cli/AccessibleDiagnostics.hpp"
#include "ironduke/cli/ExitCodeClassifier.hpp"
#include "ironduke/cli/VolumeFormatter.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > 0U) {
        const ironduke::cli::CliOutcomeKind okind = static_cast<ironduke::cli::CliOutcomeKind>(data[0] % 5U);
        const ironduke::cli::IronDukeExitCode ec  = ironduke::cli::classifyOutcome(okind);
        assert(ironduke::cli::isValidExitCode(static_cast<uint8_t>(ec)));

        ironduke::cli::DiagnosticRecord rec { };
        rec.code        = ec;
        rec.bytesMetric = static_cast<uint64_t>(size);
        const size_t n  = (size < ironduke::cli::kMaxDiagMessageBytes) ? size : ironduke::cli::kMaxDiagMessageBytes;
        for (size_t i = 0U; i < n; ++i) {
            rec.message[i] = (data[i] == 0U) ? ' ' : static_cast<char>(data[i]);
        }
        rec.message[n] = '\0';
        rec.messageLen = n;
        char out[ironduke::cli::kMaxDiagOutputBytes] { };
        size_t outLen = 0U;
        if (ironduke::cli::renderPlainText(rec, out, outLen)) {
            assert(!ironduke::cli::containsEscapeSequence(out, outLen));
        }
        if (ironduke::cli::renderJson(rec, out, outLen)) {
            assert(!ironduke::cli::containsEscapeSequence(out, outLen));
            for (size_t i = 0U; (i + 1U) < outLen; ++i) {
                assert(static_cast<uint8_t>(out[i]) >= 0x20U);
            }
        }
    }

    ironduke::posix::MutableNamespace ns { };
    ns.subvolumeId               = 1ULL;
    ns.nextInodeNumber           = 2ULL;
    ns.inodes[0].active          = true;
    ns.inodes[0].parentDir       = ironduke::posix::InodeId { 1ULL };
    ns.inodes[0].inode.id        = ironduke::posix::InodeId { 1ULL };
    ns.inodes[0].inode.kind      = ironduke::posix::PosixNodeKind::Directory;
    ns.inodes[0].inode.linkCount = 2ULL;
    ns.dirs[0].dirInode          = ironduke::posix::InodeId { 1ULL };
    ironduke::cli::ImportEntrySummary sum { };
    const ironduke::cli::FormatStatus rc = ironduke::cli::populateFromTar(ns, data, size, sum);
    if (rc == ironduke::cli::FormatStatus::Ok) {
        assert(sum.entriesImported <= ironduke::cli::kMaxImportEntries);
    }
    return 0;
}
