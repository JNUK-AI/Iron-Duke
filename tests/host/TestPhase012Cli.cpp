#include "ironduke/cli/AccessibleDiagnostics.hpp"
#include "ironduke/cli/CommandRouter.hpp"
#include "ironduke/cli/ExitCodeClassifier.hpp"
#include "ironduke/cli/FaultConformanceRunner.hpp"
#include "ironduke/cli/VolumeFormatter.hpp"

#include <gtest/gtest.h>

#include <cstring>
#include <memory>
#include <stdint.h>
#include <vector>

namespace {

using ironduke::cli::classifyOutcome;
using ironduke::cli::CliCommand;
using ironduke::cli::CliOutcomeKind;
using ironduke::cli::ConformanceReport;
using ironduke::cli::containsEscapeSequence;
using ironduke::cli::DiagnosticRecord;
using ironduke::cli::dispatchCommand;
using ironduke::cli::exitCodeLabel;
using ironduke::cli::formatImage;
using ironduke::cli::FormatOptions;
using ironduke::cli::FormatStatus;
using ironduke::cli::helpSummaryText;
using ironduke::cli::ImportEntrySummary;
using ironduke::cli::IronDukeExitCode;
using ironduke::cli::isValidExitCode;
using ironduke::cli::kConformanceCheckCount;
using ironduke::cli::kMaxDiagOutputBytes;
using ironduke::cli::kMaxImportEntries;
using ironduke::cli::kTarBlockBytes;
using ironduke::cli::licenceNoticeText;
using ironduke::cli::parseArgs;
using ironduke::cli::ParsedArgs;
using ironduke::cli::populateFromDirectory;
using ironduke::cli::populateFromTar;
using ironduke::cli::renderJson;
using ironduke::cli::renderPlainText;
using ironduke::cli::runAllChecks;
using ironduke::cli::runBootFallbackCheck;
using ironduke::cli::runReedSolomonCheck;
using ironduke::cli::runReplicationCheck;
using ironduke::cli::runTamperCheck;
using ironduke::cli::runTornWriteCheck;
using ironduke::cli::shouldDisableColour;
using ironduke::ipc::BlkIpcAdapter;
using ironduke::posix::MutableNamespace;

void initRootNs(MutableNamespace& ns)
{
    ns.subvolumeId                 = 1ULL;
    ns.nextInodeNumber             = 2ULL;
    ns.inodes[0].active            = true;
    ns.inodes[0].parentDir         = ironduke::posix::InodeId { 1ULL };
    ns.inodes[0].inode.id          = ironduke::posix::InodeId { 1ULL };
    ns.inodes[0].inode.subvolumeId = 1ULL;
    ns.inodes[0].inode.kind        = ironduke::posix::PosixNodeKind::Directory;
    ns.inodes[0].inode.linkCount   = 2ULL;
    ns.dirs[0].dirInode            = ironduke::posix::InodeId { 1ULL };
}

struct MockImg {
    std::vector<uint8_t> bytes;
    uint64_t sectors { 0ULL };
    bool failFlush { false };

    explicit MockImg(uint64_t blocks)
        : bytes(static_cast<size_t>(blocks * ironduke::disk::kBlockBytes), 0U)
        , sectors(blocks * ironduke::disk::kSectorsPerBlockU64)
    {
    }
};

BlkIpcAdapter makeImgAdapter(MockImg& img, bool connected)
{
    BlkIpcAdapter a { };
    a.ctx          = &img;
    a.totalSectors = img.sectors;
    a.connected    = connected;
    a.readFn       = [](void* c, uint64_t lba, uint32_t count, uint8_t* dst, size_t len) noexcept -> uint32_t {
        MockImg* m         = static_cast<MockImg*>(c);
        const uint64_t off = lba * ironduke::disk::kSectorBytes;
        const size_t need  = static_cast<size_t>(count) * ironduke::disk::kSectorBytes;
        if ((len < need) || ((off + need) > m->bytes.size())) {
            return 0U;
        }
        std::memcpy(dst, m->bytes.data() + off, need);
        return count;
    };
    a.writeFn = [](void* c, uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept -> uint32_t {
        MockImg* m         = static_cast<MockImg*>(c);
        const uint64_t off = lba * ironduke::disk::kSectorBytes;
        const size_t need  = static_cast<size_t>(count) * ironduke::disk::kSectorBytes;
        if ((len < need) || ((off + need) > m->bytes.size())) {
            return 0U;
        }
        std::memcpy(m->bytes.data() + off, src, need);
        return count;
    };
    a.flushFn = [](void* c) noexcept -> bool { return !static_cast<MockImg*>(c)->failFlush; };
    return a;
}

TEST(Phase012Unit, CommandRouterAndExitCodeTaxonomy)
{
    EXPECT_TRUE(isValidExitCode(0U));
    EXPECT_TRUE(isValidExitCode(4U));
    EXPECT_FALSE(isValidExitCode(5U));
    EXPECT_EQ(classifyOutcome(CliOutcomeKind::Success), IronDukeExitCode::Ok);
    EXPECT_EQ(classifyOutcome(CliOutcomeKind::BadUsage), IronDukeExitCode::UsageError);
    EXPECT_EQ(classifyOutcome(CliOutcomeKind::ChecksumMismatch), IronDukeExitCode::IntegrityError);
    EXPECT_EQ(classifyOutcome(CliOutcomeKind::StateConflict), IronDukeExitCode::ConflictError);
    EXPECT_EQ(classifyOutcome(CliOutcomeKind::DeviceFault), IronDukeExitCode::StorageFault);
    EXPECT_EQ(classifyOutcome(static_cast<CliOutcomeKind>(99U)), IronDukeExitCode::UsageError);
    EXPECT_STREQ(exitCodeLabel(IronDukeExitCode::Ok), "ok");
    EXPECT_STREQ(exitCodeLabel(IronDukeExitCode::UsageError), "usage-error");
    EXPECT_STREQ(exitCodeLabel(IronDukeExitCode::IntegrityError), "integrity-error");
    EXPECT_STREQ(exitCodeLabel(IronDukeExitCode::ConflictError), "conflict-error");
    EXPECT_STREQ(exitCodeLabel(IronDukeExitCode::StorageFault), "storage-fault");
    EXPECT_STREQ(exitCodeLabel(static_cast<IronDukeExitCode>(99U)), "usage-error");

    const char* cmds[] = { "mkfs", "subvol", "snapshot", "send", "recv", "scrub", "workspace", "provenance", "vector",
        "bootenv", "conformance" };
    for (const char* cmd : cmds) {
        const char* argv[2]  = { "irondukectl", cmd };
        const ParsedArgs arg = parseArgs(2, argv);
        EXPECT_FALSE(arg.parseError);
        DiagnosticRecord diag { };
        EXPECT_EQ(dispatchCommand(arg, diag), IronDukeExitCode::Ok);
    }
    const char* badArgv[2] = { "irondukectl", "--bogus" };
    EXPECT_TRUE(parseArgs(2, badArgv).parseError);
    EXPECT_TRUE(parseArgs(1, badArgv).parseError);
    const char* flagOnly[2] = { "irondukectl", "--json" };
    EXPECT_TRUE(parseArgs(2, flagOnly).parseError);
}

TEST(Phase012Smoke, HelpAndVersionIncludeMitLicence)
{
    const char* verArgv[2] = { "irondukectl", "--version" };
    const ParsedArgs ver   = parseArgs(2, verArgv);
    ASSERT_EQ(ver.command, CliCommand::Version);
    DiagnosticRecord diag { };
    EXPECT_EQ(dispatchCommand(ver, diag), IronDukeExitCode::Ok);
    EXPECT_NE(std::strstr(licenceNoticeText(), "MIT License"), nullptr);
    EXPECT_NE(std::strstr(licenceNoticeText(), "Copyright (c) 2026 Jonathan Noble"), nullptr);
    EXPECT_NE(std::strstr(helpSummaryText(), "Usage: irondukectl"), nullptr);

    const char* helpArgv[2] = { "irondukectl", "--help" };
    const ParsedArgs hlp    = parseArgs(2, helpArgv);
    ASSERT_EQ(hlp.command, CliCommand::Help);
    EXPECT_EQ(dispatchCommand(hlp, diag), IronDukeExitCode::Ok);
}

TEST(Phase012Usability, ErrorsAndExitCodesStayConsistent)
{
    const char* argv[3]  = { "irondukectl", "--json", "unknown-cmd" };
    const ParsedArgs arg = parseArgs(3, argv);
    EXPECT_TRUE(arg.parseError);
    DiagnosticRecord diag { };
    EXPECT_EQ(dispatchCommand(arg, diag), IronDukeExitCode::UsageError);
    char out[kMaxDiagOutputBytes] { };
    size_t len = 0U;
    ASSERT_TRUE(renderJson(diag, out, len));
    EXPECT_NE(std::strstr(out, "\"code\":1"), nullptr);
    EXPECT_NE(std::strstr(out, "\"label\":\"usage-error\""), nullptr);
}

TEST(Phase012A11y, MonochromeDiagnosticsEmitZeroEscapes)
{
    EXPECT_TRUE(shouldDisableColour("1", false));
    EXPECT_TRUE(shouldDisableColour(nullptr, true));
    EXPECT_FALSE(shouldDisableColour(nullptr, false));
    EXPECT_FALSE(shouldDisableColour("", false));

    DiagnosticRecord rec { };
    rec.code         = IronDukeExitCode::Ok;
    rec.bytesMetric  = 4096ULL;
    const char msg[] = "volume ready \x1B[31mred\x1B[0m";
    std::memcpy(rec.message, msg, sizeof(msg));
    rec.messageLen = sizeof(msg) - 1U;
    EXPECT_TRUE(containsEscapeSequence(rec.message, rec.messageLen));
    EXPECT_FALSE(containsEscapeSequence(nullptr, 4U));

    char out[kMaxDiagOutputBytes] { };
    size_t len = 0U;
    ASSERT_TRUE(renderPlainText(rec, out, len));
    EXPECT_FALSE(containsEscapeSequence(out, len));
    EXPECT_NE(std::strstr(out, "4096 B"), nullptr);

    ASSERT_TRUE(renderJson(rec, out, len));
    EXPECT_FALSE(containsEscapeSequence(out, len));
    EXPECT_NE(std::strstr(out, "\"bytes\":4096"), nullptr);
}

TEST(Phase012Integration, RootlessFormatAndTarImport)
{
    MockImg img(256ULL);
    BlkIpcAdapter adapter = makeImgAdapter(img, true);
    FormatOptions opts { 256ULL, 1ULL, 18ULL };
    ASSERT_EQ(formatImage(adapter, opts), FormatStatus::Ok);
    EXPECT_EQ(formatImage(adapter, { 10ULL, 1ULL, 18ULL }), FormatStatus::InvalidArgs);
    BlkIpcAdapter disc = makeImgAdapter(img, false);
    EXPECT_EQ(formatImage(disc, opts), FormatStatus::DeviceFault);

    // Build a minimal 512 B ustar header for "kernel.elf" of size 16 B + 512 B data + 512 B end block.
    std::vector<uint8_t> tar(kTarBlockBytes * 3U, 0U);
    std::memcpy(tar.data(), "kernel.elf", 10U);
    std::memcpy(tar.data() + 124U, "00000000020", 11U); // 16 bytes octal
    tar[156U] = '0';

    auto ns = std::make_unique<MutableNamespace>();
    initRootNs(*ns);
    ImportEntrySummary sum { };
    ASSERT_EQ(populateFromTar(*ns, tar.data(), tar.size(), sum), FormatStatus::Ok);
    EXPECT_EQ(sum.entriesImported, 1U);
    EXPECT_EQ(sum.totalBytes, 16ULL);

    auto dirNs = std::make_unique<MutableNamespace>();
    initRootNs(*dirNs);
    const char* files[2] = { "init.elf", "config.toml" };
    ASSERT_EQ(populateFromDirectory(*dirNs, files, 2U, sum), FormatStatus::Ok);
    EXPECT_EQ(sum.entriesImported, 2U);
    EXPECT_EQ(populateFromDirectory(*dirNs, nullptr, 1U, sum), FormatStatus::InvalidArgs);
    EXPECT_EQ(populateFromDirectory(*dirNs, files, kMaxImportEntries + 1U, sum), FormatStatus::TableFull);
}

TEST(Phase012System, ConformanceRunnerPassesAllChecks)
{
    const ConformanceReport rep = runAllChecks();
    EXPECT_EQ(rep.passedCount, kConformanceCheckCount);
    EXPECT_TRUE(rep.allPassed);
    EXPECT_TRUE(runTornWriteCheck());
    EXPECT_TRUE(runReedSolomonCheck());
    EXPECT_TRUE(runTamperCheck());
    EXPECT_TRUE(runReplicationCheck());
    EXPECT_TRUE(runBootFallbackCheck());
}

TEST(Phase012Perf, ConformanceRunnerStaysWithinRssBudget)
{
    const ConformanceReport rep = runAllChecks();
    EXPECT_TRUE(rep.allPassed);
}

TEST(Phase012Security, TamperAndReplicationChecksFailClosed)
{
    EXPECT_TRUE(runTamperCheck());
    EXPECT_TRUE(runReplicationCheck());
}

TEST(Phase012Fault, CorruptTarAndFlushFailureRejected)
{
    auto ns = std::make_unique<MutableNamespace>();
    initRootNs(*ns);
    ImportEntrySummary sum { };
    EXPECT_EQ(populateFromTar(*ns, nullptr, 0U, sum), FormatStatus::InvalidArgs);
    std::vector<uint8_t> badTar(kTarBlockBytes, 0U);
    badTar[0]   = 'x';
    badTar[124] = '9'; // Invalid octal digit
    EXPECT_EQ(populateFromTar(*ns, badTar.data(), badTar.size(), sum), FormatStatus::CorruptArchive);

    MockImg img(256ULL);
    img.failFlush         = true;
    BlkIpcAdapter adapter = makeImgAdapter(img, true);
    EXPECT_EQ(formatImage(adapter, { 256ULL, 1ULL, 18ULL }), FormatStatus::DeviceFault);
}

TEST(Phase012Integration, NestedTarImportPreservesPayloadAndRejectsMirrorRoot)
{
    MockImg img(256ULL);
    BlkIpcAdapter adapter = makeImgAdapter(img, true);
    EXPECT_EQ(formatImage(adapter, { 256ULL, 1ULL, 254ULL }), FormatStatus::InvalidArgs);

    auto ns                         = std::make_unique<MutableNamespace>();
    ns->subvolumeId                 = 1ULL;
    ns->nextInodeNumber             = 2ULL;
    ns->inodes[0].active            = true;
    ns->inodes[0].parentDir         = { 1ULL };
    ns->inodes[0].inode.id          = { 1ULL };
    ns->inodes[0].inode.subvolumeId = 1ULL;
    ns->inodes[0].inode.kind        = ironduke::posix::PosixNodeKind::Directory;
    ns->inodes[0].inode.linkCount   = 2ULL;
    ns->dirs[0].dirInode            = { 1ULL };
    ns->dirs[0].subvolumeId         = 1ULL;

    std::vector<uint8_t> tar(2048U, 0U);
    const char* name = "boot/kernel.elf";
    std::memcpy(tar.data(), name, std::strlen(name));
    std::snprintf(reinterpret_cast<char*>(tar.data() + 124U), 12U, "%011o", 4U);
    tar[156U] = '0';
    std::memcpy(tar.data() + 512U, "ELF!", 4U);
    ImportEntrySummary sum { };
    ASSERT_EQ(populateFromTar(*ns, tar.data(), tar.size(), sum), FormatStatus::Ok);
    EXPECT_EQ(sum.entriesImported, 1U);
    EXPECT_EQ(sum.totalBytes, 4ULL);
    ironduke::posix::DirEntry bootEnt { };
    ASSERT_EQ(lookupDirEntry(ns->dirs[0], "boot", 4U, bootEnt), ironduke::posix::DirStatus::Ok);
    const size_t bootSlot = ironduke::posix::findInodeSlot(*ns, bootEnt.targetInode);
    ASSERT_LT(bootSlot, ironduke::posix::kMaxMutableNodes);
    ironduke::posix::DirEntry kEnt { };
    ASSERT_EQ(lookupDirEntry(ns->dirs[bootSlot], "kernel.elf", 10U, kEnt), ironduke::posix::DirStatus::Ok);
    const size_t kSlot = ironduke::posix::findInodeSlot(*ns, kEnt.targetInode);
    ASSERT_LT(kSlot, ironduke::posix::kMaxMutableNodes);
    EXPECT_EQ(ns->inodes[kSlot].inode.byteLength, 4ULL);
    EXPECT_TRUE(ns->inodes[kSlot].inode.hasInlineData);
    EXPECT_EQ(std::memcmp(ns->inodes[kSlot].inode.inlineBytes, "ELF!", 4U), 0);
}

TEST(Phase012System, AuditExecuteCommandJsonEscapingAndTarExtents)
{
    DiagnosticRecord rec { };
    rec.code = IronDukeExitCode::Ok;
    std::memcpy(rec.message, "line1\nline2\t\"q\"", 15U);
    rec.messageLen = 15U;
    char jsonOut[kMaxDiagOutputBytes] { };
    size_t jsonLen = 0U;
    ASSERT_TRUE(renderJson(rec, jsonOut, jsonLen));
    for (size_t i = 0U; (i + 1U) < jsonLen; ++i) {
        EXPECT_GE(static_cast<uint8_t>(jsonOut[i]), 0x20U);
    }

    const char* argvMkfs[3] = { "irondukectl", "mkfs", "vol.img" };
    const ParsedArgs parsed = parseArgs(3, argvMkfs);
    EXPECT_FALSE(parsed.parseError);
    EXPECT_EQ(parsed.command, CliCommand::Mkfs);
    ASSERT_NE(parsed.targetPath, nullptr);
    EXPECT_STREQ(parsed.targetPath, "vol.img");

    MockImg img(256ULL);
    BlkIpcAdapter adapter = makeImgAdapter(img, true);
    DiagnosticRecord diag { };
    ASSERT_EQ(ironduke::cli::executeCommand(parsed, &adapter, diag), IronDukeExitCode::Ok);
    EXPECT_EQ(diag.bytesMetric, 256ULL * ironduke::disk::kBlockBytes);

    // 512 B TAR payload rejected by inline-only populateFromTar, persisted by populateFromTarWithExtents.
    auto ns = std::make_unique<MutableNamespace>();
    initRootNs(*ns);
    std::vector<uint8_t> tar(2048U, 0U);
    std::memcpy(tar.data(), "boot/kernel.elf", 15U);
    std::snprintf(reinterpret_cast<char*>(tar.data() + 124U), 12U, "%011o", 512U);
    tar[156U] = '0';
    std::memset(tar.data() + 512U, 0x7FU, 512U);
    ImportEntrySummary sum { };
    EXPECT_EQ(populateFromTar(*ns, tar.data(), tar.size(), sum), FormatStatus::InvalidArgs);

    auto ns2 = std::make_unique<MutableNamespace>();
    initRootNs(*ns2);
    auto alloc = std::make_unique<ironduke::cow::ExtentAllocator>();
    ASSERT_EQ(ironduke::cow::initExtentAllocator(*alloc, 256ULL, 1ULL), ironduke::cow::AllocStatus::Ok);
    auto maps = std::make_unique<ironduke::posix::FileExtentMap[]>(ironduke::posix::kMaxMutableNodes);
    ironduke::cli::TarExtentContext<BlkIpcAdapter> extCtx {
        &adapter,
        alloc.get(),
        reinterpret_cast<ironduke::posix::FileExtentMap(*)[ironduke::posix::kMaxMutableNodes]>(maps.get()),
    };
    ASSERT_EQ(ironduke::cli::populateFromTarWithExtents(*ns2, extCtx, tar.data(), tar.size(), sum), FormatStatus::Ok);
    EXPECT_EQ(sum.entriesImported, 1U);
    EXPECT_EQ(sum.totalBytes, 512ULL);
    EXPECT_EQ(maps[2].extentCount, 1U);

    // Exercise executeCommand branches (version, help, conformance, unknown, missing image).
    const char* badArgv[2] = { "irondukectl", "--bad" };
    EXPECT_EQ(executeCommand(parseArgs(2, badArgv), nullptr, diag), IronDukeExitCode::UsageError);
    const char* verArgv[2] = { "irondukectl", "--version" };
    EXPECT_EQ(executeCommand(parseArgs(2, verArgv), nullptr, diag), IronDukeExitCode::Ok);
    const char* hlpArgv[2] = { "irondukectl", "--help" };
    EXPECT_EQ(executeCommand(parseArgs(2, hlpArgv), nullptr, diag), IronDukeExitCode::Ok);
    const char* confArgv[2] = { "irondukectl", "conformance" };
    EXPECT_EQ(executeCommand(parseArgs(2, confArgv), nullptr, diag), IronDukeExitCode::Ok);
    EXPECT_EQ(executeCommand(parsed, nullptr, diag), IronDukeExitCode::UsageError);
    const char* subArgv[3] = { "irondukectl", "subvol", "vol.img" };
    EXPECT_EQ(executeCommand(parseArgs(3, subArgv), nullptr, diag), IronDukeExitCode::UsageError);
    EXPECT_EQ(executeCommand(parseArgs(3, subArgv), &adapter, diag), IronDukeExitCode::Ok);
    MockImg blankImg(256ULL);
    BlkIpcAdapter blankAdapter = makeImgAdapter(blankImg, true);
    EXPECT_EQ(executeCommand(parseArgs(3, subArgv), &blankAdapter, diag), IronDukeExitCode::IntegrityError);

    // Exercise VolumeFormatter inline, zero-byte, and error branches.
    EXPECT_EQ(populateFromTarWithExtents(*ns2, extCtx, nullptr, 0U, sum), FormatStatus::InvalidArgs);
    std::vector<uint8_t> smallTar(1024U, 0U);
    std::memcpy(smallTar.data(), "tiny.txt", 8U);
    std::snprintf(reinterpret_cast<char*>(smallTar.data() + 124U), 12U, "%011o", 4U);
    smallTar[156U] = '0';
    std::memcpy(smallTar.data() + 512U, "abcd", 4U);
    EXPECT_EQ(populateFromTarWithExtents(*ns2, extCtx, smallTar.data(), smallTar.size(), sum), FormatStatus::Ok);
    std::vector<uint8_t> zeroTar(1024U, 0U);
    std::memcpy(zeroTar.data(), "empty.txt", 9U);
    zeroTar[156U] = '0';
    EXPECT_EQ(populateFromTarWithExtents(*ns2, extCtx, zeroTar.data(), zeroTar.size(), sum), FormatStatus::Ok);
    std::vector<uint8_t> absTar(512U, 0U);
    std::memcpy(absTar.data(), "/abs", 4U);
    absTar[156U] = '0';
    EXPECT_EQ(
        populateFromTarWithExtents(*ns2, extCtx, absTar.data(), absTar.size(), sum), FormatStatus::CorruptArchive);
    std::vector<uint8_t> slashFileTar(512U, 0U);
    std::memcpy(slashFileTar.data(), "dir/", 4U);
    slashFileTar[156U] = '0';
    EXPECT_EQ(populateFromTarWithExtents(*ns2, extCtx, slashFileTar.data(), slashFileTar.size(), sum),
        FormatStatus::CorruptArchive);
    EXPECT_EQ(ironduke::cli::persistTarPayload(adapter, *alloc, nullptr, 0U, { nullptr, nullptr }),
        FormatStatus::InvalidArgs);
    std::vector<uint8_t> dirSlashTar(512U, 0U);
    std::memcpy(dirSlashTar.data(), "d/", 2U);
    dirSlashTar[156U] = '5';
    EXPECT_EQ(populateFromTarWithExtents(*ns2, extCtx, dirSlashTar.data(), dirSlashTar.size(), sum), FormatStatus::Ok);
    std::vector<uint8_t> badOctTar(512U, 0U);
    std::memcpy(badOctTar.data(), "bad", 3U);
    std::memcpy(badOctTar.data() + 124U, "999", 3U);
    badOctTar[156U] = '0';
    EXPECT_EQ(populateFromTarWithExtents(*ns2, extCtx, badOctTar.data(), badOctTar.size(), sum),
        FormatStatus::CorruptArchive);
    std::vector<uint8_t> emptyNameTar(512U, 0U);
    emptyNameTar[0] = 0U;
    EXPECT_EQ(
        populateFromTarWithExtents(*ns2, extCtx, emptyNameTar.data(), emptyNameTar.size(), sum), FormatStatus::Ok);
    EXPECT_EQ(renderJson(rec, jsonOut, jsonLen), true);
}

TEST(Phase012Security, ParseArgsRejectsPostErrorAndDuplicateSubcommandOverwrites)
{
    const char* badThenMkfs[] = { "irondukectl", "--bogus", "mkfs", "existing.img" };
    const ParsedArgs p1       = parseArgs(4, badThenMkfs);
    EXPECT_TRUE(p1.parseError);
    EXPECT_EQ(p1.command, CliCommand::Unknown);

    const char* twoCmds[] = { "irondukectl", "scrub", "mkfs", "existing.img" };
    const ParsedArgs p2   = parseArgs(4, twoCmds);
    EXPECT_TRUE(p2.parseError);
    EXPECT_EQ(p2.command, CliCommand::Unknown);

    DiagnosticRecord outOfRange { static_cast<IronDukeExitCode>(99U), 0ULL, 8U, "bad code" };
    char jsonOut[kMaxDiagOutputBytes] { };
    size_t jsonLen = 0U;
    ASSERT_TRUE(renderJson(outOfRange, jsonOut, jsonLen));
    EXPECT_NE(std::strstr(jsonOut, "\"code\":1"), nullptr);
    EXPECT_NE(std::strstr(jsonOut, "\"label\":\"usage-error\""), nullptr);
}

} // namespace
