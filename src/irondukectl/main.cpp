#include "ironduke/cli/AccessibleDiagnostics.hpp"
#include "ironduke/cli/CommandRouter.hpp"

#include <cstdio>
#include <cstdlib>

namespace {

/// @brief Minimal `FILE*`-backed block transport used by the host `irondukectl` tool.
struct HostFileBackend {
    /// @brief Open binary image handle.
    std::FILE* fp { nullptr };
    /// @brief Total logical `512 B` sectors exposed by the image file.
    uint64_t totalSectors { 0ULL };
};

/// @brief Read `count` sectors from `backend` at logical block address `lba`.
uint32_t hostReadBackend(
    const HostFileBackend& backend, uint64_t lba, uint32_t count, uint8_t* dst, size_t len) noexcept
{
    const size_t need = static_cast<size_t>(count) * static_cast<size_t>(ironduke::disk::kSectorBytes);
    if ((backend.fp == nullptr) || (len < need)) {
        return 0U;
    }
    const long off = static_cast<long>(lba * static_cast<uint64_t>(ironduke::disk::kSectorBytes));
    if (std::fseek(backend.fp, off, SEEK_SET) != 0) {
        return 0U;
    }
    const size_t got = std::fread(dst, 1U, need, backend.fp);
    return (got == need) ? count : 0U;
}

/// @brief Read `count` sectors from `HostFileBackend` at logical block address `lba`.
uint32_t hostReadSectors(void* ctx, uint64_t lba, uint32_t count, uint8_t* dst, size_t len) noexcept
{
    return (ctx == nullptr) ? 0U : hostReadBackend(*static_cast<const HostFileBackend*>(ctx), lba, count, dst, len);
}

/// @brief Write `count` sectors into `backend` at logical block address `lba`.
uint32_t hostWriteBackend(
    const HostFileBackend& backend, uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept
{
    const size_t need = static_cast<size_t>(count) * static_cast<size_t>(ironduke::disk::kSectorBytes);
    if ((backend.fp == nullptr) || (len < need)) {
        return 0U;
    }
    const long off = static_cast<long>(lba * static_cast<uint64_t>(ironduke::disk::kSectorBytes));
    if (std::fseek(backend.fp, off, SEEK_SET) != 0) {
        return 0U;
    }
    const size_t put = std::fwrite(src, 1U, need, backend.fp);
    return (put == need) ? count : 0U;
}

/// @brief Write `count` sectors into `HostFileBackend` at logical block address `lba`.
uint32_t hostWriteSectors(void* ctx, uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept
{
    return (ctx == nullptr) ? 0U : hostWriteBackend(*static_cast<const HostFileBackend*>(ctx), lba, count, src, len);
}

/// @brief Flush pending stdio writes on `backend`.
bool hostFlushBackend(const HostFileBackend& backend) noexcept
{
    return (backend.fp != nullptr) && (std::fflush(backend.fp) == 0);
}

/// @brief Flush pending stdio writes on `HostFileBackend`.
bool hostFlush(void* ctx) noexcept
{
    return (ctx != nullptr) && hostFlushBackend(*static_cast<const HostFileBackend*>(ctx));
}

/// @brief Open or create an image file and attach it to `adapter`.
void openImageAdapter(
    const ironduke::cli::ParsedArgs& args, HostFileBackend& backend, ironduke::ipc::BlkIpcAdapter& adapter) noexcept
{
    if (args.targetPath == nullptr) {
        return;
    }
    const bool createNew = (args.command == ironduke::cli::CliCommand::Mkfs);
    backend.fp           = std::fopen(args.targetPath, createNew ? "w+b" : "r+b");
    if (backend.fp == nullptr) {
        return;
    }
    if (createNew) {
        const uint64_t imageBytes = args.totalBlocks * static_cast<uint64_t>(ironduke::disk::kBlockBytes);
        const uint8_t zero        = 0U;
        if ((std::fseek(backend.fp, static_cast<long>(imageBytes - 1ULL), SEEK_SET) != 0)
            || (std::fwrite(&zero, 1U, 1U, backend.fp) != 1U) || (std::fflush(backend.fp) != 0)) {
            if (std::fclose(backend.fp) != 0) {
                backend.fp = nullptr;
            }
            backend.fp = nullptr;
            return;
        }
        backend.totalSectors = args.totalBlocks * ironduke::disk::kSectorsPerBlockU64;
    } else if (std::fseek(backend.fp, 0L, SEEK_END) == 0) {
        const long sz        = std::ftell(backend.fp);
        backend.totalSectors = (sz > 0L) ? (static_cast<uint64_t>(sz) / ironduke::disk::kSectorBytes) : 0ULL;
    } else {
        backend.totalSectors = 0ULL;
    }
    adapter.ctx          = &backend;
    adapter.totalSectors = backend.totalSectors;
    adapter.readFn       = &hostReadSectors;
    adapter.writeFn      = &hostWriteSectors;
    adapter.flushFn      = &hostFlush;
    adapter.connected    = (backend.totalSectors >= ironduke::disk::kMinDeviceSectors);
}

} // namespace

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
    if (args.command == ironduke::cli::CliCommand::Help) {
        std::puts(ironduke::cli::helpSummaryText());
        return 0;
    }
    if (args.command == ironduke::cli::CliCommand::Version) {
        std::puts(ironduke::cli::licenceNoticeText());
        return 0;
    }
    HostFileBackend backend { };
    ironduke::ipc::BlkIpcAdapter adapter { };
    openImageAdapter(args, backend, adapter);
    ironduke::cli::DiagnosticRecord diag { };
    ironduke::ipc::BlkIpcAdapter* const ptr    = adapter.connected ? &adapter : nullptr;
    const ironduke::cli::IronDukeExitCode code = ironduke::cli::executeCommand(args, ptr, diag);
    if ((backend.fp != nullptr) && (std::fclose(backend.fp) != 0)) {
        return static_cast<int>(ironduke::cli::IronDukeExitCode::StorageFault);
    }
    char outBuf[ironduke::cli::kMaxDiagOutputBytes] { };
    size_t outLen = 0U;
    const bool ok = (args.mode == ironduke::cli::OutputMode::Json)
        ? ironduke::cli::renderJson(diag, outBuf, outLen)
        : ironduke::cli::renderPlainText(diag, outBuf, outLen, monochrome);
    if (!ok) {
        return static_cast<int>(ironduke::cli::IronDukeExitCode::StorageFault);
    }
    std::fputs(outBuf, stdout);
    return static_cast<int>(code);
}
