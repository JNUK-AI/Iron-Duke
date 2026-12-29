#pragma once

#include "ironduke/disk/BlockDeviceContract.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Dedicated Ring-3 server opcodes, shared-buffer framing, block adapters, SMP dispatch, and lifecycle.
namespace ironduke::ipc {

/// @brief Sector count per logical `4096 B` block (`8` sectors).
inline constexpr uint32_t kBlkTransferSectors = 8U;

/// @brief Maximum `blk.elf` `IPC` payload byte ceiling (`7680 B`).
inline constexpr size_t kBlkMaxTransferBytes = disk::kMaxIpcTransferBytes;

/// @brief Adapter presenting a `blk.elf` callback transport as a `disk::BlockDevice`.
/// @satisfies REQ-ID-009-03
struct BlkIpcAdapter final {
    /// @brief Opaque transport context passed to each callback.
    void* ctx { nullptr };
    /// @brief Total logical `512 B` sectors exposed by the backing device.
    uint64_t totalSectors { 0ULL };
    /// @brief Callback reading `count` sectors starting at `lba`.
    uint32_t (*readFn)(void*, uint64_t, uint32_t, uint8_t*, size_t) noexcept { nullptr };
    /// @brief Callback writing `count` sectors starting at `lba`.
    uint32_t (*writeFn)(void*, uint64_t, uint32_t, const uint8_t*, size_t) noexcept { nullptr };
    /// @brief Callback issuing an explicit cache flush barrier.
    bool (*flushFn)(void*) noexcept { nullptr };
    /// @brief True while `blk.elf` remains attached and ready.
    bool connected { false };
    /// @brief Count of flush barriers propagated to `blk.elf`.
    uint64_t flushesIssued { 0ULL };

    /// @brief Return true when the `blk.elf` transport is connected and complete.
    /// @satisfies REQ-ID-009-03
    [[nodiscard]] bool isInitialised() const noexcept
    {
        return connected && (readFn != nullptr) && (writeFn != nullptr) && (flushFn != nullptr);
    }

    /// @brief Return total logical `512 B` sectors exposed by `blk.elf`.
    /// @satisfies REQ-ID-009-03
    [[nodiscard]] uint64_t sectorCount() const noexcept
    {
        return totalSectors;
    }

    /// @brief Return logical sector size (`512 B`).
    /// @satisfies REQ-ID-009-03
    [[nodiscard]] uint32_t sectorBytes() const noexcept
    {
        return disk::kSectorBytes;
    }

    /// @brief Read `count` sectors while enforcing the `7680 B` `IPC` ceiling.
    /// @satisfies REQ-ID-009-03
    /// @param lba Starting logical sector index.
    /// @param count Number of `512 B` sectors to read.
    /// @param dst Destination byte buffer.
    /// @param len Capacity of `dst` in bytes.
    /// @return Sectors read (`0` on rejection or disconnect).
    [[nodiscard]] uint32_t readSectors(uint64_t lba, uint32_t count, uint8_t* dst, size_t len) noexcept
    {
        const size_t need = static_cast<size_t>(count) * static_cast<size_t>(disk::kSectorBytes);
        if (!isInitialised() || (dst == nullptr) || (count == 0U) || (lba >= totalSectors)
            || (static_cast<uint64_t>(count) > (totalSectors - lba)) || (need > kBlkMaxTransferBytes) || (len < need)) {
            return 0U;
        }
        return readFn(ctx, lba, count, dst, len);
    }

    /// @brief Write `count` sectors while enforcing the `7680 B` `IPC` ceiling.
    /// @satisfies REQ-ID-009-03
    /// @param lba Starting logical sector index.
    /// @param count Number of `512 B` sectors to write.
    /// @param src Source byte buffer.
    /// @param len Length of `src` in bytes.
    /// @return Sectors written (`0` on rejection or disconnect).
    [[nodiscard]] uint32_t writeSectors(uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept
    {
        const size_t need = static_cast<size_t>(count) * static_cast<size_t>(disk::kSectorBytes);
        if (!isInitialised() || (src == nullptr) || (count == 0U) || (lba >= totalSectors)
            || (static_cast<uint64_t>(count) > (totalSectors - lba)) || (need > kBlkMaxTransferBytes) || (len < need)) {
            return 0U;
        }
        return writeFn(ctx, lba, count, src, len);
    }

    /// @brief Forward an explicit flush barrier to `blk.elf`.
    /// @satisfies REQ-ID-009-03
    /// @return True when `blk.elf` confirms durability.
    [[nodiscard]] bool flush() noexcept
    {
        if (!isInitialised()) {
            return false;
        }
        ++flushesIssued;
        return flushFn(ctx);
    }
};

static_assert(disk::BlockDevice<BlkIpcAdapter>, "BlkIpcAdapter must satisfy disk::BlockDevice");

/// @brief Read one `4096 B` block as eight `512 B` sectors via `blk.elf`.
/// @satisfies REQ-ID-009-03
/// @param adapter Connected `BlkIpcAdapter` instance.
/// @param blockIdx Target logical `4096 B` block address.
/// @param outBuf Destination `4096 B` block buffer.
/// @return `disk::TransferStatus::Ok` or fail-closed transfer error.
[[nodiscard]] inline disk::TransferStatus readBlockIpc(
    BlkIpcAdapter& adapter, disk::BlockIndex blockIdx, disk::BlockBuffer& outBuf) noexcept
{
    if (!adapter.isInitialised()) {
        return disk::TransferStatus::InvalidDevice;
    }
    return disk::readBlock(adapter, blockIdx, outBuf);
}

/// @brief Write one `4096 B` block as eight `512 B` sectors via `blk.elf`.
/// @satisfies REQ-ID-009-03
/// @param adapter Connected `BlkIpcAdapter` instance.
/// @param blockIdx Target logical `4096 B` block address.
/// @param inBuf Source `4096 B` block buffer.
/// @return `disk::TransferStatus::Ok` or fail-closed transfer error.
[[nodiscard]] inline disk::TransferStatus writeBlockIpc(
    BlkIpcAdapter& adapter, disk::BlockIndex blockIdx, const disk::BlockBuffer& inBuf) noexcept
{
    if (!adapter.isInitialised()) {
        return disk::TransferStatus::InvalidDevice;
    }
    return disk::writeBlock(adapter, blockIdx, inBuf);
}

/// @brief Propagate an explicit cache flush barrier to `blk.elf`.
/// @satisfies REQ-ID-009-03
/// @param adapter Connected `BlkIpcAdapter` instance.
/// @return True when `blk.elf` confirms durability.
[[nodiscard]] inline bool flushIpc(BlkIpcAdapter& adapter) noexcept
{
    if (!adapter.isInitialised()) {
        return false;
    }
    return adapter.flush();
}

} // namespace ironduke::ipc
