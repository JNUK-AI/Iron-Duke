#pragma once

#include "ironduke/disk/BlockDeviceContract.hpp"
#include "ironduke/disk/DiskGeometry.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Atomic disk geometry, sector transport, superblock ring, commits, and mount recovery.
namespace ironduke::disk {

/// @brief Count of contiguous `512 B` sectors mapped to one `4096 B` block.
inline constexpr uint32_t kSectorsPerBlock = 8U;

/// @brief Maximum `512 B` sectors permitted per `VictoriOS` `blk.elf` transfer.
inline constexpr uint32_t kMaxIpcSectors = 15U;

/// @brief Maximum byte count permitted per `VictoriOS` `blk.elf` transfer (`7680 B`).
inline constexpr uint64_t kMaxIpcTransferBytes = 7680ULL;

static_assert((static_cast<uint64_t>(kSectorsPerBlock) * static_cast<uint64_t>(kSectorBytes)) == kBlockBytes,
    "Eight 512 B sectors must equal 4096 B");
static_assert(kBlockBytes <= kMaxIpcTransferBytes, "One logical block must fit inside 7680 B");

/// @brief Status codes returned by block-to-sector transport calls.
/// @satisfies REQ-ID-001-03
enum class TransferStatus : uint8_t {
    /// @brief All eight contiguous sectors transferred cleanly.
    Ok = 0U,
    /// @brief Backing block device rejected geometry validation.
    InvalidDevice = 1U,
    /// @brief Target block index fell outside volume bounds.
    OutOfRange = 2U,
    /// @brief Transfer exceeded the `7680 B` `IPC` ceiling.
    ExceedsTransferLimit = 3U,
    /// @brief Backing device returned fewer than eight sectors or an I/O fault.
    PartialOrIoError = 4U,
};

/// @brief Fixed `4096 B` aligned transfer buffer representing one logical block.
/// @satisfies REQ-ID-001-03
struct BlockBuffer {
    /// @brief Raw bytes holding one `4096 B` filesystem block.
    uint8_t bytes[kBlockBytes] { };
};

static_assert(sizeof(BlockBuffer) == 4096U, "BlockBuffer must equal 4096 B");

/// @brief Compute the starting `512 B` `LBA` for `index` without overflow.
/// @satisfies REQ-ID-001-03
/// @param geometry Target volume capacity descriptor.
/// @param index Target logical `4096 B` block index.
/// @param outLba Destination starting `LBA` updated on success.
/// @return `TransferStatus::Ok` when `index` maps cleanly inside `geometry`.
[[nodiscard]] constexpr TransferStatus computeBlockStartLba(
    const VolumeGeometry& geometry, BlockIndex index, uint64_t& outLba) noexcept
{
    if (!validateBlockIndex(geometry, index)) {
        return TransferStatus::OutOfRange;
    }
    if (index.value > (UINT64_MAX / kSectorsPerBlockU64)) {
        return TransferStatus::OutOfRange;
    }
    outLba = index.value * kSectorsPerBlockU64;
    return TransferStatus::Ok;
}

/// @brief Read one `4096 B` block as eight contiguous `512 B` sectors from `dev`.
/// @satisfies REQ-ID-001-03
/// @tparam Dev Block device adapter satisfying `BlockDevice`.
/// @param dev Target storage device instance.
/// @param index Logical block index to read.
/// @param outBuffer Destination `4096 B` block buffer.
/// @return `TransferStatus::Ok` when all eight sectors complete cleanly.
template <BlockDevice Dev>
[[nodiscard]] TransferStatus readBlock(Dev& dev, BlockIndex index, BlockBuffer& outBuffer) noexcept
{
    const DeviceGeometry devGeom { dev.sectorCount(), dev.sectorBytes(), dev.isInitialised() };
    VolumeGeometry volGeom { };
    if (deriveVolumeGeometry(devGeom, volGeom) != DeviceStatus::Ok) {
        return TransferStatus::InvalidDevice;
    }
    uint64_t startLba          = 0ULL;
    const TransferStatus lbaRc = computeBlockStartLba(volGeom, index, startLba);
    if (lbaRc != TransferStatus::Ok) {
        return lbaRc;
    }
    if (kBlockBytes > kMaxIpcTransferBytes) {
        return TransferStatus::ExceedsTransferLimit;
    }
    const uint32_t sectorsRead
        = dev.readSectors(startLba, kSectorsPerBlock, outBuffer.bytes, static_cast<size_t>(kBlockBytes));
    if (sectorsRead != kSectorsPerBlock) {
        return TransferStatus::PartialOrIoError;
    }
    return TransferStatus::Ok;
}

/// @brief Write one `4096 B` block as eight contiguous `512 B` sectors to `dev`.
/// @satisfies REQ-ID-001-03
/// @tparam Dev Block device adapter satisfying `BlockDevice`.
/// @param dev Target storage device instance.
/// @param index Logical block index to write.
/// @param buffer Source `4096 B` block buffer.
/// @return `TransferStatus::Ok` when all eight sectors complete cleanly.
template <BlockDevice Dev>
[[nodiscard]] TransferStatus writeBlock(Dev& dev, BlockIndex index, const BlockBuffer& buffer) noexcept
{
    const DeviceGeometry devGeom { dev.sectorCount(), dev.sectorBytes(), dev.isInitialised() };
    VolumeGeometry volGeom { };
    if (deriveVolumeGeometry(devGeom, volGeom) != DeviceStatus::Ok) {
        return TransferStatus::InvalidDevice;
    }
    uint64_t startLba          = 0ULL;
    const TransferStatus lbaRc = computeBlockStartLba(volGeom, index, startLba);
    if (lbaRc != TransferStatus::Ok) {
        return lbaRc;
    }
    if (kBlockBytes > kMaxIpcTransferBytes) {
        return TransferStatus::ExceedsTransferLimit;
    }
    const uint32_t sectorsWritten
        = dev.writeSectors(startLba, kSectorsPerBlock, buffer.bytes, static_cast<size_t>(kBlockBytes));
    if (sectorsWritten != kSectorsPerBlock) {
        return TransferStatus::PartialOrIoError;
    }
    return TransferStatus::Ok;
}

} // namespace ironduke::disk
