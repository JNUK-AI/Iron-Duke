#pragma once

#include "ironduke/disk/DiskGeometry.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Atomic disk geometry, sector transport, superblock ring, commits, and mount recovery.
namespace ironduke::disk {

/// @brief Required logical hardware sector size in bytes.
inline constexpr uint32_t kSectorBytes = 512U;

/// @brief Number of `512 B` logical sectors forming one `4096 B` block.
inline constexpr uint64_t kSectorsPerBlockU64 = 8ULL;

/// @brief Minimum supported device capacity in `512 B` sectors (`1 MB`).
inline constexpr uint64_t kMinDeviceSectors = kMinVolumeBlocks * kSectorsPerBlockU64;

/// @brief Maximum supported device capacity in `512 B` sectors (`256 TB`).
inline constexpr uint64_t kMaxDeviceSectors = kMaxVolumeBlocks * kSectorsPerBlockU64;

/// @brief Validation status codes returned by block device geometry checks.
/// @satisfies REQ-ID-001-02
enum class DeviceStatus : uint8_t {
    /// @brief Device geometry satisfies all `Iron Duke` requirements.
    Ok = 0U,
    /// @brief Device reported an uninitialised state.
    NotInitialised = 1U,
    /// @brief Logical sector size differs from `512 B`.
    InvalidSectorSize = 2U,
    /// @brief Total capacity falls below `1 MB`.
    CapacityTooSmall = 3U,
    /// @brief Total capacity exceeds `256 TB`.
    CapacityTooLarge = 4U,
};

/// @brief Snapshot of logical device sector geometry and readiness.
/// @satisfies REQ-ID-001-02
struct DeviceGeometry {
    /// @brief Total count of addressable logical sectors.
    uint64_t sectorCount { 0ULL };
    /// @brief Logical sector width in bytes (`512 B` required).
    uint32_t sectorBytes { 0U };
    /// @brief True after successful device initialisation.
    bool initialised { false };
};

/// @brief Freestanding concept matching identical types without host `STL` headers.
/// @tparam Lhs First candidate type.
/// @tparam Rhs Second candidate type.
/// @satisfies REQ-ID-001-02
template <typename Lhs, typename Rhs>
concept SameType = __is_same(Lhs, Rhs);

/// @brief Concept defining a freestanding `512 B` sector block device.
/// @tparam Dev Concrete storage adapter type.
/// @satisfies REQ-ID-001-02
template <typename Dev>
concept BlockDevice
    = requires(Dev& dev, const Dev& cdev, uint64_t lba, uint32_t count, uint8_t* dst, const uint8_t* src, size_t len) {
          { cdev.isInitialised() } noexcept -> SameType<bool>;
          { cdev.sectorCount() } noexcept -> SameType<uint64_t>;
          { cdev.sectorBytes() } noexcept -> SameType<uint32_t>;
          { dev.readSectors(lba, count, dst, len) } noexcept -> SameType<uint32_t>;
          { dev.writeSectors(lba, count, src, len) } noexcept -> SameType<uint32_t>;
          { dev.flush() } noexcept -> SameType<bool>;
      };

/// @brief Validate initialisation state, `512 B` sector size, and capacity bounds.
/// @satisfies REQ-ID-001-02
/// @param geometry Reported device geometry descriptor.
/// @return `DeviceStatus::Ok` when valid, or a specific failure status.
[[nodiscard]] constexpr DeviceStatus validateDeviceGeometry(const DeviceGeometry& geometry) noexcept
{
    if (!geometry.initialised) {
        return DeviceStatus::NotInitialised;
    }
    if (geometry.sectorBytes != kSectorBytes) {
        return DeviceStatus::InvalidSectorSize;
    }
    if (geometry.sectorCount < kMinDeviceSectors) {
        return DeviceStatus::CapacityTooSmall;
    }
    if (geometry.sectorCount > kMaxDeviceSectors) {
        return DeviceStatus::CapacityTooLarge;
    }
    return DeviceStatus::Ok;
}

/// @brief Derive full-block `VolumeGeometry` from a validated `DeviceGeometry`.
/// @satisfies REQ-ID-001-02
/// @param device Source device geometry descriptor.
/// @param outVolume Destination volume geometry updated on success.
/// @return `DeviceStatus::Ok` when `device` passes all checks.
[[nodiscard]] constexpr DeviceStatus deriveVolumeGeometry(
    const DeviceGeometry& device, VolumeGeometry& outVolume) noexcept
{
    const DeviceStatus status = validateDeviceGeometry(device);
    if (status != DeviceStatus::Ok) {
        return status;
    }
    outVolume = VolumeGeometry { device.sectorCount / kSectorsPerBlockU64 };
    return DeviceStatus::Ok;
}

} // namespace ironduke::disk
