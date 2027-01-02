#pragma once

#include "ironduke/boot/BootEnvironmentSelector.hpp"
#include "ironduke/boot/GptPartitionLocator.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Read-only GPT discovery, UEFI block translation, boot fallback, verified loading, and handoff.
namespace ironduke::boot {

/// @brief Fixed wire size in bytes of the `ironduke.boot` handoff `BootModule`.
inline constexpr size_t kBootModuleBytes = 4096U;

/// @brief Size in bytes of the structured handoff payload prefix inside `4096 B`.
inline constexpr size_t kBootHandoffPayloadBytes = 128U;

/// @brief Byte offset of the trailing `32 B` `BLAKE3` handoff digest inside `4096 B`.
inline constexpr size_t kBootHandoffDigestOffset = 4064U;

/// @brief Fixed width in bytes of the null-padded module identifier tag.
inline constexpr size_t kBootModuleNameBytes = 16U;

/// @brief Wire magic identifying a `4096 B` `Iron Duke` rootfs handoff module (`"IDBM"`).
inline constexpr uint32_t kBootHandoffMagic = 0x4944424DU;

/// @brief Wire format version for the `ironduke.boot` handoff descriptor.
inline constexpr uint32_t kBootHandoffVersion = 1U;

/// @brief Canonical `BootModule` tag string handed from `UEFI` to `Ring-3`.
inline constexpr char kBootModuleCanonicalName[] = "ironduke.boot";

/// @brief Status codes emitted by `BootModule` handoff encoding and decoding.
/// @satisfies REQ-ID-011-05
enum class HandoffStatus : uint8_t {
    /// @brief Handoff module encoded or verified cleanly inside `4096 B`.
    Ok = 0U,
    /// @brief Descriptor violated non-zero `GUID`, subvolume, generation, or role rules.
    InvalidDescriptor = 1U,
    /// @brief Wire padding, magic, tag name, or trailing `BLAKE3` digest failed checks.
    CorruptWire = 2U,
};

/// @brief Structured rootfs handoff descriptor passed from pre-kernel loader to `Ring-3`.
/// @satisfies REQ-ID-011-05
struct RootfsHandoffDescriptor {
    /// @brief Unique `16 B` `GUID` identifying the booted `Iron Duke` `GPT` partition.
    GptGuid partitionGuid { };
    /// @brief Selected boot environment subvolume identifier.
    cow::SubvolumeId selectedSubvolume { };
    /// @brief Monotonic commit generation of the booted subvolume root.
    uint64_t generation { 0ULL };
    /// @brief Boot slot role selected (`Trial`, `Active`, or `Fallback`).
    BootSlotRole selectedRole { BootSlotRole::None };
    /// @brief True when boot succeeded in degraded `RAID` mode.
    bool degradedBoot { false };
    /// @brief Root `256`-bit `BLAKE3` digest authenticating the selected subvolume tree.
    security::Digest256 rootDigest { };
    /// @brief Canonical null-padded module identifier `"ironduke.boot"`.
    char moduleName[kBootModuleNameBytes] { };
};

/// @brief Fixed `4096 B` wire representation of one `ironduke.boot` `BootModule`.
/// @satisfies REQ-ID-011-05
struct BootModuleWire {
    /// @brief Raw little-endian header, zero padding, and trailing `BLAKE3` digest.
    uint8_t bytes[kBootModuleBytes] { };
};

static_assert(sizeof(BootModuleWire) == 4096U, "BootModuleWire must equal 4096 B");

/// @brief Write the canonical null-padded `"ironduke.boot"` tag into `outName`.
/// @satisfies REQ-ID-011-05
/// @param outName Destination fixed `16 B` module name buffer.
constexpr void stampCanonicalBootModuleName(char (&outName)[kBootModuleNameBytes]) noexcept
{
    constexpr size_t tagLen = sizeof(kBootModuleCanonicalName) - 1U;
    for (size_t i = 0U; i < kBootModuleNameBytes; ++i) {
        outName[i] = (i < tagLen) ? kBootModuleCanonicalName[i] : '\0';
    }
}

/// @brief Validate `GUID`, subvolume identifier, generation, and selected boot role.
/// @satisfies REQ-ID-011-05
/// @param desc Candidate rootfs handoff descriptor.
/// @return True when all handoff fields obey invariants.
[[nodiscard]] constexpr bool isValidHandoffDescriptor(const RootfsHandoffDescriptor& desc) noexcept
{
    const uint32_t roleVal = static_cast<uint32_t>(desc.selectedRole);
    const bool roleOk      = (roleVal >= static_cast<uint32_t>(BootSlotRole::Trial))
        && (roleVal <= static_cast<uint32_t>(BootSlotRole::Fallback));
    return isNonZeroGuid(desc.partitionGuid) && (desc.selectedSubvolume.value >= 1ULL) && (desc.generation >= 1ULL)
        && roleOk;
}

/// @brief Serialise a validated handoff descriptor and `BLAKE3` digest into `4096 B`.
/// @satisfies REQ-ID-011-05
/// @param desc Validated source handoff descriptor.
/// @param outWire Destination `4096 B` `BootModule` wire buffer.
/// @return `HandoffStatus::Ok` or `InvalidDescriptor`.
[[nodiscard]] constexpr HandoffStatus encodeHandoff(
    const RootfsHandoffDescriptor& desc, BootModuleWire& outWire) noexcept
{
    if (!isValidHandoffDescriptor(desc)) {
        return HandoffStatus::InvalidDescriptor;
    }
    for (size_t i = 0U; i < kBootModuleBytes; ++i) {
        outWire.bytes[i] = 0U;
    }
    auto writeLe64 = [&](size_t off, uint64_t val) constexpr noexcept {
        for (size_t b = 0U; b < 8U; ++b) {
            outWire.bytes[off + b] = static_cast<uint8_t>((val >> (b * 8U)) & 0xFFULL);
        }
    };
    const uint64_t hdr0
        = static_cast<uint64_t>(kBootHandoffMagic) | (static_cast<uint64_t>(kBootHandoffVersion) << 32U);
    writeLe64(0U, hdr0);
    outWire.bytes[8U] = static_cast<uint8_t>(desc.selectedRole);
    outWire.bytes[9U] = desc.degradedBoot ? static_cast<uint8_t>(1U) : static_cast<uint8_t>(0U);
    char canonicalName[kBootModuleNameBytes] { };
    stampCanonicalBootModuleName(canonicalName);
    for (size_t i = 0U; i < kBootModuleNameBytes; ++i) {
        outWire.bytes[16U + i] = static_cast<uint8_t>(canonicalName[i]);
    }
    for (size_t i = 0U; i < kGuidBytes; ++i) {
        outWire.bytes[32U + i] = desc.partitionGuid.bytes[i];
    }
    writeLe64(48U, desc.selectedSubvolume.value);
    writeLe64(56U, desc.generation);
    for (size_t i = 0U; i < security::kBlake3DigestBytes; ++i) {
        outWire.bytes[64U + i] = desc.rootDigest.bytes[i];
    }
    const security::Digest256 digest = security::hashBytes(outWire.bytes, kBootHandoffDigestOffset);
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outWire.bytes[kBootHandoffDigestOffset + b] = digest.bytes[b];
    }
    return HandoffStatus::Ok;
}

/// @brief Decode and verify a `4096 B` `ironduke.boot` `BootModule` wire buffer.
/// @satisfies REQ-ID-011-05
/// @param wire Candidate `4096 B` handoff wire buffer.
/// @param outDesc Output descriptor populated only after full verification.
/// @return `HandoffStatus::Ok` or `CorruptWire`.
// clean-allow: CC-004
[[nodiscard]] constexpr HandoffStatus decodeHandoff(
    const BootModuleWire& wire, RootfsHandoffDescriptor& outDesc) noexcept
{
    if (wire.bytes[9U] > 1U) {
        return HandoffStatus::CorruptWire;
    }
    for (size_t i = 10U; i < kBootHandoffDigestOffset; i = (i == 15U) ? kBootHandoffPayloadBytes : (i + 1U)) {
        if (wire.bytes[i] != 0U) {
            return HandoffStatus::CorruptWire;
        }
    }
    security::Digest256 stored { };
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        stored.bytes[b] = wire.bytes[kBootHandoffDigestOffset + b];
    }
    if (!security::constantTimeDigestEqual(stored, security::hashBytes(wire.bytes, kBootHandoffDigestOffset))) {
        return HandoffStatus::CorruptWire;
    }
    auto readLe64 = [&](size_t off) constexpr noexcept -> uint64_t {
        uint64_t v = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            v = v | (static_cast<uint64_t>(wire.bytes[off + b]) << (b * 8U));
        }
        return v;
    };
    const uint64_t hdr0 = readLe64(0U);
    if ((static_cast<uint32_t>(hdr0 & 0xFFFFFFFFULL) != kBootHandoffMagic)
        || (static_cast<uint32_t>(hdr0 >> 32U) != kBootHandoffVersion)) {
        return HandoffStatus::CorruptWire;
    }
    char expectedName[kBootModuleNameBytes] { };
    stampCanonicalBootModuleName(expectedName);
    for (size_t i = 0U; i < kBootModuleNameBytes; ++i) {
        if (static_cast<char>(wire.bytes[16U + i]) != expectedName[i]) {
            return HandoffStatus::CorruptWire;
        }
        outDesc.moduleName[i] = expectedName[i];
    }
    outDesc.selectedRole = static_cast<BootSlotRole>(wire.bytes[8U]);
    outDesc.degradedBoot = wire.bytes[9U] != 0U;
    for (size_t i = 0U; i < kGuidBytes; ++i) {
        outDesc.partitionGuid.bytes[i] = wire.bytes[32U + i];
    }
    outDesc.selectedSubvolume = cow::SubvolumeId { readLe64(48U) };
    outDesc.generation        = readLe64(56U);
    for (size_t i = 0U; i < security::kBlake3DigestBytes; ++i) {
        outDesc.rootDigest.bytes[i] = wire.bytes[64U + i];
    }
    return isValidHandoffDescriptor(outDesc) ? HandoffStatus::Ok : HandoffStatus::CorruptWire;
}

} // namespace ironduke::boot
