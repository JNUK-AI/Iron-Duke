#pragma once

#include <stddef.h>
#include <stdint.h>

/// @brief Read-only GPT discovery, UEFI block translation, boot fallback, verified loading, and handoff.
namespace ironduke::boot {

/// @brief Fixed wire size in bytes of one `GPT` `GUID` identifier.
inline constexpr size_t kGuidBytes = 16U;

/// @brief Fixed wire size in bytes of one standard `GPT` header structure.
inline constexpr size_t kGptHeaderBytes = 92U;

/// @brief Standard logical sector size holding one `GPT` header block.
inline constexpr size_t kGptSectorBytes = 512U;

/// @brief Fixed wire size in bytes of one standard `GPT` partition entry.
inline constexpr size_t kGptEntryBytes = 128U;

/// @brief Maximum partition entries scanned by the standard `UEFI` `GPT` locator.
inline constexpr size_t kMaxGptEntries = 128U;

/// @brief Standard `GPT` header magic signature (`"EFI PART"` little-endian).
inline constexpr uint64_t kGptSignature = 0x5452415020494645ULL;

/// @brief Standard `GPT` header revision `1.0`.
inline constexpr uint32_t kGptRevision = 0x00010000U;

/// @brief Reflected IEEE `802.3` `CRC32` generator polynomial.
inline constexpr uint32_t kCrc32Poly = 0xEDB88320U;

/// @brief Canonical `16 B` `GPT` partition type `GUID` assigned to `Iron Duke` volumes.
inline constexpr uint8_t kIronDukeGptTypeGuidBytes[kGuidBytes] = {
    0x49U,
    0x52U,
    0x4FU,
    0x4EU,
    0x44U,
    0x55U,
    0x4BU,
    0x45U,
    0x81U,
    0x12U,
    0x19U,
    0x16U,
    0x4AU,
    0x55U,
    0x54U,
    0x4CU,
};

/// @brief Status codes returned by `CRC32`-checked `GPT` partition discovery.
/// @satisfies REQ-ID-011-01
enum class GptLocatorStatus : uint8_t {
    /// @brief Matching `Iron Duke` partition passed all checksum and bound checks.
    Ok = 0U,
    /// @brief Caller supplied null buffers or invalid table lengths.
    InvalidArgs = 1U,
    /// @brief Header missed the `"EFI PART"` signature or valid size fields.
    BadSignature = 2U,
    /// @brief Header `CRC32` mismatch rejected the `GPT` header before scanning entries.
    HeaderCrcMismatch = 3U,
    /// @brief Entry array `CRC32` mismatch rejected the partition array before matching `GUID`.
    EntryArrayCrcMismatch = 4U,
    /// @brief Matching partition `LBA` span escaped usable disk bounds.
    InvalidPartitionBounds = 5U,
    /// @brief Zero entries matched the `Iron Duke` type `GUID` and optional unique `GUID`.
    PartitionNotFound = 6U,
};

/// @brief Fixed `16 B` little-endian `GUID` value wrapper.
/// @satisfies REQ-ID-011-01
struct GptGuid {
    /// @brief Raw `16` bytes of the `GUID`.
    uint8_t bytes[kGuidBytes] { };
};

static_assert(sizeof(GptGuid) == 16U, "GptGuid must equal 16 B");

/// @brief Validated partition span describing one discovered `Iron Duke` `GPT` partition.
/// @satisfies REQ-ID-011-01
struct GptPartitionSpan {
    /// @brief Partition type `GUID` matching `ironDukeTypeGuid()`.
    GptGuid typeGuid { };
    /// @brief Unique per-partition `GUID` recorded in the `GPT` entry.
    GptGuid uniqueGuid { };
    /// @brief Inclusive first logical block address of the partition.
    uint64_t firstLba { 0ULL };
    /// @brief Inclusive final logical block address of the partition.
    uint64_t lastLba { 0ULL };
    /// @brief Partition attribute flag bits from the `GPT` entry.
    uint64_t attributes { 0ULL };
    /// @brief Zero-based index inside the validated `GPT` entry array.
    uint32_t entryIndex { 0U };
};

/// @brief Return the canonical `Iron Duke` `GPT` partition type `GUID`.
/// @satisfies REQ-ID-011-01
/// @return Fixed `16 B` `Iron Duke` partition type `GUID`.
[[nodiscard]] constexpr GptGuid ironDukeTypeGuid() noexcept
{
    GptGuid guid { };
    for (size_t i = 0U; i < kGuidBytes; ++i) {
        guid.bytes[i] = kIronDukeGptTypeGuidBytes[i];
    }
    return guid;
}

/// @brief Compare two `16 B` `GUID` values for exact equality.
/// @satisfies REQ-ID-011-01
/// @param lhs First `GUID` operand.
/// @param rhs Second `GUID` operand.
/// @return True when all `16` bytes match identically.
[[nodiscard]] constexpr bool guidsEqual(const GptGuid& lhs, const GptGuid& rhs) noexcept
{
    uint32_t diff = 0U;
    for (size_t i = 0U; i < kGuidBytes; ++i) {
        diff = diff | (static_cast<uint32_t>(lhs.bytes[i]) ^ static_cast<uint32_t>(rhs.bytes[i]));
    }
    return diff == 0U;
}

/// @brief Test whether a `16 B` `GUID` carries at least one non-zero byte.
/// @satisfies REQ-ID-011-01
/// @param guid Candidate `GUID` to inspect.
/// @return True when at least one byte differs from zero.
[[nodiscard]] constexpr bool isNonZeroGuid(const GptGuid& guid) noexcept
{
    uint32_t acc = 0U;
    for (size_t i = 0U; i < kGuidBytes; ++i) {
        acc = acc | static_cast<uint32_t>(guid.bytes[i]);
    }
    return acc != 0U;
}

/// @brief Compute standard IEEE `802.3` reflected `CRC32` over `data[0..len-1]`.
/// @satisfies REQ-ID-011-01
/// @param data Input byte pointer (nullable when `len == 0`).
/// @param len Input byte count.
/// @return Computed `32`-bit `CRC32` checksum.
[[nodiscard]] constexpr uint32_t computeCrc32(const uint8_t* data, size_t len) noexcept
{
    uint32_t crc = 0xFFFFFFFFU;
    if ((data == nullptr) || (len == 0U)) {
        return ~crc;
    }
    for (size_t i = 0U; i < len; ++i) {
        crc = crc ^ static_cast<uint32_t>(data[i]);
        for (size_t bit = 0U; bit < 8U; ++bit) {
            const uint32_t mask = (crc & 1U) != 0U ? 0xFFFFFFFFU : 0U;
            crc                 = (crc >> 1U) ^ (kCrc32Poly & mask);
        }
    }
    return ~crc;
}

/// @brief Validate `GPT` signature, bounds, and `HeaderCRC32` before inspecting entries.
/// @satisfies REQ-ID-011-01
/// @param headerWire Wire buffer containing at least `92 B` of the `GPT` header.
/// @param headerLen Available byte length in `headerWire`.
/// @param outMeta Output array `{firstUsableLba, lastUsableLba, entryCount, entrySize, entriesCrc32}`.
/// @return `GptLocatorStatus::Ok`, `InvalidArgs`, `BadSignature`, or `HeaderCrcMismatch`.
// clean-allow: CC-004
[[nodiscard]] constexpr GptLocatorStatus verifyGptHeaderCrc(
    const uint8_t* headerWire, size_t headerLen, uint64_t (&outMeta)[5]) noexcept
{
    if ((headerWire == nullptr) || (headerLen < kGptHeaderBytes)) {
        return GptLocatorStatus::InvalidArgs;
    }
    auto readLe32 = [&](size_t off) constexpr noexcept -> uint32_t {
        return static_cast<uint32_t>(headerWire[off]) | (static_cast<uint32_t>(headerWire[off + 1U]) << 8U)
            | (static_cast<uint32_t>(headerWire[off + 2U]) << 16U)
            | (static_cast<uint32_t>(headerWire[off + 3U]) << 24U);
    };
    auto readLe64 = [&](size_t off) constexpr noexcept -> uint64_t {
        return static_cast<uint64_t>(readLe32(off)) | (static_cast<uint64_t>(readLe32(off + 4U)) << 32U);
    };
    const uint64_t sig        = readLe64(0U);
    const uint32_t headerSize = readLe32(12U);
    if ((sig != kGptSignature) || (headerSize != static_cast<uint32_t>(kGptHeaderBytes))) {
        return GptLocatorStatus::BadSignature;
    }
    uint8_t scratch[kGptHeaderBytes] { };
    for (size_t i = 0U; i < kGptHeaderBytes; ++i) {
        scratch[i] = ((i >= 16U) && (i < 20U)) ? static_cast<uint8_t>(0U) : headerWire[i];
    }
    if (computeCrc32(scratch, kGptHeaderBytes) != readLe32(16U)) {
        return GptLocatorStatus::HeaderCrcMismatch;
    }
    const uint64_t firstUsable = readLe64(40U);
    const uint64_t lastUsable  = readLe64(48U);
    const uint32_t entryCount  = readLe32(80U);
    const uint32_t entrySize   = readLe32(84U);
    if ((firstUsable > lastUsable) || (entrySize != static_cast<uint32_t>(kGptEntryBytes)) || (entryCount == 0U)
        || (entryCount > static_cast<uint32_t>(kMaxGptEntries))) {
        return GptLocatorStatus::BadSignature;
    }
    outMeta[0] = firstUsable;
    outMeta[1] = lastUsable;
    outMeta[2] = static_cast<uint64_t>(entryCount);
    outMeta[3] = static_cast<uint64_t>(entrySize);
    outMeta[4] = static_cast<uint64_t>(readLe32(88U));
    return GptLocatorStatus::Ok;
}

/// @brief Build a deterministic `CRC32`-valid `GPT` header and entry array on wire.
/// @satisfies REQ-ID-011-01
/// @param entries Input partition spans encoded into `outEntries`.
/// @param entryCount Number of spans (`1..kMaxGptEntries`).
/// @param usableLast Inclusive final usable `LBA` written into header.
/// @param outHeader Destination `512 B` header buffer.
/// @param outEntries Destination entry array buffer (`>= entryCount * 128 B`).
// clean-allow: CC-001
constexpr void buildGptTableWire(const GptPartitionSpan* entries, size_t entryCount, uint64_t usableLast,
    uint8_t (&outHeader)[kGptSectorBytes], uint8_t* outEntries) noexcept
{
    if ((entries == nullptr) || (outEntries == nullptr) || (entryCount == 0U) || (entryCount > kMaxGptEntries)
        || (usableLast == UINT64_MAX)) {
        return;
    }
    auto writeLe32 = [](uint8_t* dst, size_t off, uint32_t val) constexpr noexcept {
        for (size_t b = 0U; b < 4U; ++b) {
            dst[off + b] = static_cast<uint8_t>((val >> (b * 8U)) & 0xFFU);
        }
    };
    auto writeLe64 = [](uint8_t* dst, size_t off, uint64_t val) constexpr noexcept {
        for (size_t b = 0U; b < 8U; ++b) {
            dst[off + b] = static_cast<uint8_t>((val >> (b * 8U)) & 0xFFULL);
        }
    };
    const size_t arrayBytes = entryCount * kGptEntryBytes;
    for (size_t i = 0U; i < arrayBytes; ++i) {
        outEntries[i] = 0U;
    }
    for (size_t idx = 0U; idx < entryCount; ++idx) {
        const size_t base = idx * kGptEntryBytes;
        for (size_t b = 0U; b < kGuidBytes; ++b) {
            outEntries[base + b]              = entries[idx].typeGuid.bytes[b];
            outEntries[base + kGuidBytes + b] = entries[idx].uniqueGuid.bytes[b];
        }
        writeLe64(outEntries, base + 32U, entries[idx].firstLba);
        writeLe64(outEntries, base + 40U, entries[idx].lastLba);
        writeLe64(outEntries, base + 48U, entries[idx].attributes);
    }
    for (size_t i = 0U; i < kGptSectorBytes; ++i) {
        outHeader[i] = 0U;
    }
    writeLe64(outHeader, 0U, kGptSignature);
    writeLe32(outHeader, 8U, kGptRevision);
    writeLe32(outHeader, 12U, static_cast<uint32_t>(kGptHeaderBytes));
    writeLe64(outHeader, 24U, 1ULL);
    writeLe64(outHeader, 32U, usableLast + 1ULL);
    writeLe64(outHeader, 40U, 34ULL);
    writeLe64(outHeader, 48U, usableLast);
    writeLe64(outHeader, 72U, 2ULL);
    writeLe32(outHeader, 80U, static_cast<uint32_t>(entryCount));
    writeLe32(outHeader, 84U, static_cast<uint32_t>(kGptEntryBytes));
    writeLe32(outHeader, 88U, computeCrc32(outEntries, arrayBytes));
    writeLe32(outHeader, 16U, computeCrc32(outHeader, kGptHeaderBytes));
}

/// @brief Verify `GPT` header and array `CRC32` before matching the `Iron Duke` `GUID`.
/// @satisfies REQ-ID-011-01
/// @param headerWire Wire buffer holding the `GPT` header.
/// @param entriesWire Wire buffer holding the `GPT` partition entry array.
/// @param entriesLen Byte length available in `entriesWire`.
/// @param requiredUnique Optional unique `GUID` filter (`nullptr` matches any unique `GUID`).
/// @param outSpan Output validated partition span populated on `GptLocatorStatus::Ok`.
/// @param headerLen Available byte length in `headerWire` (defaults to `kGptHeaderBytes`).
/// @return `GptLocatorStatus::Ok` or fail-closed error status.
// clean-allow: CC-001, CC-002, CC-004
[[nodiscard]] constexpr GptLocatorStatus locateIronDukePartition(const uint8_t* headerWire, const uint8_t* entriesWire,
    size_t entriesLen, const GptGuid* requiredUnique, GptPartitionSpan& outSpan,
    size_t headerLen = kGptHeaderBytes) noexcept
{
    uint64_t meta[5] { };
    const GptLocatorStatus hdrRc = verifyGptHeaderCrc(headerWire, headerLen, meta);
    if (hdrRc != GptLocatorStatus::Ok) {
        return hdrRc;
    }
    const size_t entryCount = static_cast<size_t>(meta[2]);
    const size_t arrayBytes = entryCount * kGptEntryBytes;
    if ((entriesWire == nullptr) || (entriesLen < arrayBytes)) {
        return GptLocatorStatus::InvalidArgs;
    }
    if (computeCrc32(entriesWire, arrayBytes) != static_cast<uint32_t>(meta[4])) {
        return GptLocatorStatus::EntryArrayCrcMismatch;
    }
    const GptGuid expectedType = ironDukeTypeGuid();
    for (size_t idx = 0U; idx < entryCount; ++idx) {
        const size_t base = idx * kGptEntryBytes;
        GptGuid typeGuid { };
        GptGuid uniqGuid { };
        for (size_t b = 0U; b < kGuidBytes; ++b) {
            typeGuid.bytes[b] = entriesWire[base + b];
            uniqGuid.bytes[b] = entriesWire[base + kGuidBytes + b];
        }
        if (!guidsEqual(typeGuid, expectedType)) {
            continue;
        }
        if ((requiredUnique != nullptr) && !guidsEqual(uniqGuid, *requiredUnique)) {
            continue;
        }
        auto readLe64 = [&](size_t off) constexpr noexcept -> uint64_t {
            uint64_t v = 0ULL;
            for (size_t b = 0U; b < 8U; ++b) {
                v = v | (static_cast<uint64_t>(entriesWire[off + b]) << (b * 8U));
            }
            return v;
        };
        const uint64_t firstLba = readLe64(base + 32U);
        const uint64_t lastLba  = readLe64(base + 40U);
        if ((firstLba < meta[0]) || (firstLba > lastLba) || (lastLba > meta[1])) {
            return GptLocatorStatus::InvalidPartitionBounds;
        }
        outSpan.typeGuid   = typeGuid;
        outSpan.uniqueGuid = uniqGuid;
        outSpan.firstLba   = firstLba;
        outSpan.lastLba    = lastLba;
        outSpan.attributes = readLe64(base + 48U);
        outSpan.entryIndex = static_cast<uint32_t>(idx);
        return GptLocatorStatus::Ok;
    }
    return GptLocatorStatus::PartitionNotFound;
}

} // namespace ironduke::boot
