#pragma once

#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Provenance ledgers, schema-typed attributes, namespace guards, and Q15 vector indexes.
namespace ironduke::meta {

/// @brief Fixed wire size in bytes of one provenance record (`200 B`).
inline constexpr size_t kProvenanceWireBytes = 200U;

/// @brief Magic signature identifying an encoded provenance record (`"IDPR"`).
inline constexpr uint32_t kProvenanceMagic = 0x52504449U;

/// @brief Normative provenance wire format version.
inline constexpr uint32_t kProvenanceVersion = 1U;

/// @brief Status codes returned by provenance record encoding and decoding calls.
/// @satisfies REQ-ID-008-01
enum class ProvenanceStatus : uint8_t {
    /// @brief Operation completed without error.
    Ok = 0U,
    /// @brief Record fields violated magic, version, run, or sequence bounds.
    InvalidArgs = 1U,
    /// @brief Wire header or field validation failed during decoding.
    CorruptWire = 2U,
};

/// @brief Decoded provenance record binding lineage fields to a `BLAKE3` chain link.
/// @satisfies REQ-ID-008-01
struct ProvenanceRecord {
    /// @brief Owning subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Monotonic run identifier emitted by the pipeline.
    uint64_t runId { 0ULL };
    /// @brief Monotonic sequence number starting at `1`.
    uint64_t sequence { 0ULL };
    /// @brief Creation timestamp in seconds since the Unix epoch.
    uint64_t timestampSec { 0ULL };
    /// @brief `256`-bit `BLAKE3` digest of the preceding ledger record.
    security::Digest256 prevDigest { };
    /// @brief `256`-bit `BLAKE3` digest of the acting capability badge.
    security::Digest256 actorBadgeDigest { };
    /// @brief `256`-bit `BLAKE3` digest of the executed model artefact.
    security::Digest256 modelDigest { };
    /// @brief `256`-bit `BLAKE3` digest covering input artefacts.
    security::Digest256 inputDigest { };
    /// @brief `256`-bit `BLAKE3` digest of the produced output artefact.
    security::Digest256 outputDigest { };
};

/// @brief Fixed `200 B` little-endian provenance wire buffer.
/// @satisfies REQ-ID-008-01
struct ProvenanceWire {
    /// @brief Raw serialised bytes of the provenance record.
    uint8_t bytes[kProvenanceWireBytes] { };
};

static_assert(sizeof(ProvenanceWire) == 200U, "ProvenanceWire must equal 200 B");

/// @brief Compute the `256`-bit `BLAKE3` digest over one encoded provenance wire record.
/// @satisfies REQ-ID-008-01
/// @param wire Encoded `200 B` provenance record.
/// @return `256`-bit `BLAKE3` digest identifying this record.
[[nodiscard]] constexpr security::Digest256 digestProvenance(const ProvenanceWire& wire) noexcept
{
    return security::hashBytes(wire.bytes, kProvenanceWireBytes);
}

/// @brief Serialise a provenance record into a fixed `200 B` little-endian buffer.
/// @satisfies REQ-ID-008-01
/// @param rec Source provenance record.
/// @param outWire Destination `200 B` wire buffer.
/// @return `ProvenanceStatus::Ok` or `InvalidArgs`.
[[nodiscard]] constexpr ProvenanceStatus encodeProvenance(const ProvenanceRecord& rec, ProvenanceWire& outWire) noexcept
{
    if ((rec.subvolumeId == 0ULL) || (rec.runId == 0ULL) || (rec.sequence == 0ULL)) {
        return ProvenanceStatus::InvalidArgs;
    }
    auto writeLe32 = [](uint8_t* dst, uint32_t v) constexpr noexcept {
        for (size_t b = 0U; b < 4U; ++b) {
            dst[b] = static_cast<uint8_t>((v >> (b * 8U)) & 0xFFU);
        }
    };
    auto writeLe64 = [](uint8_t* dst, uint64_t v) constexpr noexcept {
        for (size_t b = 0U; b < 8U; ++b) {
            dst[b] = static_cast<uint8_t>((v >> (b * 8U)) & 0xFFULL);
        }
    };
    auto copyDigest = [](uint8_t* dst, const security::Digest256& d) constexpr noexcept {
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            dst[b] = d.bytes[b];
        }
    };
    for (size_t i = 0U; i < kProvenanceWireBytes; ++i) {
        outWire.bytes[i] = 0U;
    }
    writeLe32(outWire.bytes + 0U, kProvenanceMagic);
    writeLe32(outWire.bytes + 4U, kProvenanceVersion);
    writeLe64(outWire.bytes + 8U, rec.runId);
    writeLe64(outWire.bytes + 16U, rec.sequence);
    copyDigest(outWire.bytes + 24U, rec.prevDigest);
    copyDigest(outWire.bytes + 56U, rec.actorBadgeDigest);
    copyDigest(outWire.bytes + 88U, rec.modelDigest);
    copyDigest(outWire.bytes + 120U, rec.inputDigest);
    copyDigest(outWire.bytes + 152U, rec.outputDigest);
    writeLe64(outWire.bytes + 184U, rec.subvolumeId);
    writeLe64(outWire.bytes + 192U, rec.timestampSec);
    return ProvenanceStatus::Ok;
}

/// @brief Decode and validate a fixed `200 B` little-endian provenance wire buffer.
/// @satisfies REQ-ID-008-01
/// @param wire Candidate `200 B` wire buffer.
/// @param outRec Destination record populated on success.
/// @return `ProvenanceStatus::Ok` or `CorruptWire`.
[[nodiscard]] constexpr ProvenanceStatus decodeProvenance(const ProvenanceWire& wire, ProvenanceRecord& outRec) noexcept
{
    auto readLe32 = [](const uint8_t* src) constexpr noexcept -> uint32_t {
        uint32_t val = 0U;
        for (size_t b = 0U; b < 4U; ++b) {
            val = val | (static_cast<uint32_t>(src[b]) << (b * 8U));
        }
        return val;
    };
    auto readLe64 = [](const uint8_t* src) constexpr noexcept -> uint64_t {
        uint64_t val = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            val = val | (static_cast<uint64_t>(src[b]) << (b * 8U));
        }
        return val;
    };
    auto loadDigest = [](const uint8_t* src, security::Digest256& d) constexpr noexcept {
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            d.bytes[b] = src[b];
        }
    };
    if ((readLe32(wire.bytes + 0U) != kProvenanceMagic) || (readLe32(wire.bytes + 4U) != kProvenanceVersion)) {
        return ProvenanceStatus::CorruptWire;
    }
    const uint64_t runId  = readLe64(wire.bytes + 8U);
    const uint64_t seq    = readLe64(wire.bytes + 16U);
    const uint64_t subvol = readLe64(wire.bytes + 184U);
    if ((runId == 0ULL) || (seq == 0ULL) || (subvol == 0ULL)) {
        return ProvenanceStatus::CorruptWire;
    }
    outRec.runId        = runId;
    outRec.sequence     = seq;
    outRec.subvolumeId  = subvol;
    outRec.timestampSec = readLe64(wire.bytes + 192U);
    loadDigest(wire.bytes + 24U, outRec.prevDigest);
    loadDigest(wire.bytes + 56U, outRec.actorBadgeDigest);
    loadDigest(wire.bytes + 88U, outRec.modelDigest);
    loadDigest(wire.bytes + 120U, outRec.inputDigest);
    loadDigest(wire.bytes + 152U, outRec.outputDigest);
    return ProvenanceStatus::Ok;
}

} // namespace ironduke::meta
