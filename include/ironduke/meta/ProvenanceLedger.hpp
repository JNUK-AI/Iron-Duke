#pragma once

#include "ironduke/meta/ProvenanceRecordWire.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Provenance ledgers, schema-typed attributes, namespace guards, and Q15 vector indexes.
namespace ironduke::meta {

/// @brief Maximum provenance records held inside one bounded in-memory ledger.
inline constexpr size_t kMaxProvenanceRecords = 64U;

/// @brief Status codes returned by append and chain verification operations.
/// @satisfies REQ-ID-008-02
enum class LedgerVerifyStatus : uint8_t {
    /// @brief Append or full hash-chain verification succeeded.
    Ok = 0U,
    /// @brief Ledger parameters or record metadata failed validation.
    InvalidArgs = 1U,
    /// @brief Ledger reached `kMaxProvenanceRecords`.
    LedgerFull = 2U,
    /// @brief Sequence number skipped or repeated instead of advancing by one.
    SequenceMismatch = 3U,
    /// @brief Previous digest did not match the preceding record digest.
    ChainBroken = 4U,
    /// @brief Stored wire record failed structural decoding.
    CorruptRecord = 5U,
};

/// @brief Cursor summarising the verified head of a subvolume provenance ledger.
/// @satisfies REQ-ID-008-02
struct LedgerCursor {
    /// @brief Owning subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Highest verified sequence number (`0` when empty).
    uint64_t headSequence { 0ULL };
    /// @brief `256`-bit `BLAKE3` digest of the head record (zeros at genesis).
    security::Digest256 headDigest { };
};

/// @brief Bounded append-only provenance ledger storing `200 B` wire records.
/// @satisfies REQ-ID-008-02
struct ProvenanceLedger {
    /// @brief Current verified head cursor.
    LedgerCursor cursor { };
    /// @brief Count of appended records.
    size_t count { 0U };
    /// @brief Fixed ring of serialised provenance wire records.
    ProvenanceWire records[kMaxProvenanceRecords] { };
};

/// @brief Initialise an empty provenance ledger bound to `subvolumeId`.
/// @satisfies REQ-ID-008-02
/// @param ledger Target ledger reset to genesis state.
/// @param subvolumeId Non-zero owning subvolume identifier.
/// @return `LedgerVerifyStatus::Ok` or `InvalidArgs`.
[[nodiscard]] constexpr LedgerVerifyStatus initLedger(ProvenanceLedger& ledger, uint64_t subvolumeId) noexcept
{
    if (subvolumeId == 0ULL) {
        return LedgerVerifyStatus::InvalidArgs;
    }
    ledger.cursor             = LedgerCursor { };
    ledger.cursor.subvolumeId = subvolumeId;
    ledger.count              = 0U;
    for (size_t i = 0U; i < kMaxProvenanceRecords; ++i) {
        ledger.records[i] = ProvenanceWire { };
    }
    return LedgerVerifyStatus::Ok;
}

/// @brief Append one provenance record monotonically while linking the head digest.
/// @satisfies REQ-ID-008-02
/// @param ledger Target provenance ledger updated atomically on success.
/// @param rec Record carrying expected subvolume, sequence, and previous digest.
/// @param outDigest Output `256`-bit `BLAKE3` digest of the appended record.
/// @return `LedgerVerifyStatus::Ok` or fail-closed error status.
[[nodiscard]] constexpr LedgerVerifyStatus appendRecord(
    ProvenanceLedger& ledger, const ProvenanceRecord& rec, security::Digest256& outDigest) noexcept
{
    if ((ledger.cursor.subvolumeId == 0ULL) || (rec.subvolumeId != ledger.cursor.subvolumeId)) {
        return LedgerVerifyStatus::InvalidArgs;
    }
    if (ledger.count >= kMaxProvenanceRecords) {
        return LedgerVerifyStatus::LedgerFull;
    }
    const uint64_t expectedSeq = ledger.cursor.headSequence + 1ULL;
    if (rec.sequence != expectedSeq) {
        return LedgerVerifyStatus::SequenceMismatch;
    }
    if (!security::constantTimeDigestEqual(rec.prevDigest, ledger.cursor.headDigest)) {
        return LedgerVerifyStatus::ChainBroken;
    }
    ProvenanceWire wire { };
    if (encodeProvenance(rec, wire) != ProvenanceStatus::Ok) {
        return LedgerVerifyStatus::InvalidArgs;
    }
    const security::Digest256 newDigest = digestProvenance(wire);
    ledger.records[ledger.count]        = wire;
    ++ledger.count;
    ledger.cursor.headSequence = expectedSeq;
    ledger.cursor.headDigest   = newDigest;
    outDigest                  = newDigest;
    return LedgerVerifyStatus::Ok;
}

/// @brief Verify an unbroken `BLAKE3` provenance chain from genesis to head.
/// @satisfies REQ-ID-008-02
/// @param ledger Provenance ledger to audit.
/// @param outFailedIndex Output record index where verification first failed.
/// @return `LedgerVerifyStatus::Ok` or the first detected integrity failure.
[[nodiscard]] constexpr LedgerVerifyStatus verifyChain(const ProvenanceLedger& ledger, size_t& outFailedIndex) noexcept
{
    outFailedIndex = 0U;
    if ((ledger.cursor.subvolumeId == 0ULL) || (ledger.count > kMaxProvenanceRecords)) {
        return LedgerVerifyStatus::InvalidArgs;
    }
    security::Digest256 expectedPrev { };
    uint64_t expectedSeq = 1ULL;
    for (size_t i = 0U; i < ledger.count; ++i) {
        ProvenanceRecord decoded { };
        if (decodeProvenance(ledger.records[i], decoded) != ProvenanceStatus::Ok) {
            outFailedIndex = i;
            return LedgerVerifyStatus::CorruptRecord;
        }
        if ((decoded.subvolumeId != ledger.cursor.subvolumeId) || (decoded.sequence != expectedSeq)) {
            outFailedIndex = i;
            return LedgerVerifyStatus::SequenceMismatch;
        }
        if (!security::constantTimeDigestEqual(decoded.prevDigest, expectedPrev)) {
            outFailedIndex = i;
            return LedgerVerifyStatus::ChainBroken;
        }
        expectedPrev = digestProvenance(ledger.records[i]);
        ++expectedSeq;
    }
    if ((ledger.cursor.headSequence != (expectedSeq - 1ULL))
        || !security::constantTimeDigestEqual(ledger.cursor.headDigest, expectedPrev)) {
        outFailedIndex = ledger.count;
        return LedgerVerifyStatus::ChainBroken;
    }
    return LedgerVerifyStatus::Ok;
}

} // namespace ironduke::meta
