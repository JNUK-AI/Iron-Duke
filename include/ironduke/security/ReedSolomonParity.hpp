#pragma once

#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Cryptographic hashing, Merkle verification, encryption, zeroing, parity, and scrubbing.
namespace ironduke::security {

/// @brief Maximum total member shards inside one Reed-Solomon stripe.
inline constexpr size_t kMaxPoolShards = 16U;

/// @brief Maximum data shards inside one Reed-Solomon stripe.
inline constexpr size_t kMaxDataShards = 15U;

/// @brief Maximum parity shards inside one Reed-Solomon stripe (`RAID-Z3`).
inline constexpr size_t kMaxParityShards = 3U;

/// @brief Low byte of the `GF(256)` primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
inline constexpr uint32_t kGfPolyLow = 0x1DU;

/// @brief Bit mask isolating one `GF(256)` byte element.
inline constexpr uint32_t kGfByteMask = 0xFFU;

/// @brief High-bit test mask for `GF(256)` reduction steps.
inline constexpr uint32_t kGfHighBit = 0x80U;

/// @brief Offset separating Cauchy column coordinates (`16..30`) from row coordinates (`0..2`).
inline constexpr uint32_t kCauchyDataOffset = 16U;

/// @brief Data and parity shard configuration for one Reed-Solomon stripe.
/// @satisfies REQ-ID-002-06
struct ParityConfig {
    /// @brief Count of logical data shards (`1..15`).
    uint8_t dataShards { 0U };
    /// @brief Count of `GF(256)` parity shards (`1..3`).
    uint8_t parityShards { 0U };
};

/// @brief Outcome codes for Reed-Solomon parity encoding and erasure reconstruction.
/// @satisfies REQ-ID-002-06
enum class ParityStatus : uint8_t {
    /// @brief Encoding or reconstruction succeeded.
    Ok = 0U,
    /// @brief Shard counts or slice byte length violated bounds.
    InvalidConfig = 1U,
    /// @brief A required data or parity block pointer was null.
    NullShard = 2U,
    /// @brief Missing shard count exceeded the configured parity shard count.
    TooManyErasures = 3U,
    /// @brief Cauchy submatrix inversion encountered a zero pivot.
    SingularMatrix = 4U,
};

/// @brief Non-owning view over data and parity buffers for one Reed-Solomon stripe.
/// @satisfies REQ-ID-002-06
struct StripeView {
    /// @brief Pointers to data shard buffers (`0..dataShards-1`).
    disk::BlockBuffer* dataBlocks[kMaxDataShards] { };
    /// @brief Pointers to parity shard buffers (`0..parityShards-1`).
    disk::BlockBuffer* parityBlocks[kMaxParityShards] { };
    /// @brief Presence flags marking intact data shards.
    bool dataPresent[kMaxDataShards] { };
    /// @brief Presence flags marking intact parity shards.
    bool parityPresent[kMaxParityShards] { };
};

/// @brief Return true when `config` obeys `1..15` data, `1..3` parity, and `<= 16` total shards.
/// @satisfies REQ-ID-002-06
/// @param config Candidate stripe shard configuration.
/// @return True when the configuration is valid for `GF(256)` Cauchy coding.
[[nodiscard]] constexpr bool validateParityConfig(const ParityConfig& config) noexcept
{
    const bool dataOk  = (config.dataShards >= 1U) && (config.dataShards <= kMaxDataShards);
    const bool parOk   = (config.parityShards >= 1U) && (config.parityShards <= kMaxParityShards);
    const size_t total = static_cast<size_t>(config.dataShards) + static_cast<size_t>(config.parityShards);
    return dataOk && parOk && (total <= kMaxPoolShards);
}

/// @brief Multiply two elements inside `GF(256)` modulo `0x11D` in constant time.
/// @satisfies REQ-ID-002-06
/// @param lhs First field element.
/// @param rhs Second field element.
/// @return Field product `lhs * rhs`.
[[nodiscard]] constexpr uint8_t gfMul(uint8_t lhs, uint8_t rhs) noexcept
{
    uint32_t a       = static_cast<uint32_t>(lhs);
    uint32_t b       = static_cast<uint32_t>(rhs);
    uint32_t product = 0U;
    for (size_t bit = 0U; bit < 8U; ++bit) {
        const uint32_t lsbMask = 0U - (b & 1U);
        product                = product ^ (a & lsbMask);
        const uint32_t hiMask  = 0U - ((a & kGfHighBit) >> 7U);
        a                      = ((a << 1U) & kGfByteMask) ^ (kGfPolyLow & hiMask);
        b                      = b >> 1U;
    }
    return static_cast<uint8_t>(product & kGfByteMask);
}

/// @brief Compute the multiplicative inverse of `value` in `GF(256)` (`0` maps to `0`).
/// @satisfies REQ-ID-002-06
/// @param value Field element to invert.
/// @return `value^254` in `GF(256)`.
[[nodiscard]] constexpr uint8_t gfInv(uint8_t value) noexcept
{
    if (value == 0U) {
        return 0U;
    }
    uint8_t result = 1U;
    uint8_t base   = value;
    uint32_t exp   = 254U;
    for (size_t bit = 0U; bit < 8U; ++bit) {
        if ((exp & 1U) != 0U) {
            result = gfMul(result, base);
        }
        base = gfMul(base, base);
        exp  = exp >> 1U;
    }
    return result;
}

/// @brief Accumulate `factor * src[i]` into `dst[i]` across `sliceBytes` using `XOR`.
/// @satisfies REQ-ID-002-06
/// @param dst Target destination slice.
/// @param src Source input slice.
/// @param factor Scalar `GF(256)` multiplier.
/// @param sliceBytes Number of bytes to accumulate.
constexpr void accumulateScaledBlock(uint8_t* dst, const uint8_t* src, uint8_t factor, size_t sliceBytes) noexcept
{
    if (factor == 0U) {
        return;
    }
    size_t i = 0U;
    while ((i + 8U) <= sliceBytes) {
        uint64_t x = 0ULL;
        uint64_t d = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            x |= static_cast<uint64_t>(src[i + b]) << static_cast<unsigned int>(b * 8U);
            d |= static_cast<uint64_t>(dst[i + b]) << static_cast<unsigned int>(b * 8U);
        }
        uint64_t prod = 0ULL;
        uint64_t acc  = x;
        uint8_t coeff = factor;
        for (size_t bit = 0U; bit < 8U; ++bit) {
            const uint64_t mask = static_cast<uint64_t>(coeff & 1U) * UINT64_MAX;
            prod ^= acc & mask;
            const uint64_t hi = (acc & 0x8080808080808080ULL) >> 7U;
            acc               = ((acc & 0x7F7F7F7F7F7F7F7FULL) << 1U) ^ (hi * 0x1DULL);
            coeff             = static_cast<uint8_t>(static_cast<uint32_t>(coeff) >> 1U);
        }
        d ^= prod;
        for (size_t b = 0U; b < 8U; ++b) {
            dst[i + b] = static_cast<uint8_t>((d >> static_cast<unsigned int>(b * 8U)) & 0xFFULL);
        }
        i += 8U;
    }
    for (; i < sliceBytes; ++i) {
        const uint32_t acc = static_cast<uint32_t>(dst[i]) ^ static_cast<uint32_t>(gfMul(factor, src[i]));
        dst[i]             = static_cast<uint8_t>(acc);
    }
}

/// @brief Invert a `dim x dim` (`1 <= dim <= 3`) Cauchy matrix over `GF(256)`.
/// @satisfies REQ-ID-002-06
/// @param mat Input square matrix (modified during elimination).
/// @param dim Matrix dimension (`1..3`).
/// @param outInv Destination inverse matrix.
/// @return True when inversion succeeds with non-zero pivots.
[[nodiscard]] constexpr bool invertSmallMatrix(uint8_t (&mat)[kMaxParityShards][kMaxParityShards], size_t dim,
    uint8_t (&outInv)[kMaxParityShards][kMaxParityShards]) noexcept
{
    for (size_t r = 0U; r < dim; ++r) {
        for (size_t c = 0U; c < dim; ++c) {
            outInv[r][c] = 0U;
        }
        outInv[r][r] = 1U;
    }
    for (size_t col = 0U; col < dim; ++col) {
        size_t piv = col;
        while ((piv < dim) && (mat[piv][col] == 0U)) {
            ++piv;
        }
        if (piv == dim) {
            return false;
        }
        for (size_t j = 0U; j < dim; ++j) {
            const uint8_t tm = mat[col][j];
            mat[col][j]      = mat[piv][j];
            mat[piv][j]      = tm;
            const uint8_t ti = outInv[col][j];
            outInv[col][j]   = outInv[piv][j];
            outInv[piv][j]   = ti;
        }
        const uint8_t invPiv = gfInv(mat[col][col]);
        for (size_t j = 0U; j < dim; ++j) {
            mat[col][j]    = gfMul(mat[col][j], invPiv);
            outInv[col][j] = gfMul(outInv[col][j], invPiv);
        }
        for (size_t r = 0U; r < dim; ++r) {
            if (r == col) {
                continue;
            }
            const uint8_t factor = mat[r][col];
            for (size_t j = 0U; j < dim; ++j) {
                const uint32_t m = static_cast<uint32_t>(mat[r][j]) ^ static_cast<uint32_t>(gfMul(factor, mat[col][j]));
                const uint32_t v
                    = static_cast<uint32_t>(outInv[r][j]) ^ static_cast<uint32_t>(gfMul(factor, outInv[col][j]));
                mat[r][j]    = static_cast<uint8_t>(m);
                outInv[r][j] = static_cast<uint8_t>(v);
            }
        }
    }
    return true;
}

/// @brief Encode one to three Cauchy `GF(256)` parity shards across a data stripe.
/// @satisfies REQ-ID-002-06
/// @param config Stripe data and parity shard counts.
/// @param stripe Stripe buffer view with all data shards present.
/// @param sliceBytes Byte prefix length per shard (`1..4096`).
/// @return `ParityStatus::Ok` when all parity shards are computed.
[[nodiscard]] constexpr ParityStatus encodeParity(
    const ParityConfig& config, StripeView& stripe, size_t sliceBytes = static_cast<size_t>(disk::kBlockBytes)) noexcept
{
    if (!validateParityConfig(config) || (sliceBytes == 0U) || (sliceBytes > static_cast<size_t>(disk::kBlockBytes))) {
        return ParityStatus::InvalidConfig;
    }
    for (size_t d = 0U; d < config.dataShards; ++d) {
        if ((stripe.dataBlocks[d] == nullptr) || !stripe.dataPresent[d]) {
            return ParityStatus::NullShard;
        }
    }
    for (size_t p = 0U; p < config.parityShards; ++p) {
        if (stripe.parityBlocks[p] == nullptr) {
            return ParityStatus::NullShard;
        }
        uint8_t* dst = stripe.parityBlocks[p]->bytes;
        for (size_t i = 0U; i < sliceBytes; ++i) {
            dst[i] = 0U;
        }
        for (size_t d = 0U; d < config.dataShards; ++d) {
            const uint8_t denom
                = static_cast<uint8_t>(static_cast<uint32_t>(p) ^ (kCauchyDataOffset + static_cast<uint32_t>(d)));
            accumulateScaledBlock(dst, stripe.dataBlocks[d]->bytes, gfInv(denom), sliceBytes);
        }
        stripe.parityPresent[p] = true;
    }
    return ParityStatus::Ok;
}

/// @brief Reconstruct up to `parityShards` missing data or parity shards in place.
/// @satisfies REQ-ID-002-06
/// @param config Stripe data and parity shard counts.
/// @param stripe Stripe buffer view marking present versus missing shards.
/// @param sliceBytes Byte prefix length per shard (`1..4096`).
/// @return `ParityStatus::Ok` when every missing shard is restored.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr ParityStatus reconstructShards(
    const ParityConfig& config, StripeView& stripe, size_t sliceBytes = static_cast<size_t>(disk::kBlockBytes)) noexcept
{
    if (!validateParityConfig(config) || (sliceBytes == 0U) || (sliceBytes > static_cast<size_t>(disk::kBlockBytes))) {
        return ParityStatus::InvalidConfig;
    }
    size_t missData[kMaxParityShards] { };
    size_t survPar[kMaxParityShards] { };
    size_t nMissD = 0U;
    size_t nSurvP = 0U;
    size_t nMissP = 0U;
    for (size_t d = 0U; d < config.dataShards; ++d) {
        if (stripe.dataBlocks[d] == nullptr) {
            return ParityStatus::NullShard;
        }
        if (!stripe.dataPresent[d]) {
            if (nMissD >= config.parityShards) {
                return ParityStatus::TooManyErasures;
            }
            missData[nMissD++] = d;
        }
    }
    for (size_t p = 0U; p < config.parityShards; ++p) {
        if (stripe.parityBlocks[p] == nullptr) {
            return ParityStatus::NullShard;
        }
        if (stripe.parityPresent[p]) {
            survPar[nSurvP++] = p;
        } else {
            ++nMissP;
        }
    }
    if ((nMissD + nMissP) > config.parityShards) {
        return ParityStatus::TooManyErasures;
    }
    if (nMissD == 0U) {
        return encodeParity(config, stripe, sliceBytes);
    }
    uint8_t mat[kMaxParityShards][kMaxParityShards] { };
    uint8_t inv[kMaxParityShards][kMaxParityShards] { };
    disk::BlockBuffer syn[kMaxParityShards] { };
    for (size_t row = 0U; row < nMissD; ++row) {
        const size_t pIdx = survPar[row];
        for (size_t i = 0U; i < sliceBytes; ++i) {
            syn[row].bytes[i] = stripe.parityBlocks[pIdx]->bytes[i];
        }
        for (size_t d = 0U; d < config.dataShards; ++d) {
            const uint8_t c = gfInv(
                static_cast<uint8_t>(static_cast<uint32_t>(pIdx) ^ (kCauchyDataOffset + static_cast<uint32_t>(d))));
            if (stripe.dataPresent[d]) {
                accumulateScaledBlock(syn[row].bytes, stripe.dataBlocks[d]->bytes, c, sliceBytes);
            }
        }
        for (size_t col = 0U; col < nMissD; ++col) {
            mat[row][col] = gfInv(static_cast<uint8_t>(
                static_cast<uint32_t>(pIdx) ^ (kCauchyDataOffset + static_cast<uint32_t>(missData[col]))));
        }
    }
    if (!invertSmallMatrix(mat, nMissD, inv)) {
        return ParityStatus::SingularMatrix;
    }
    for (size_t row = 0U; row < nMissD; ++row) {
        uint8_t* dst = stripe.dataBlocks[missData[row]]->bytes;
        for (size_t i = 0U; i < sliceBytes; ++i) {
            dst[i] = 0U;
        }
        for (size_t col = 0U; col < nMissD; ++col) {
            accumulateScaledBlock(dst, syn[col].bytes, inv[row][col], sliceBytes);
        }
        stripe.dataPresent[missData[row]] = true;
    }
    return encodeParity(config, stripe, sliceBytes);
}

} // namespace ironduke::security
