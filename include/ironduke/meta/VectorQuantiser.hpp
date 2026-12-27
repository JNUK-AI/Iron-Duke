#pragma once

#include <stddef.h>
#include <stdint.h>

/// @brief Provenance ledgers, schema-typed attributes, namespace guards, and Q15 vector indexes.
namespace ironduke::meta {

/// @brief Minimum supported embedding dimension count (`64`).
inline constexpr size_t kMinVectorDims = 64U;

/// @brief Maximum supported embedding dimension count (`1536`).
inline constexpr size_t kMaxVectorDims = 1536U;

/// @brief Fixed-point `Q15` full-scale unit magnitude (`32767`).
inline constexpr int32_t kQ15Scale = 32767;

/// @brief Status codes returned by `Q15` vector quantisation routines.
/// @satisfies REQ-ID-008-05
enum class QuantStatus : uint8_t {
    /// @brief Embedding was normalised and quantised cleanly.
    Ok = 0U,
    /// @brief Dimension count or input pointer violated bounds.
    InvalidDimensions = 1U,
    /// @brief Input embedding contained `NaN` or `Inf`.
    NonFiniteInput = 2U,
    /// @brief Embedding Euclidean norm was zero or below the stability floor.
    ZeroNorm = 3U,
};

/// @brief Normalised `Q15` fixed-point vector supporting `64` to `1536` dimensions.
/// @satisfies REQ-ID-008-05
struct Q15Vector {
    /// @brief Active vector dimension count (`64..1536`).
    uint16_t dims { 0U };
    /// @brief Signed `Q15` fixed-point components clamped to `[-32767, 32767]`.
    int16_t values[kMaxVectorDims] { };
};

/// @brief Quantise a finite floating-point embedding into a normalised `Q15` vector.
/// @satisfies REQ-ID-008-05
/// @param input Pointer to `dims` double-precision components.
/// @param dims Dimension count (`64..1536`).
/// @param outVec Destination normalised `Q15` vector.
/// @return `QuantStatus::Ok` or fail-closed error status.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr QuantStatus quantiseNormalised(const double* input, size_t dims, Q15Vector& outVec) noexcept
{
    if ((input == nullptr) || (dims < kMinVectorDims) || (dims > kMaxVectorDims)) {
        return QuantStatus::InvalidDimensions;
    }
    const uint64_t expMask = 0x7FF0000000000000ULL;
    double maxAbs          = 0.0;
    for (size_t i = 0U; i < dims; ++i) {
        const uint64_t bits = __builtin_bit_cast(uint64_t, input[i]);
        if ((bits & expMask) == expMask) {
            return QuantStatus::NonFiniteInput;
        }
        const double mag = (input[i] < 0.0) ? -input[i] : input[i];
        if (mag > maxAbs) {
            maxAbs = mag;
        }
    }
    if (!(maxAbs > 0.0)) {
        return QuantStatus::ZeroNorm;
    }
    double scaledNormSq = 0.0;
    for (size_t i = 0U; i < dims; ++i) {
        const double s = input[i] / maxAbs;
        scaledNormSq += s * s;
    }
    if ((__builtin_bit_cast(uint64_t, scaledNormSq) & expMask) == expMask) {
        return QuantStatus::NonFiniteInput;
    }
    // Freestanding Newton-Raphson square root avoids host <cmath>.
    double scaledNorm = 1.0;
    for (size_t iter = 0U; iter < 40U; ++iter) {
        scaledNorm = 0.5 * (scaledNorm + (scaledNormSq / scaledNorm));
    }
    if (!(maxAbs * scaledNorm > 1.0e-9)) {
        return QuantStatus::ZeroNorm;
    }
    outVec.dims = static_cast<uint16_t>(dims);
    for (size_t i = 0U; i < dims; ++i) {
        const double scaled = ((input[i] / maxAbs) / scaledNorm) * static_cast<double>(kQ15Scale);
        double rounded      = (scaled >= 0.0) ? (scaled + 0.5) : (scaled - 0.5);
        if (rounded > static_cast<double>(kQ15Scale)) {
            rounded = static_cast<double>(kQ15Scale);
        } else if (rounded < static_cast<double>(-kQ15Scale)) {
            rounded = static_cast<double>(-kQ15Scale);
        } else {
            // Leave in-range rounded component untouched.
        }
        outVec.values[i] = static_cast<int16_t>(rounded);
    }
    for (size_t i = dims; i < kMaxVectorDims; ++i) {
        outVec.values[i] = 0;
    }
    return QuantStatus::Ok;
}

/// @brief Compute the exact `64`-bit integer dot product of two `Q15` vectors.
/// @satisfies REQ-ID-008-05
/// @param lhs First normalised `Q15` vector.
/// @param rhs Second normalised `Q15` vector.
/// @return Exact signed `64`-bit dot product, or `0` on mismatched dimensions.
[[nodiscard]] constexpr int64_t dotProductQ15(const Q15Vector& lhs, const Q15Vector& rhs) noexcept
{
    if ((lhs.dims != rhs.dims) || (lhs.dims < kMinVectorDims) || (lhs.dims > kMaxVectorDims)) {
        return 0LL;
    }
    int64_t acc = 0LL;
    for (size_t i = 0U; i < static_cast<size_t>(lhs.dims); ++i) {
        acc += static_cast<int64_t>(lhs.values[i]) * static_cast<int64_t>(rhs.values[i]);
    }
    return acc;
}

} // namespace ironduke::meta
