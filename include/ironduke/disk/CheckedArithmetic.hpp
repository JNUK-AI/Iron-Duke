#pragma once

#include <stddef.h>
#include <stdint.h>

/// @brief Atomic disk geometry, sector transport, superblock ring, commits, and mount recovery.
namespace ironduke::disk {

/// @brief Add two unsigned `64`-bit integers and reject wraparound.
/// @satisfies REQ-ID-001-08
/// @param a First unsigned operand.
/// @param b Second unsigned operand.
/// @param out Destination receiving the sum on success or `0` on overflow.
/// @return True when the sum fits inside `uint64_t`.
[[nodiscard]] constexpr bool checkedAdd(uint64_t a, uint64_t b, uint64_t& out) noexcept
{
    if (b > (UINT64_MAX - a)) {
        out = 0ULL;
        return false;
    }
    out = a + b;
    return true;
}

/// @brief Multiply two unsigned `64`-bit integers and reject wraparound.
/// @satisfies REQ-ID-001-08
/// @param a First unsigned operand.
/// @param b Second unsigned operand.
/// @param out Destination receiving the product on success or `0` on overflow.
/// @return True when the product fits inside `uint64_t`.
[[nodiscard]] constexpr bool checkedMultiply(uint64_t a, uint64_t b, uint64_t& out) noexcept
{
    if ((a != 0ULL) && (b > (UINT64_MAX / a))) {
        out = 0ULL;
        return false;
    }
    out = a * b;
    return true;
}

/// @brief Check whether half-open range `[offset, offset + len)` stays within `maxBound`.
/// @satisfies REQ-ID-001-08
/// @param offset Inclusive starting byte or block offset.
/// @param len Requested span length.
/// @param maxBound Exclusive upper bound limiting the range.
/// @return True when `offset <= maxBound` and `len <= maxBound - offset`.
[[nodiscard]] constexpr bool isValidRange(uint64_t offset, uint64_t len, uint64_t maxBound) noexcept
{
    return (offset <= maxBound) && (len <= (maxBound - offset));
}

/// @brief Align an unsigned `64`-bit value upward to a non-zero power-of-two boundary.
/// @satisfies REQ-ID-001-08
/// @param value Input byte offset or length.
/// @param alignment Power-of-two alignment boundary (`>= 1`).
/// @param out Destination receiving the aligned value on success or `0` on failure.
/// @return True when `alignment` is a valid power of two and rounding fits in `uint64_t`.
[[nodiscard]] constexpr bool checkedAlignUp(uint64_t value, uint64_t alignment, uint64_t& out) noexcept
{
    if ((alignment == 0ULL) || ((alignment & (alignment - 1ULL)) != 0ULL)) {
        out = 0ULL;
        return false;
    }
    const uint64_t mask = alignment - 1ULL;
    if (value > (UINT64_MAX - mask)) {
        out = 0ULL;
        return false;
    }
    out = (value + mask) & (~mask);
    return true;
}

/// @brief Compute ceiling division of `numerator` by positive `divisor` without overflow.
/// @satisfies REQ-ID-001-08
/// @param numerator Dividend value.
/// @param divisor Positive divisor value (`>= 1`).
/// @param out Destination receiving the quotient on success or `0` when `divisor == 0`.
/// @return True when `divisor` is non-zero.
[[nodiscard]] constexpr bool checkedCeilDiv(uint64_t numerator, uint64_t divisor, uint64_t& out) noexcept
{
    if (divisor == 0ULL) {
        out = 0ULL;
        return false;
    }
    out = (numerator / divisor) + (((numerator % divisor) != 0ULL) ? 1ULL : 0ULL);
    return true;
}

/// @brief Compute the inclusive element count `last - first + 1` without wraparound.
/// @satisfies REQ-ID-001-08
/// @param first Inclusive start value.
/// @param last Inclusive end value (`>= first`).
/// @param out Destination receiving the span count on success or `0` on failure.
/// @return True when `first <= last` and the count fits inside `uint64_t`.
[[nodiscard]] constexpr bool checkedInclusiveSpan(uint64_t first, uint64_t last, uint64_t& out) noexcept
{
    if (first > last) {
        out = 0ULL;
        return false;
    }
    const uint64_t diff = last - first;
    if (diff == UINT64_MAX) {
        out = 0ULL;
        return false;
    }
    out = diff + 1ULL;
    return true;
}

} // namespace ironduke::disk