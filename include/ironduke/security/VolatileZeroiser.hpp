#pragma once

#include <stddef.h>
#include <stdint.h>

/// @brief Cryptographic hashing, Merkle verification, encryption, zeroing, parity, and scrubbing.
namespace ironduke::security {

/// @brief Overwrite `byteLen` bytes at `buffer` with zero using volatile stores.
/// @satisfies REQ-ID-002-05
/// @param buffer Target memory pointer (`nullptr` returns safely).
/// @param byteLen Number of bytes to overwrite with zero.
inline void volatileZero(uint8_t* buffer, size_t byteLen) noexcept
{
    if ((buffer == nullptr) || (byteLen == 0U)) {
        return;
    }
    buffer[0]              = 0U;
    volatile uint8_t* sink = buffer;
    for (size_t i = 0U; i < byteLen; ++i) {
        sink[i] = 0U;
    }
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__ESBMC__)
    __asm__ volatile("" : : "r"(sink) : "memory");
#endif
}

/// @brief Clear a mutable byte span using volatile zero stores.
/// @satisfies REQ-ID-002-05
/// @param buffer Target memory pointer.
/// @param byteLen Number of bytes to clear.
inline void zeroSpan(uint8_t* buffer, size_t byteLen) noexcept
{
    volatileZero(buffer, byteLen);
}

/// @brief Fixed-capacity secret buffer that scrubs all bytes on destruction.
/// @satisfies REQ-ID-002-05
/// @tparam Capacity Buffer size in bytes.
template <size_t Capacity> struct ScrubbedBuffer final {
    /// @brief Raw secret storage cleared automatically on scope exit.
    uint8_t bytes[Capacity] { };

    /// @brief Construct a zero-initialised scrubbed buffer.
    /// @satisfies REQ-ID-002-05
    constexpr ScrubbedBuffer() noexcept = default;

    /// @brief Overwrite all stored bytes with zero before release.
    /// @satisfies REQ-ID-002-05
    ~ScrubbedBuffer() noexcept
    {
        volatileZero(bytes, Capacity);
    }

    /// @brief Disallow copy construction to avoid unzeroed secret duplicates.
    /// @satisfies REQ-ID-002-05
    ScrubbedBuffer(const ScrubbedBuffer&) = delete;

    /// @brief Disallow copy assignment to avoid unzeroed secret duplicates.
    /// @satisfies REQ-ID-002-05
    ScrubbedBuffer& operator=(const ScrubbedBuffer&) = delete;

    /// @brief Disallow move construction to keep buffer ownership pinned.
    /// @satisfies REQ-ID-002-05
    ScrubbedBuffer(ScrubbedBuffer&&) noexcept = delete;

    /// @brief Disallow move assignment to keep buffer ownership pinned.
    /// @satisfies REQ-ID-002-05
    ScrubbedBuffer& operator=(ScrubbedBuffer&&) noexcept = delete;

    /// @brief Scrub all stored bytes immediately with volatile zero stores.
    /// @satisfies REQ-ID-002-05
    void scrub() noexcept
    {
        if constexpr (Capacity > 0U) {
            bytes[0] = 0U;
        }
        volatileZero(bytes, Capacity);
    }
};

} // namespace ironduke::security
