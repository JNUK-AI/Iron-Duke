#pragma once

#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/VolatileZeroiser.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Cryptographic hashing, Merkle verification, encryption, zeroing, parity, and scrubbing.
namespace ironduke::security {

/// @brief Fixed `ChaCha20-Poly1305` key size in bytes (`256` bits).
inline constexpr size_t kAeadKeyBytes = 32U;

/// @brief Fixed `ChaCha20-Poly1305` nonce size in bytes (`96` bits).
inline constexpr size_t kAeadNonceBytes = 12U;

/// @brief Fixed `Poly1305` authentication tag size in bytes (`128` bits).
inline constexpr size_t kAeadTagBytes = 16U;

/// @brief Fixed `ChaCha20` keystream block size in bytes.
inline constexpr size_t kChaChaBlockBytes = 64U;

/// @brief Fixed `Poly1305` message block size in bytes.
inline constexpr size_t kPolyBlockBytes = 16U;

/// @brief Number of `64 B` `ChaCha20` blocks covering one `4096 B` volume block.
inline constexpr uint32_t kAeadBlocksPerBlock = 64U;

/// @brief Maximum subvolume ID accepted by `BLAKE3`-derived block nonces.
inline constexpr uint64_t kMaxAeadSubvolumeId = UINT64_MAX;

/// @brief Maximum commit generation accepted by `BLAKE3`-derived block nonces.
inline constexpr uint64_t kMaxAeadGeneration = UINT64_MAX;

/// @brief Domain separation context string for `BLAKE3`-derived `AEAD` block nonces.
inline constexpr char kAeadNonceContext[] = "ironduke aead block nonce v1";

/// @brief Byte length of `kAeadNonceContext` excluding the null terminator.
inline constexpr size_t kAeadNonceContextLen = sizeof(kAeadNonceContext) - 1U;

/// @brief Bit offset of the `36`-bit block index inside the `96`-bit nonce.
inline constexpr unsigned int kNonceBlockShift = 24U;

/// @brief Bit offset of the lower `4` generation bits inside the low `64`-bit nonce word.
inline constexpr unsigned int kNonceGenLoShift = 60U;

/// @brief Right shift extracting the upper `32` generation bits for the high nonce word.
inline constexpr unsigned int kNonceGenHiShift = 4U;

/// @brief `RFC 8439` `ChaCha20` constant words spelling `"expand 32-byte k"`.
inline constexpr uint32_t kChaChaConstants[4] = { 0x61707865U, 0x3320646EU, 0x79622D32U, 0x6B206574U };

/// @brief Quarter-round index schedule for `ChaCha20` column and diagonal passes.
inline constexpr size_t kChaChaLanes[8][4] = {
    { 0U, 4U, 8U, 12U },
    { 1U, 5U, 9U, 13U },
    { 2U, 6U, 10U, 14U },
    { 3U, 7U, 11U, 15U },
    { 0U, 5U, 10U, 15U },
    { 1U, 6U, 11U, 12U },
    { 2U, 7U, 8U, 13U },
    { 3U, 4U, 9U, 14U },
};

/// @brief Number of `ChaCha20` double rounds (`20` rounds total).
inline constexpr size_t kChaChaDoubleRounds = 10U;

/// @brief `26`-bit limb mask used for constant-time `Poly1305` arithmetic modulo `2^130 - 5`.
inline constexpr uint64_t kPolyLimbMask = 0x3FFFFFFULL;

/// @brief Shift width in bits per `Poly1305` limb.
inline constexpr unsigned int kPolyLimbBits = 26U;

/// @brief Fixed `32 B` symmetric key for `ChaCha20-Poly1305`.
/// @satisfies REQ-ID-002-03
struct AeadKey {
    /// @brief Raw key bytes.
    uint8_t bytes[kAeadKeyBytes] { };
};

static_assert(sizeof(AeadKey) == 32U, "AeadKey must equal 32 B");

/// @brief Fixed `12 B` (`96`-bit) unique nonce for `ChaCha20-Poly1305`.
/// @satisfies REQ-ID-002-03
struct AeadNonce {
    /// @brief Raw little-endian nonce bytes.
    uint8_t bytes[kAeadNonceBytes] { };
};

static_assert(sizeof(AeadNonce) == 12U, "AeadNonce must equal 12 B");

/// @brief Fixed `16 B` (`128`-bit) `Poly1305` authentication tag.
/// @satisfies REQ-ID-002-03
struct AeadTag {
    /// @brief Raw little-endian authentication tag bytes.
    uint8_t bytes[kAeadTagBytes] { };
};

static_assert(sizeof(AeadTag) == 16U, "AeadTag must equal 16 B");

/// @brief Derive a `96`-bit nonce from the full `(subvolumeId, blockIdx, generation)` tuple.
/// @satisfies REQ-ID-002-03
/// @param identity Block identity tuple covering full `64`-bit subvolume and generation IDs.
/// @param outNonce Destination `12 B` nonce updated on success.
/// @return True when block index lies inside volume bounds and generation is non-zero.
[[nodiscard]] constexpr bool deriveBlockNonce(const BlockIdentity& identity, AeadNonce& outNonce) noexcept
{
    if ((identity.blockIdx >= disk::kMaxVolumeBlocks) || (identity.generation == 0ULL)) {
        return false;
    }
    uint8_t idWire[kBlockIdentityWireBytes] { };
    const uint64_t fields[3] = { identity.subvolumeId, identity.blockIdx, identity.generation };
    for (size_t f = 0U; f < 3U; ++f) {
        for (size_t b = 0U; b < 8U; ++b) {
            idWire[(f * 8U) + b] = static_cast<uint8_t>((fields[f] >> static_cast<unsigned int>(b * 8U)) & 0xFFULL);
        }
    }
    Digest256 nonceDigest = deriveKey(kAeadNonceContext, kAeadNonceContextLen, idWire, kBlockIdentityWireBytes);
    for (size_t i = 0U; i < kAeadNonceBytes; ++i) {
        outNonce.bytes[i] = nonceDigest.bytes[i];
    }
    if !consteval {
        volatileZero(nonceDigest.bytes, sizeof(nonceDigest.bytes));
    }
    return true;
}

/// @brief Compare two `128`-bit `Poly1305` tags in constant time.
/// @satisfies REQ-ID-002-03
/// @param lhs First authentication tag.
/// @param rhs Second authentication tag.
/// @return True when every tag byte matches identically.
[[nodiscard]] constexpr bool verifyTagConstantTime(const AeadTag& lhs, const AeadTag& rhs) noexcept
{
    uint32_t diff = 0U;
    for (size_t i = 0U; i < kAeadTagBytes; ++i) {
        const uint32_t a = static_cast<uint32_t>(lhs.bytes[i]);
        const uint32_t b = static_cast<uint32_t>(rhs.bytes[i]);
        diff             = diff | (a ^ b);
    }
    return diff == 0U;
}

/// @brief Generate one `64 B` `RFC 8439` `ChaCha20` keystream block.
/// @satisfies REQ-ID-002-03
/// @param key Secret `32 B` key.
/// @param counter `32`-bit block counter.
/// @param nonce Unique `12 B` nonce.
/// @param outStream Destination `64 B` keystream buffer.
constexpr void chacha20Block(
    const AeadKey& key, uint32_t counter, const AeadNonce& nonce, uint8_t (&outStream)[kChaChaBlockBytes]) noexcept
{
    uint32_t base[16] { kChaChaConstants[0], kChaChaConstants[1], kChaChaConstants[2], kChaChaConstants[3] };
    for (size_t i = 0U; i < 8U; ++i) {
        const size_t o = i * 4U;
        base[4U + i]   = static_cast<uint32_t>(key.bytes[o]) | (static_cast<uint32_t>(key.bytes[o + 1U]) << 8U)
            | (static_cast<uint32_t>(key.bytes[o + 2U]) << 16U) | (static_cast<uint32_t>(key.bytes[o + 3U]) << 24U);
        if (i < 3U) {
            base[13U + i] = static_cast<uint32_t>(nonce.bytes[o]) | (static_cast<uint32_t>(nonce.bytes[o + 1U]) << 8U)
                | (static_cast<uint32_t>(nonce.bytes[o + 2U]) << 16U)
                | (static_cast<uint32_t>(nonce.bytes[o + 3U]) << 24U);
        }
    }
    base[12] = counter;
    uint32_t st[16] { };
    for (size_t i = 0U; i < 16U; ++i) {
        st[i] = base[i];
    }
    for (size_t dr = 0U; dr < kChaChaDoubleRounds; ++dr) {
        for (size_t k = 0U; k < 8U; ++k) {
            uint32_t& a = st[kChaChaLanes[k][0]];
            uint32_t& b = st[kChaChaLanes[k][1]];
            uint32_t& c = st[kChaChaLanes[k][2]];
            uint32_t& d = st[kChaChaLanes[k][3]];
            a += b;
            d = ((d ^ a) << 16U) | ((d ^ a) >> 16U);
            c += d;
            b = ((b ^ c) << 12U) | ((b ^ c) >> 20U);
            a += b;
            d = ((d ^ a) << 8U) | ((d ^ a) >> 24U);
            c += d;
            b = ((b ^ c) << 7U) | ((b ^ c) >> 25U);
        }
    }
    for (size_t i = 0U; i < 16U; ++i) {
        const uint32_t w        = st[i] + base[i];
        outStream[i * 4U]       = static_cast<uint8_t>(w & 0xFFU);
        outStream[(i * 4U) + 1] = static_cast<uint8_t>((w >> 8U) & 0xFFU);
        outStream[(i * 4U) + 2] = static_cast<uint8_t>((w >> 16U) & 0xFFU);
        outStream[(i * 4U) + 3] = static_cast<uint8_t>((w >> 24U) & 0xFFU);
        if !consteval {
            *static_cast<volatile uint32_t*>(&base[i]) = 0U;
            *static_cast<volatile uint32_t*>(&st[i])   = 0U;
        }
    }
}

/// @brief Absorb one `16 B` block into the `Poly1305` `26`-bit limb accumulator.
/// @satisfies REQ-ID-002-03
/// @param acc Running five-limb accumulator modulo `2^130 - 5`.
/// @param rLimbs Clamped five-limb `Poly1305` multiplier `r`.
/// @param block Pointer to `16 B` padded input block.
/// @param hiBit High padding bit (`1 << 24` for full `16 B` blocks).
constexpr void poly1305ProcessBlock(
    uint64_t (&acc)[5], const uint64_t (&rLimbs)[5], const uint8_t* block, uint64_t hiBit) noexcept
{
    uint64_t t0 = 0ULL;
    uint64_t t1 = 0ULL;
    for (size_t i = 0U; i < 8U; ++i) {
        t0 = t0 | (static_cast<uint64_t>(block[i]) << static_cast<unsigned int>(i * 8U));
        t1 = t1 | (static_cast<uint64_t>(block[8U + i]) << static_cast<unsigned int>(i * 8U));
    }
    acc[0] += t0 & kPolyLimbMask;
    acc[1] += (t0 >> 26U) & kPolyLimbMask;
    acc[2] += ((t0 >> 52U) | (t1 << 12U)) & kPolyLimbMask;
    acc[3] += (t1 >> 14U) & kPolyLimbMask;
    acc[4] += (t1 >> 40U) | hiBit;
    const uint64_t s[5] = { 0ULL, rLimbs[1] * 5ULL, rLimbs[2] * 5ULL, rLimbs[3] * 5ULL, rLimbs[4] * 5ULL };
    uint64_t prod[5] { };
    for (size_t r = 0U; r < 5U; ++r) {
        uint64_t sum = 0ULL;
        for (size_t k = 0U; k < 5U; ++k) {
            const uint64_t coeff = (k <= r) ? rLimbs[r - k] : s[5U + r - k];
            sum += acc[k] * coeff;
        }
        prod[r] = sum;
    }
    uint64_t carry = 0ULL;
    for (size_t r = 0U; r < 5U; ++r) {
        prod[r] += carry;
        carry  = prod[r] >> kPolyLimbBits;
        acc[r] = prod[r] & kPolyLimbMask;
    }
    acc[0] += carry * 5ULL;
    carry  = acc[0] >> kPolyLimbBits;
    acc[0] = acc[0] & kPolyLimbMask;
    acc[1] += carry;
}

/// @brief Compute an `RFC 8439` `Poly1305` `AEAD` authentication tag over `AAD` and ciphertext.
/// @satisfies REQ-ID-002-03
/// @param oneTimeKey `32 B` one-time key generated at `ChaCha20` counter `0`.
/// @param aad Additional authenticated data pointer.
/// @param aadLen Byte length of `aad`.
/// @param ciphertext Encrypted payload pointer.
/// @param ctLen Byte length of `ciphertext`.
/// @return Resulting `16 B` `Poly1305` tag.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr AeadTag poly1305Mac(const uint8_t (&oneTimeKey)[kAeadKeyBytes], const uint8_t* aad,
    size_t aadLen, const uint8_t* ciphertext, size_t ctLen) noexcept
{
    uint64_t keyW[4] { };
    for (size_t i = 0U; i < 8U; ++i) {
        const unsigned int sh = static_cast<unsigned int>(i * 8U);
        keyW[0] |= static_cast<uint64_t>(oneTimeKey[i]) << sh;
        keyW[1] |= static_cast<uint64_t>(oneTimeKey[8U + i]) << sh;
        keyW[2] |= static_cast<uint64_t>(oneTimeKey[16U + i]) << sh;
        keyW[3] |= static_cast<uint64_t>(oneTimeKey[24U + i]) << sh;
    }
    const uint64_t rLo = keyW[0] & 0x0FFFFFFC0FFFFFFFULL;
    const uint64_t rHi = keyW[1] & 0x0FFFFFFC0FFFFFFCULL;
    uint64_t r[5] { rLo & kPolyLimbMask, (rLo >> 26U) & kPolyLimbMask, ((rLo >> 52U) | (rHi << 12U)) & kPolyLimbMask,
        (rHi >> 14U) & kPolyLimbMask, rHi >> 40U };
    uint64_t acc[5] { };
    const uint8_t* segPtr[2] = { aad, ciphertext };
    const size_t segLen[2]   = { (aad == nullptr) ? 0U : aadLen, (ciphertext == nullptr) ? 0U : ctLen };
    for (size_t s = 0U; s < 2U; ++s) {
        for (size_t off = 0U; off < segLen[s]; off += kPolyBlockBytes) {
            uint8_t blk[kPolyBlockBytes] { };
            const size_t rem = segLen[s] - off;
            const size_t n   = (rem > kPolyBlockBytes) ? kPolyBlockBytes : rem;
            for (size_t i = 0U; i < n; ++i) {
                blk[i] = segPtr[s][off + i];
            }
            poly1305ProcessBlock(acc, r, blk, 1ULL << 24U);
        }
    }
    uint8_t lenBlk[kPolyBlockBytes] { };
    for (size_t i = 0U; i < 8U; ++i) {
        lenBlk[i]
            = static_cast<uint8_t>((static_cast<uint64_t>(segLen[0]) >> static_cast<unsigned int>(i * 8U)) & 0xFFULL);
        lenBlk[8U + i]
            = static_cast<uint8_t>((static_cast<uint64_t>(segLen[1]) >> static_cast<unsigned int>(i * 8U)) & 0xFFULL);
    }
    poly1305ProcessBlock(acc, r, lenBlk, 1ULL << 24U);
    uint64_t c = 0ULL;
    for (size_t i = 1U; i < 5U; ++i) {
        acc[i] += c;
        c = acc[i] >> kPolyLimbBits;
        acc[i] &= kPolyLimbMask;
    }
    acc[0] += c * 5ULL;
    c = acc[0] >> kPolyLimbBits;
    acc[0] &= kPolyLimbMask;
    for (size_t i = 1U; i < 4U; ++i) {
        acc[i] += c;
        c = acc[i] >> kPolyLimbBits;
        acc[i] &= kPolyLimbMask;
    }
    acc[4] += c;
    uint64_t g[5] { };
    c = 5ULL;
    for (size_t i = 0U; i < 4U; ++i) {
        g[i] = acc[i] + c;
        c    = g[i] >> kPolyLimbBits;
        g[i] &= kPolyLimbMask;
    }
    g[4]                = acc[4] + c - (1ULL << kPolyLimbBits);
    const uint64_t mask = (g[4] >> 63U) - 1ULL;
    g[4] &= kPolyLimbMask;
    for (size_t i = 0U; i < 5U; ++i) {
        acc[i] = (acc[i] & (~mask)) | (g[i] & mask);
    }
    const uint64_t hLo   = acc[0] + (acc[1] << 26U) + (acc[2] << 52U);
    const uint64_t hHi   = (acc[2] >> 12U) + (acc[3] << 14U) + (acc[4] << 40U);
    const uint64_t outLo = hLo + keyW[2];
    const uint64_t outHi = hHi + keyW[3] + ((outLo < hLo) ? 1ULL : 0ULL);
    AeadTag tag { };
    for (size_t i = 0U; i < 8U; ++i) {
        tag.bytes[i]      = static_cast<uint8_t>((outLo >> static_cast<unsigned int>(i * 8U)) & 0xFFULL);
        tag.bytes[8U + i] = static_cast<uint8_t>((outHi >> static_cast<unsigned int>(i * 8U)) & 0xFFULL);
    }
    if !consteval {
        for (size_t i = 0U; i < 4U; ++i) {
            volatile uint64_t* kSlot = &keyW[i];
            *kSlot                   = 0ULL;
        }
        for (size_t i = 0U; i < 5U; ++i) {
            volatile uint64_t* aSlot = &acc[i];
            volatile uint64_t* rSlot = &r[i];
            volatile uint64_t* gSlot = &g[i];
            *aSlot                   = 0ULL;
            *rSlot                   = 0ULL;
            *gSlot                   = 0ULL;
        }
    }
    return tag;
}

/// @brief Encrypt and authenticate one `4096 B` block using `ChaCha20-Poly1305`.
/// @satisfies REQ-ID-002-03
/// @param key Secret `32 B` subvolume encryption key.
/// @param identity Unique `(subvolumeId, blockIdx, generation)` identity for nonce and `AAD`.
/// @param plainBlock Input `4096 B` plaintext block.
/// @param outCipherBlock Destination `4096 B` ciphertext block.
/// @param outTag Destination `16 B` `Poly1305` tag.
/// @return True when nonce derivation passes and encryption completes.
[[nodiscard]] inline bool sealBlock(const AeadKey& key, const BlockIdentity& identity,
    const disk::BlockBuffer& plainBlock, disk::BlockBuffer& outCipherBlock, AeadTag& outTag) noexcept
{
    AeadNonce nonce { };
    if (!deriveBlockNonce(identity, nonce)) {
        return false;
    }
    uint8_t aadWire[kBlockIdentityWireBytes] { };
    const uint64_t fields[3] = { identity.subvolumeId, identity.blockIdx, identity.generation };
    for (size_t f = 0U; f < 3U; ++f) {
        for (size_t b = 0U; b < 8U; ++b) {
            aadWire[(f * 8U) + b] = static_cast<uint8_t>((fields[f] >> static_cast<unsigned int>(b * 8U)) & 0xFFULL);
        }
    }
    uint8_t otkStream[kChaChaBlockBytes] { };
    chacha20Block(key, 0U, nonce, otkStream);
    uint8_t otk[kAeadKeyBytes] { };
    for (size_t i = 0U; i < kAeadKeyBytes; ++i) {
        otk[i] = otkStream[i];
    }
    volatileZero(otkStream, sizeof(otkStream));
    uint8_t stream[kChaChaBlockBytes] { };
    for (uint32_t blk = 0U; blk < kAeadBlocksPerBlock; ++blk) {
        chacha20Block(key, blk + 1U, nonce, stream);
        const size_t base = static_cast<size_t>(blk) * kChaChaBlockBytes;
        for (size_t i = 0U; i < kChaChaBlockBytes; ++i) {
            const uint32_t x = static_cast<uint32_t>(plainBlock.bytes[base + i]) ^ static_cast<uint32_t>(stream[i]);
            outCipherBlock.bytes[base + i] = static_cast<uint8_t>(x);
        }
    }
    volatileZero(stream, sizeof(stream));
    outTag = poly1305Mac(
        otk, aadWire, kBlockIdentityWireBytes, outCipherBlock.bytes, static_cast<size_t>(disk::kBlockBytes));
    volatileZero(otk, sizeof(otk));
    return true;
}

/// @brief Verify authentication tag and decrypt one `4096 B` block using `ChaCha20-Poly1305`.
/// @satisfies REQ-ID-002-03
/// @param key Secret `32 B` subvolume encryption key.
/// @param identity Unique `(subvolumeId, blockIdx, generation)` identity for nonce and `AAD`.
/// @param cipherBlock Input `4096 B` ciphertext block.
/// @param expectedTag Stored `16 B` `Poly1305` authentication tag.
/// @param outPlainBlock Destination `4096 B` plaintext buffer (zeroed on failure).
/// @return True only when nonce derivation and constant-time tag checks pass.
[[nodiscard]] inline bool openBlock(const AeadKey& key, const BlockIdentity& identity,
    const disk::BlockBuffer& cipherBlock, const AeadTag& expectedTag, disk::BlockBuffer& outPlainBlock) noexcept
{
    AeadNonce nonce { };
    if (!deriveBlockNonce(identity, nonce)) {
        volatileZero(outPlainBlock.bytes, sizeof(outPlainBlock.bytes));
        return false;
    }
    uint8_t aadWire[kBlockIdentityWireBytes] { };
    const uint64_t fields[3] = { identity.subvolumeId, identity.blockIdx, identity.generation };
    for (size_t f = 0U; f < 3U; ++f) {
        for (size_t b = 0U; b < 8U; ++b) {
            aadWire[(f * 8U) + b] = static_cast<uint8_t>((fields[f] >> static_cast<unsigned int>(b * 8U)) & 0xFFULL);
        }
    }
    uint8_t otkStream[kChaChaBlockBytes] { };
    chacha20Block(key, 0U, nonce, otkStream);
    uint8_t otk[kAeadKeyBytes] { };
    for (size_t i = 0U; i < kAeadKeyBytes; ++i) {
        otk[i] = otkStream[i];
    }
    volatileZero(otkStream, sizeof(otkStream));
    const AeadTag actualTag
        = poly1305Mac(otk, aadWire, kBlockIdentityWireBytes, cipherBlock.bytes, static_cast<size_t>(disk::kBlockBytes));
    volatileZero(otk, sizeof(otk));
    if (!verifyTagConstantTime(expectedTag, actualTag)) {
        volatileZero(outPlainBlock.bytes, sizeof(outPlainBlock.bytes));
        return false;
    }
    uint8_t stream[kChaChaBlockBytes] { };
    for (uint32_t blk = 0U; blk < kAeadBlocksPerBlock; ++blk) {
        chacha20Block(key, blk + 1U, nonce, stream);
        const size_t base = static_cast<size_t>(blk) * kChaChaBlockBytes;
        for (size_t i = 0U; i < kChaChaBlockBytes; ++i) {
            const uint32_t x = static_cast<uint32_t>(cipherBlock.bytes[base + i]) ^ static_cast<uint32_t>(stream[i]);
            outPlainBlock.bytes[base + i] = static_cast<uint8_t>(x);
        }
    }
    volatileZero(stream, sizeof(stream));
    return true;
}

} // namespace ironduke::security
