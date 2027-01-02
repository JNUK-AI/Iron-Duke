#pragma once

#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/security/VolatileZeroiser.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Cryptographic hashing, Merkle verification, encryption, zeroing, parity, and scrubbing.
namespace ironduke::security {

/// @brief Fixed byte width of a `256`-bit `BLAKE3` digest.
inline constexpr size_t kBlake3DigestBytes = 32U;

/// @brief Fixed byte width of a `Digest256` value object.
inline constexpr size_t kDigest256Bytes = 32U;

/// @brief Fixed byte width of one `BLAKE3` compression input block.
inline constexpr size_t kBlake3BlockBytes = 64U;

/// @brief Fixed byte width of one `BLAKE3` leaf chunk.
inline constexpr size_t kBlake3ChunkBytes = 1024U;

/// @brief Number of `32`-bit words in a chaining value or digest.
inline constexpr size_t kBlake3CvWords = 8U;

/// @brief Number of `32`-bit words in a `BLAKE3` message block or state.
inline constexpr size_t kBlake3BlockWords = 16U;

/// @brief Number of compression mixing rounds specified by `BLAKE3`.
inline constexpr size_t kBlake3Rounds = 7U;

/// @brief Maximum supported context string length for key derivation in bytes.
inline constexpr size_t kBlake3MaxContextBytes = 256U;

/// @brief Maximum tree stack depth for bounded iterative `BLAKE3` reduction.
inline constexpr size_t kBlake3MaxStackDepth = 56U;

/// @brief Domain flag marking the first block of a chunk.
inline constexpr uint32_t kBlake3ChunkStart = 1U;

/// @brief Domain flag marking the final block of a chunk.
inline constexpr uint32_t kBlake3ChunkEnd = 2U;

/// @brief Domain flag marking an internal Merkle parent compression.
inline constexpr uint32_t kBlake3Parent = 4U;

/// @brief Domain flag marking the root compression that outputs a digest.
inline constexpr uint32_t kBlake3Root = 8U;

/// @brief Domain flag enabling keyed `BLAKE3` authentication hashing.
inline constexpr uint32_t kBlake3KeyedHash = 16U;

/// @brief Domain flag hashing the context string in key derivation mode.
inline constexpr uint32_t kBlake3DeriveKeyContext = 32U;

/// @brief Domain flag hashing key material in key derivation mode.
inline constexpr uint32_t kBlake3DeriveKeyMaterial = 64U;

/// @brief Internal flag selecting root output on single-chunk inputs.
inline constexpr uint32_t kBlake3SingleChunkRootBit = 0x80000000U;

/// @brief Standard `BLAKE3` initialisation vector words.
inline constexpr uint32_t kBlake3Iv[kBlake3CvWords] = {
    0x6A09E667U,
    0xBB67AE85U,
    0x3C6EF372U,
    0xA54FF53AU,
    0x510E527FU,
    0x9B05688CU,
    0x1F83D9ABU,
    0x5BE0CD19U,
};

/// @brief Column and diagonal state indices for the eight `BLAKE3` quarter rounds.
inline constexpr size_t kBlake3Lanes[kBlake3CvWords][4] = {
    { 0U, 4U, 8U, 12U },
    { 1U, 5U, 9U, 13U },
    { 2U, 6U, 10U, 14U },
    { 3U, 7U, 11U, 15U },
    { 0U, 5U, 10U, 15U },
    { 1U, 6U, 11U, 12U },
    { 2U, 7U, 8U, 13U },
    { 3U, 4U, 9U, 14U },
};

/// @brief Message word permutation schedule between `BLAKE3` compression rounds.
inline constexpr size_t kBlake3Perm[kBlake3BlockWords] = {
    2U,
    6U,
    3U,
    10U,
    7U,
    0U,
    4U,
    13U,
    1U,
    11U,
    12U,
    5U,
    9U,
    14U,
    15U,
    8U,
};

/// @brief Right-rotation bit counts for one `BLAKE3` quarter-round mix.
inline constexpr unsigned int kBlake3RotA = 16U;

/// @brief Second right-rotation count for one `BLAKE3` quarter-round mix.
inline constexpr unsigned int kBlake3RotB = 12U;

/// @brief Third right-rotation count for one `BLAKE3` quarter-round mix.
inline constexpr unsigned int kBlake3RotC = 8U;

/// @brief Fourth right-rotation count for one `BLAKE3` quarter-round mix.
inline constexpr unsigned int kBlake3RotD = 7U;

/// @brief Bit width of one `BLAKE3` compression word.
inline constexpr unsigned int kBlake3WordBits = 32U;

/// @brief Shift width in bits per byte inside a `32`-bit little-endian word.
inline constexpr unsigned int kBlake3ByteShift = 8U;

/// @brief Fixed `32 B` (`256`-bit) `BLAKE3` cryptographic digest.
/// @satisfies REQ-ID-002-01
struct Digest256 {
    /// @brief Raw little-endian digest bytes.
    uint8_t bytes[kBlake3DigestBytes] { };
};

static_assert(sizeof(Digest256) == 32U, "Digest256 must equal 32 B");

/// @brief Apply one constant-time `BLAKE3` quarter-round step to `state`.
/// @satisfies REQ-ID-002-01
/// @param state Working `16`-word compression matrix.
/// @param laneIdx Lane index selecting column or diagonal indices (`0..7`).
/// @param mx First message word mixed into the lane.
/// @param my Second message word mixed into the lane.
constexpr void mixQuarter(uint32_t (&state)[kBlake3BlockWords], size_t laneIdx, uint32_t mx, uint32_t my) noexcept
{
    const size_t ia = kBlake3Lanes[laneIdx][0];
    const size_t ib = kBlake3Lanes[laneIdx][1];
    const size_t ic = kBlake3Lanes[laneIdx][2];
    const size_t id = kBlake3Lanes[laneIdx][3];
    state[ia]       = state[ia] + state[ib] + mx;
    uint32_t tmp    = state[id] ^ state[ia];
    state[id]       = (tmp >> kBlake3RotA) | (tmp << (kBlake3WordBits - kBlake3RotA));
    state[ic]       = state[ic] + state[id];
    tmp             = state[ib] ^ state[ic];
    state[ib]       = (tmp >> kBlake3RotB) | (tmp << (kBlake3WordBits - kBlake3RotB));
    state[ia]       = state[ia] + state[ib] + my;
    tmp             = state[id] ^ state[ia];
    state[id]       = (tmp >> kBlake3RotC) | (tmp << (kBlake3WordBits - kBlake3RotC));
    state[ic]       = state[ic] + state[id];
    tmp             = state[ib] ^ state[ic];
    state[ib]       = (tmp >> kBlake3RotD) | (tmp << (kBlake3WordBits - kBlake3RotD));
}

/// @brief Run the seven-round `BLAKE3` compression function on `blockWords`.
/// @satisfies REQ-ID-002-01
/// @param cv Input `8`-word chaining value.
/// @param blockWords Input `16`-word message block.
/// @param meta Four-word metadata `{counterLo, counterHi, blockLen, flags}`.
/// @param outCv Destination `8`-word chaining value.
constexpr void compressWords(const uint32_t (&cv)[kBlake3CvWords], const uint32_t (&blockWords)[kBlake3BlockWords],
    const uint32_t (&meta)[4], uint32_t (&outCv)[kBlake3CvWords]) noexcept
{
    uint32_t state[kBlake3BlockWords] { };
    uint32_t msg[kBlake3BlockWords] { };
    for (size_t i = 0U; i < kBlake3CvWords; ++i) {
        state[i] = cv[i];
    }
    for (size_t i = 0U; i < 4U; ++i) {
        state[kBlake3CvWords + i] = kBlake3Iv[i];
        state[12U + i]            = meta[i];
    }
    for (size_t i = 0U; i < kBlake3BlockWords; ++i) {
        msg[i] = blockWords[i];
    }
    for (size_t round = 0U; round < kBlake3Rounds; ++round) {
        for (size_t lane = 0U; lane < kBlake3CvWords; ++lane) {
            mixQuarter(state, lane, msg[lane * 2U], msg[(lane * 2U) + 1U]);
        }
        if (round < (kBlake3Rounds - 1U)) {
            uint32_t nextMsg[kBlake3BlockWords] { };
            for (size_t i = 0U; i < kBlake3BlockWords; ++i) {
                nextMsg[i] = msg[kBlake3Perm[i]];
            }
            for (size_t i = 0U; i < kBlake3BlockWords; ++i) {
                msg[i] = nextMsg[i];
            }
        }
    }
    for (size_t i = 0U; i < kBlake3CvWords; ++i) {
        outCv[i] = state[i] ^ state[i + kBlake3CvWords];
    }
    if !consteval {
        for (size_t i = 0U; i < kBlake3BlockWords; ++i) {
            volatile uint32_t* sSlot = &state[i];
            volatile uint32_t* mSlot = &msg[i];
            *sSlot                   = 0U;
            *mSlot                   = 0U;
        }
    }
}

/// @brief Load up to `64 B` from `src` into `16` zero-padded little-endian words.
/// @satisfies REQ-ID-002-01
/// @tparam ByteT Source byte element type (`uint8_t` or `char`).
/// @param src Input byte pointer (`nullptr` yields zero words).
/// @param srcLen Number of valid input bytes (`<= 64`).
/// @param outWords Destination `16`-word message buffer.
template <typename ByteT>
constexpr void loadBlockWords(const ByteT* src, size_t srcLen, uint32_t (&outWords)[kBlake3BlockWords]) noexcept
{
    for (size_t i = 0U; i < kBlake3BlockWords; ++i) {
        outWords[i] = 0U;
    }
    if (src == nullptr) {
        return;
    }
    for (size_t i = 0U; i < srcLen; ++i) {
        const unsigned int shift = static_cast<unsigned int>((i & 3U) * kBlake3ByteShift);
        const uint32_t byteVal   = static_cast<uint32_t>(static_cast<uint8_t>(src[i]));
        outWords[i >> 2U]        = outWords[i >> 2U] | (byteVal << shift);
    }
}

/// @brief Compress all `64 B` blocks inside one `BLAKE3` leaf chunk.
/// @satisfies REQ-ID-002-01
/// @tparam ByteT Source byte element type (`uint8_t` or `char`).
/// @param chunk Pointer to chunk start bytes.
/// @param chunkLen Length of chunk data (`0..1024 B`).
/// @param chunkCounter Zero-based chunk sequence index.
/// @param baseFlags Domain flags plus optional single-chunk root marker.
/// @param ioCv Input key or initialisation vector chaining value updated on output.
template <typename ByteT>
constexpr void compressChunkBlocks(const ByteT* chunk, size_t chunkLen, uint64_t chunkCounter, uint32_t baseFlags,
    uint32_t (&ioCv)[kBlake3CvWords]) noexcept
{
    const bool isRootChunk = (baseFlags & kBlake3SingleChunkRootBit) != 0U;
    const uint32_t domain  = baseFlags & (~kBlake3SingleChunkRootBit);
    const size_t blockCount
        = (chunkLen == 0U) ? 1U : ((chunkLen / kBlake3BlockBytes) + (((chunkLen % kBlake3BlockBytes) != 0U) ? 1U : 0U));
    for (size_t blk = 0U; blk < blockCount; ++blk) {
        const size_t offset = blk * kBlake3BlockBytes;
        const size_t rem    = (chunkLen > offset) ? (chunkLen - offset) : 0U;
        const size_t blkLen = (rem > kBlake3BlockBytes) ? kBlake3BlockBytes : rem;
        const ByteT* src    = (chunk == nullptr) ? nullptr : (chunk + offset);
        uint32_t words[kBlake3BlockWords] { };
        loadBlockWords(src, blkLen, words);
        uint32_t flags = domain;
        if (blk == 0U) {
            flags = flags | kBlake3ChunkStart;
        }
        if (blk == (blockCount - 1U)) {
            flags = flags | kBlake3ChunkEnd | (isRootChunk ? kBlake3Root : 0U);
        }
        const uint32_t meta[4] = {
            static_cast<uint32_t>(chunkCounter & 0xFFFFFFFFULL),
            static_cast<uint32_t>(chunkCounter >> kBlake3WordBits),
            static_cast<uint32_t>(blkLen),
            flags,
        };
        uint32_t nextCv[kBlake3CvWords] { };
        compressWords(ioCv, words, meta, nextCv);
        for (size_t i = 0U; i < kBlake3CvWords; ++i) {
            ioCv[i] = nextCv[i];
        }
    }
}

/// @brief Compute a `256`-bit `BLAKE3` digest using explicit key words and domain flags.
/// @satisfies REQ-ID-002-01
/// @tparam ByteT Source byte element type (`uint8_t` or `char`).
/// @param data Input byte buffer (`nullptr` hashes `0 B`).
/// @param byteLen Input length in bytes.
/// @param keyWords Initial `8`-word chaining value.
/// @param baseFlags Domain separation flag bits.
/// @return Resulting `32 B` `BLAKE3` digest.
template <typename ByteT>
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr Digest256 hashWithWords(
    const ByteT* data, size_t byteLen, const uint32_t (&keyWords)[kBlake3CvWords], uint32_t baseFlags) noexcept
{
    ByteT zeroByte   = static_cast<ByteT>(0);
    size_t effLen    = byteLen;
    const ByteT* src = data;
    if (src == nullptr) {
        src    = &zeroByte;
        effLen = 0U;
    }
    size_t chunkCount = (effLen / kBlake3ChunkBytes) + (((effLen % kBlake3ChunkBytes) != 0U) ? 1U : 0U);
    if (chunkCount == 0U) {
        chunkCount = 1U;
    }
    uint32_t stack[kBlake3MaxStackDepth][kBlake3CvWords] { };
    size_t stackLen     = 0U;
    size_t maxStackUsed = 0U;
    for (size_t c = 0U; c < chunkCount; ++c) {
        const size_t offset = c * kBlake3ChunkBytes;
        size_t cLen         = effLen - offset;
        if (cLen > kBlake3ChunkBytes) {
            cLen = kBlake3ChunkBytes;
        }
        for (size_t i = 0U; i < kBlake3CvWords; ++i) {
            stack[stackLen][i] = keyWords[i];
        }
        const uint32_t cFlags = baseFlags | ((chunkCount == 1U) ? kBlake3SingleChunkRootBit : 0U);
        compressChunkBlocks(src + offset, cLen, static_cast<uint64_t>(c), cFlags, stack[stackLen]);
        ++stackLen;
        if (stackLen > maxStackUsed) {
            maxStackUsed = stackLen;
        }
        size_t total       = c + 1U;
        const bool isFinal = total == chunkCount;
        while ((stackLen >= 2U) && (isFinal || ((total & 1U) == 0U))) {
            uint32_t pair[kBlake3BlockWords] { };
            for (size_t i = 0U; i < kBlake3CvWords; ++i) {
                pair[i]                  = stack[stackLen - 2U][i];
                pair[kBlake3CvWords + i] = stack[stackLen - 1U][i];
            }
            const uint32_t pFlags  = baseFlags | kBlake3Parent | ((isFinal && (stackLen == 2U)) ? kBlake3Root : 0U);
            const uint32_t meta[4] = { 0U, 0U, static_cast<uint32_t>(kBlake3BlockBytes), pFlags };
            compressWords(keyWords, pair, meta, stack[stackLen - 2U]);
            --stackLen;
            total = total >> 1U;
        }
    }
    Digest256 out { };
    for (size_t i = 0U; i < kBlake3CvWords; ++i) {
        out.bytes[i * 4U]        = static_cast<uint8_t>(stack[0][i] & 0xFFU);
        out.bytes[(i * 4U) + 1U] = static_cast<uint8_t>((stack[0][i] >> 8U) & 0xFFU);
        out.bytes[(i * 4U) + 2U] = static_cast<uint8_t>((stack[0][i] >> 16U) & 0xFFU);
        out.bytes[(i * 4U) + 3U] = static_cast<uint8_t>((stack[0][i] >> 24U) & 0xFFU);
    }
    if !consteval {
        for (size_t s = 0U; s < maxStackUsed; ++s) {
            for (size_t i = 0U; i < kBlake3CvWords; ++i) {
                volatile uint32_t* slot = &stack[s][i];
                *slot                   = 0U;
            }
        }
    }
    return out;
}

/// @brief Compute a standard `256`-bit `BLAKE3` digest over an arbitrary byte span.
/// @satisfies REQ-ID-002-01
/// @param data Input byte buffer (`nullptr` hashes `0 B`).
/// @param byteLen Number of input bytes.
/// @return Fixed `32 B` `BLAKE3` digest.
[[nodiscard]] constexpr Digest256 hashBytes(const uint8_t* data, size_t byteLen) noexcept
{
    return hashWithWords(data, byteLen, kBlake3Iv, 0U);
}

/// @brief Compute a standard `256`-bit `BLAKE3` digest over one `4096 B` block.
/// @satisfies REQ-ID-002-01
/// @param block Source `4096 B` block buffer.
/// @return Fixed `32 B` `BLAKE3` digest.
[[nodiscard]] constexpr Digest256 hashBlock(const disk::BlockBuffer& block) noexcept
{
    return hashBytes(block.bytes, static_cast<size_t>(disk::kBlockBytes));
}

/// @brief Compute a keyed `256`-bit `BLAKE3` authentication digest.
/// @satisfies REQ-ID-002-01
/// @param key Secret `32 B` authentication key.
/// @param data Input byte buffer (`nullptr` hashes `0 B`).
/// @param byteLen Number of input bytes.
/// @return Fixed `32 B` keyed digest.
[[nodiscard]] constexpr Digest256 keyedHash(const Digest256& key, const uint8_t* data, size_t byteLen) noexcept
{
    uint32_t keyWords[kBlake3CvWords] { };
    for (size_t i = 0U; i < kBlake3CvWords; ++i) {
        uint32_t word = 0U;
        for (size_t b = 0U; b < 4U; ++b) {
            const unsigned int shift = static_cast<unsigned int>(b * kBlake3ByteShift);
            word                     = word | (static_cast<uint32_t>(key.bytes[(i * 4U) + b]) << shift);
        }
        keyWords[i] = word;
    }
    const Digest256 out = hashWithWords(data, byteLen, keyWords, kBlake3KeyedHash);
    if !consteval {
        for (size_t i = 0U; i < kBlake3CvWords; ++i) {
            volatile uint32_t* slot = &keyWords[i];
            *slot                   = 0U;
        }
    }
    return out;
}

/// @brief Derive a domain-separated `256`-bit key using `BLAKE3` key derivation mode.
/// @satisfies REQ-ID-002-01
/// @param context Domain context string bytes of arbitrary length.
/// @param contextLen Length of the context string in bytes.
/// @param keyMaterial Input secret keying material.
/// @param materialLen Length of keying material in bytes.
/// @return Derived `32 B` domain-separated key.
[[nodiscard]] constexpr Digest256 deriveKey(
    const char* context, size_t contextLen, const uint8_t* keyMaterial, size_t materialLen) noexcept
{
    Digest256 ctxDigest
        = hashWithWords(context, (context == nullptr) ? 0U : contextLen, kBlake3Iv, kBlake3DeriveKeyContext);
    uint32_t ctxWords[kBlake3CvWords] { };
    for (size_t i = 0U; i < kBlake3CvWords; ++i) {
        uint32_t word = 0U;
        for (size_t b = 0U; b < 4U; ++b) {
            const unsigned int shift = static_cast<unsigned int>(b * kBlake3ByteShift);
            word                     = word | (static_cast<uint32_t>(ctxDigest.bytes[(i * 4U) + b]) << shift);
        }
        ctxWords[i] = word;
    }
    const Digest256 out = hashWithWords(keyMaterial, materialLen, ctxWords, kBlake3DeriveKeyMaterial);
    if !consteval {
        volatileZero(ctxDigest.bytes, sizeof(ctxDigest.bytes));
        for (size_t i = 0U; i < kBlake3CvWords; ++i) {
            volatile uint32_t* slot = &ctxWords[i];
            *slot                   = 0U;
        }
    }
    return out;
}

} // namespace ironduke::security
