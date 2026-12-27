#pragma once

#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/ChaChaPolyAead.hpp"
#include "ironduke/security/VolatileZeroiser.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Cryptographic hashing, Merkle verification, encryption, zeroing, parity, and scrubbing.
namespace ironduke::security {

/// @brief Maximum wrapped subvolume key slots held inside one key store.
inline constexpr size_t kMaxSubvolumeKeySlots = 16U;

/// @brief Fixed byte size of one `WrappedKeySlot` wire record.
inline constexpr size_t kWrappedKeySlotBytes = 72U;

/// @brief Slot state indicating unused capacity.
inline constexpr uint8_t kKeySlotEmpty = 0U;

/// @brief Slot state holding an active wrapped subvolume key.
inline constexpr uint8_t kKeySlotActive = 1U;

/// @brief Slot state destroyed permanently for cryptographic erasure.
inline constexpr uint8_t kKeySlotShredded = 2U;

/// @brief Byte size of the key-wrap additional authenticated data tuple.
inline constexpr size_t kKeyWrapAadBytes = 17U;

/// @brief Context string separating key-wrapping keys from block encryption keys.
inline constexpr char kKeyWrapContext[] = "ironduke subvolume key wrap v1";

/// @brief Length of `kKeyWrapContext` excluding the null terminator.
inline constexpr size_t kKeyWrapContextLen = sizeof(kKeyWrapContext) - 1U;

/// @brief Outcome codes for subvolume key store wrap, unwrap, and shred calls.
/// @satisfies REQ-ID-002-04
enum class KeySlotStatus : uint8_t {
    /// @brief Operation completed cleanly.
    Ok = 0U,
    /// @brief Caller supplied zero or out-of-range identifiers.
    InvalidInput = 1U,
    /// @brief All sixteen wrapped key slots are occupied.
    StoreFull = 2U,
    /// @brief No slot matched the requested subvolume identifier.
    NotFound = 3U,
    /// @brief Master key or wrapped ciphertext failed `Poly1305` authentication.
    AuthFailed = 4U,
    /// @brief Target slot was cryptographically shredded and refuses decryption.
    Shredded = 5U,
};

/// @brief Fixed `72 B` wrapped encryption key slot for one independent subvolume.
/// @satisfies REQ-ID-002-04
struct WrappedKeySlot {
    /// @brief Owning subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Monotonic key-wrap generation preventing nonce reuse on rotation.
    uint64_t wrapGeneration { 0ULL };
    /// @brief Slot lifecycle flag (`empty`, `active`, or `shredded`).
    uint8_t state { kKeySlotEmpty };
    /// @brief Zero-filled alignment padding bytes.
    uint8_t reserved[7] { };
    /// @brief Encrypted `256`-bit subvolume data key bytes.
    uint8_t wrappedKey[kAeadKeyBytes] { };
    /// @brief `128`-bit `Poly1305` tag authenticating slot metadata and ciphertext.
    AeadTag tag { };
};

static_assert(sizeof(WrappedKeySlot) == 72U, "WrappedKeySlot must equal 72 B");

/// @brief Fixed-capacity table storing independent wrapped subvolume encryption keys.
/// @satisfies REQ-ID-002-04
struct SubvolumeKeyStore {
    /// @brief Array of wrapped subvolume key slots.
    WrappedKeySlot slots[kMaxSubvolumeKeySlots] { };
    /// @brief Monotonic wrap generation preventing nonce reuse across slot reclamation.
    uint64_t nextWrapGeneration { 1ULL };
};

/// @brief Derive a domain-separated key-encryption key and unique wrap nonce.
/// @satisfies REQ-ID-002-04
/// @param masterKey Pool master key (`32 B`).
/// @param subvolumeId Target subvolume identifier (`>= 1`).
/// @param wrapGeneration Monotonic wrap generation (`>= 1`).
/// @param outKek Destination `32 B` derived key-encryption key.
/// @param outNonce Destination `12 B` wrap nonce.
/// @return True when inputs fall inside valid key-wrap bounds.
[[nodiscard]] inline bool deriveWrapKeyAndNonce(const AeadKey& masterKey, uint64_t subvolumeId, uint64_t wrapGeneration,
    AeadKey& outKek, AeadNonce& outNonce) noexcept
{
    if (subvolumeId == 0ULL) {
        return false;
    }
    const BlockIdentity id { subvolumeId, 0ULL, wrapGeneration };
    if (!deriveBlockNonce(id, outNonce)) {
        return false;
    }
    Digest256 kekDigest = deriveKey(kKeyWrapContext, kKeyWrapContextLen, masterKey.bytes, kAeadKeyBytes);
    for (size_t i = 0U; i < kAeadKeyBytes; ++i) {
        outKek.bytes[i] = kekDigest.bytes[i];
    }
    volatileZero(kekDigest.bytes, sizeof(kekDigest.bytes));
    return true;
}

/// @brief Wrap one `256`-bit subvolume key inside a `WrappedKeySlot`.
/// @satisfies REQ-ID-002-04
/// @param masterKey Pool master key (`32 B`).
/// @param subvolumeId Target subvolume identifier.
/// @param wrapGeneration Monotonic wrap generation for this slot.
/// @param subvolumeKey Plaintext `32 B` subvolume encryption key.
/// @param outSlot Destination wrapped key slot updated on success.
/// @return `KeySlotStatus::Ok` when wrapped and authenticated.
[[nodiscard]] inline KeySlotStatus wrapKey(const AeadKey& masterKey, uint64_t subvolumeId, uint64_t wrapGeneration,
    const AeadKey& subvolumeKey, WrappedKeySlot& outSlot) noexcept
{
    AeadKey kek { };
    AeadNonce nonce { };
    if (!deriveWrapKeyAndNonce(masterKey, subvolumeId, wrapGeneration, kek, nonce)) {
        return KeySlotStatus::InvalidInput;
    }
    uint8_t aad[kKeyWrapAadBytes] { };
    for (size_t b = 0U; b < 8U; ++b) {
        const unsigned int shift = static_cast<unsigned int>(b * 8U);
        aad[b]                   = static_cast<uint8_t>((subvolumeId >> shift) & 0xFFULL);
        aad[8U + b]              = static_cast<uint8_t>((wrapGeneration >> shift) & 0xFFULL);
    }
    aad[16] = kKeySlotActive;
    uint8_t otkStream[kChaChaBlockBytes] { };
    uint8_t keyStream[kChaChaBlockBytes] { };
    chacha20Block(kek, 0U, nonce, otkStream);
    chacha20Block(kek, 1U, nonce, keyStream);
    volatileZero(kek.bytes, sizeof(kek.bytes));
    uint8_t otk[kAeadKeyBytes] { };
    WrappedKeySlot slot { };
    slot.subvolumeId    = subvolumeId;
    slot.wrapGeneration = wrapGeneration;
    slot.state          = kKeySlotActive;
    for (size_t i = 0U; i < kAeadKeyBytes; ++i) {
        otk[i]             = otkStream[i];
        const uint32_t x   = static_cast<uint32_t>(subvolumeKey.bytes[i]) ^ static_cast<uint32_t>(keyStream[i]);
        slot.wrappedKey[i] = static_cast<uint8_t>(x);
    }
    slot.tag = poly1305Mac(otk, aad, kKeyWrapAadBytes, slot.wrappedKey, kAeadKeyBytes);
    volatileZero(otkStream, sizeof(otkStream));
    volatileZero(keyStream, sizeof(keyStream));
    volatileZero(otk, sizeof(otk));
    outSlot = slot;
    return KeySlotStatus::Ok;
}

/// @brief Authenticate and unwrap one `WrappedKeySlot` into `outSubvolumeKey`.
/// @satisfies REQ-ID-002-04
/// @param masterKey Pool master key (`32 B`).
/// @param slot Source wrapped key slot.
/// @param outSubvolumeKey Destination `32 B` plaintext key (zeroed on failure).
/// @return `KeySlotStatus::Ok` only for active authenticated slots.
[[nodiscard]] inline KeySlotStatus unwrapKey(
    const AeadKey& masterKey, const WrappedKeySlot& slot, AeadKey& outSubvolumeKey) noexcept
{
    if (slot.state == kKeySlotShredded) {
        volatileZero(outSubvolumeKey.bytes, sizeof(outSubvolumeKey.bytes));
        return KeySlotStatus::Shredded;
    }
    if (slot.state != kKeySlotActive) {
        volatileZero(outSubvolumeKey.bytes, sizeof(outSubvolumeKey.bytes));
        return KeySlotStatus::NotFound;
    }
    AeadKey kek { };
    AeadNonce nonce { };
    if (!deriveWrapKeyAndNonce(masterKey, slot.subvolumeId, slot.wrapGeneration, kek, nonce)) {
        volatileZero(outSubvolumeKey.bytes, sizeof(outSubvolumeKey.bytes));
        return KeySlotStatus::InvalidInput;
    }
    uint8_t aad[kKeyWrapAadBytes] { };
    for (size_t b = 0U; b < 8U; ++b) {
        const unsigned int shift = static_cast<unsigned int>(b * 8U);
        aad[b]                   = static_cast<uint8_t>((slot.subvolumeId >> shift) & 0xFFULL);
        aad[8U + b]              = static_cast<uint8_t>((slot.wrapGeneration >> shift) & 0xFFULL);
    }
    aad[16] = slot.state;
    uint8_t otkStream[kChaChaBlockBytes] { };
    chacha20Block(kek, 0U, nonce, otkStream);
    uint8_t otk[kAeadKeyBytes] { };
    for (size_t i = 0U; i < kAeadKeyBytes; ++i) {
        otk[i] = otkStream[i];
    }
    volatileZero(otkStream, sizeof(otkStream));
    const AeadTag actual = poly1305Mac(otk, aad, kKeyWrapAadBytes, slot.wrappedKey, kAeadKeyBytes);
    volatileZero(otk, sizeof(otk));
    if (!verifyTagConstantTime(slot.tag, actual)) {
        volatileZero(kek.bytes, sizeof(kek.bytes));
        volatileZero(outSubvolumeKey.bytes, sizeof(outSubvolumeKey.bytes));
        return KeySlotStatus::AuthFailed;
    }
    uint8_t keyStream[kChaChaBlockBytes] { };
    chacha20Block(kek, 1U, nonce, keyStream);
    volatileZero(kek.bytes, sizeof(kek.bytes));
    for (size_t i = 0U; i < kAeadKeyBytes; ++i) {
        const uint32_t x         = static_cast<uint32_t>(slot.wrappedKey[i]) ^ static_cast<uint32_t>(keyStream[i]);
        outSubvolumeKey.bytes[i] = static_cast<uint8_t>(x);
    }
    volatileZero(keyStream, sizeof(keyStream));
    return KeySlotStatus::Ok;
}

/// @brief Wrap and store or rotate one subvolume key inside `store`.
/// @satisfies REQ-ID-002-04
/// @param store Target wrapped key store.
/// @param masterKey Pool master key (`32 B`).
/// @param subvolumeId Target subvolume identifier.
/// @param subvolumeKey Plaintext `32 B` subvolume key.
/// @return Outcome code reflecting insertion, rotation, or refusal.
// clean-allow: CC-004
[[nodiscard]] inline KeySlotStatus storeSubvolumeKey(
    SubvolumeKeyStore& store, const AeadKey& masterKey, uint64_t subvolumeId, const AeadKey& subvolumeKey) noexcept
{
    if (subvolumeId == 0ULL) {
        return KeySlotStatus::InvalidInput;
    }
    size_t targetIdx = kMaxSubvolumeKeySlots;
    uint64_t baseGen = store.nextWrapGeneration;
    for (size_t i = 0U; i < kMaxSubvolumeKeySlots; ++i) {
        const WrappedKeySlot& cur = store.slots[i];
        if ((cur.state != kKeySlotEmpty) && (cur.subvolumeId == subvolumeId)) {
            if (cur.state == kKeySlotShredded) {
                return KeySlotStatus::Shredded;
            }
            if (cur.wrapGeneration == UINT64_MAX) {
                return KeySlotStatus::InvalidInput;
            }
            targetIdx = i;
            if ((cur.wrapGeneration + 1ULL) > baseGen) {
                baseGen = cur.wrapGeneration + 1ULL;
            }
            break;
        }
        if ((cur.state == kKeySlotEmpty) && (targetIdx == kMaxSubvolumeKeySlots)) {
            targetIdx = i;
        }
    }
    if (targetIdx == kMaxSubvolumeKeySlots) {
        return KeySlotStatus::StoreFull;
    }
    if (baseGen == UINT64_MAX) {
        return KeySlotStatus::InvalidInput;
    }
    const KeySlotStatus st = wrapKey(masterKey, subvolumeId, baseGen, subvolumeKey, store.slots[targetIdx]);
    if (st == KeySlotStatus::Ok) {
        store.nextWrapGeneration = baseGen + 1ULL;
    }
    return st;
}

/// @brief Load and unwrap the active key for `subvolumeId` from `store`.
/// @satisfies REQ-ID-002-04
/// @param store Source wrapped key store.
/// @param masterKey Pool master key (`32 B`).
/// @param subvolumeId Requested subvolume identifier.
/// @param outSubvolumeKey Destination `32 B` plaintext key (zeroed on failure).
/// @return Outcome code from lookup and unwrapping.
[[nodiscard]] inline KeySlotStatus loadSubvolumeKey(
    const SubvolumeKeyStore& store, const AeadKey& masterKey, uint64_t subvolumeId, AeadKey& outSubvolumeKey) noexcept
{
    if (subvolumeId == 0ULL) {
        volatileZero(outSubvolumeKey.bytes, sizeof(outSubvolumeKey.bytes));
        return KeySlotStatus::InvalidInput;
    }
    for (size_t i = 0U; i < kMaxSubvolumeKeySlots; ++i) {
        const WrappedKeySlot& cur = store.slots[i];
        if ((cur.state != kKeySlotEmpty) && (cur.subvolumeId == subvolumeId)) {
            return unwrapKey(masterKey, cur, outSubvolumeKey);
        }
    }
    volatileZero(outSubvolumeKey.bytes, sizeof(outSubvolumeKey.bytes));
    return KeySlotStatus::NotFound;
}

/// @brief Permanently overwrite and destroy the wrapped key slot for `subvolumeId`.
/// @satisfies REQ-ID-002-04
/// @param store Target wrapped key store.
/// @param subvolumeId Target subvolume identifier to erase cryptographically.
/// @return `KeySlotStatus::Ok` when the matching slot is shredded.
[[nodiscard]] inline KeySlotStatus shredKeySlot(SubvolumeKeyStore& store, uint64_t subvolumeId) noexcept
{
    if (subvolumeId == 0ULL) {
        return KeySlotStatus::InvalidInput;
    }
    for (size_t i = 0U; i < kMaxSubvolumeKeySlots; ++i) {
        if ((store.slots[i].state != kKeySlotEmpty) && (store.slots[i].subvolumeId == subvolumeId)) {
            volatileZero(store.slots[i].wrappedKey, sizeof(store.slots[i].wrappedKey));
            volatileZero(store.slots[i].tag.bytes, sizeof(store.slots[i].tag.bytes));
            store.slots[i].state = kKeySlotShredded;
            return KeySlotStatus::Ok;
        }
    }
    return KeySlotStatus::NotFound;
}

/// @brief Reclaim a previously shredded slot so new subvolumes can reuse its capacity.
/// @satisfies REQ-ID-002-04
/// @param store Target wrapped key store.
/// @param subvolumeId Retired subvolume identifier holding a shredded slot.
/// @return `KeySlotStatus::Ok` when the shredded slot resets to empty.
[[nodiscard]] inline KeySlotStatus reclaimShreddedSlot(SubvolumeKeyStore& store, uint64_t subvolumeId) noexcept
{
    if (subvolumeId == 0ULL) {
        return KeySlotStatus::InvalidInput;
    }
    for (size_t i = 0U; i < kMaxSubvolumeKeySlots; ++i) {
        if ((store.slots[i].state != kKeySlotEmpty) && (store.slots[i].subvolumeId == subvolumeId)) {
            if (store.slots[i].state != kKeySlotShredded) {
                return KeySlotStatus::InvalidInput;
            }
            volatileZero(store.slots[i].wrappedKey, sizeof(store.slots[i].wrappedKey));
            volatileZero(store.slots[i].tag.bytes, sizeof(store.slots[i].tag.bytes));
            store.slots[i].subvolumeId    = 0ULL;
            store.slots[i].wrapGeneration = 0ULL;
            store.slots[i].state          = kKeySlotEmpty;
            return KeySlotStatus::Ok;
        }
    }
    return KeySlotStatus::NotFound;
}

} // namespace ironduke::security
