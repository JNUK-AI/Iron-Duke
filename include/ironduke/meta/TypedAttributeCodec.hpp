#pragma once

#include <stddef.h>
#include <stdint.h>

/// @brief Provenance ledgers, schema-typed attributes, namespace guards, and Q15 vector indexes.
namespace ironduke::meta {

/// @brief Maximum inline extended-attribute payload size in bytes (`256 B`).
inline constexpr size_t kMaxInlineAttrBytes = 256U;

/// @brief Maximum spilled extended-attribute payload size in bytes (`64 kB`).
inline constexpr size_t kMaxSpilledAttrBytes = 65536U;

/// @brief Maximum extended-attribute name length in bytes (`128 B`).
inline constexpr size_t kMaxAttrNameBytes = 128U;

/// @brief Status codes returned by schema-typed attribute validation and codecs.
/// @satisfies REQ-ID-008-03
enum class AttrStatus : uint8_t {
    /// @brief Attribute passed all schema and wire checks.
    Ok = 0U,
    /// @brief Name, length, pointer, or value kind violated bounds.
    InvalidArgs = 1U,
    /// @brief `UTF-8` string failed encoding validity rules.
    InvalidUtf8 = 2U,
    /// @brief Floating-point value carried `NaN` or `Inf`.
    NonFiniteFloat = 3U,
    /// @brief Buffer was too small or wire header was corrupt.
    CorruptWire = 4U,
};

/// @brief Supported schema-typed extended-attribute value kinds.
/// @satisfies REQ-ID-008-03
enum class AttrKind : uint8_t {
    /// @brief Raw opaque byte sequence.
    Bytes = 1U,
    /// @brief Strictly validated `UTF-8` text string.
    Utf8 = 2U,
    /// @brief Signed `64`-bit little-endian integer (`8 B`).
    Int64 = 3U,
    /// @brief Finite `IEEE-754` `64`-bit floating-point value (`8 B`).
    Float64 = 4U,
    /// @brief Fixed `256`-bit `BLAKE3` digest (`32 B`).
    Digest256 = 5U,
};

/// @brief Validated schema-typed extended attribute stored inline or marked spilled.
/// @satisfies REQ-ID-008-03
struct TypedAttribute {
    /// @brief Attribute schema value kind.
    AttrKind kind { AttrKind::Bytes };
    /// @brief True when logical length exceeds `256 B` and spills to external blocks.
    bool spilled { false };
    /// @brief Byte length of the attribute name (`1..128`).
    uint16_t nameLen { 0U };
    /// @brief Logical byte length of the attribute value (`0..65536`).
    uint32_t valueLen { 0U };
    /// @brief Null-terminated attribute name bytes.
    char name[kMaxAttrNameBytes + 1U] { };
    /// @brief Inline payload bytes used when `spilled` is false.
    uint8_t inlineValue[kMaxInlineAttrBytes] { };
};

/// @brief Validate a raw byte buffer as strict `UTF-8` without surrogates or overlong forms.
/// @satisfies REQ-ID-008-03
/// @param data Pointer to candidate bytes (nullable when `len == 0`).
/// @param len Byte length to validate.
/// @return True when every byte forms valid `UTF-8`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr bool isValidUtf8(const uint8_t* data, size_t len) noexcept
{
    if ((len > 0U) && (data == nullptr)) {
        return false;
    }
    size_t i = 0U;
    while (i < len) {
        const uint8_t b0 = data[i];
        if (b0 <= 0x7FU) {
            ++i;
            continue;
        }
        if ((b0 >= 0xC2U) && (b0 <= 0xDFU)) {
            if (((i + 1U) >= len) || ((data[i + 1U] & 0xC0U) != 0x80U)) {
                return false;
            }
            i += 2U;
            continue;
        }
        if ((b0 >= 0xE0U) && (b0 <= 0xEFU)) {
            if ((i + 2U) >= len) {
                return false;
            }
            const uint8_t b1 = data[i + 1U];
            const uint8_t b2 = data[i + 2U];
            if (((b1 & 0xC0U) != 0x80U) || ((b2 & 0xC0U) != 0x80U)) {
                return false;
            }
            if (((b0 == 0xE0U) && (b1 < 0xA0U)) || ((b0 == 0xEDU) && (b1 >= 0xA0U))) {
                return false;
            }
            i += 3U;
            continue;
        }
        if ((b0 >= 0xF0U) && (b0 <= 0xF4U)) {
            if ((i + 3U) >= len) {
                return false;
            }
            const uint8_t b1 = data[i + 1U];
            const uint8_t b2 = data[i + 2U];
            const uint8_t b3 = data[i + 3U];
            if (((b1 & 0xC0U) != 0x80U) || ((b2 & 0xC0U) != 0x80U) || ((b3 & 0xC0U) != 0x80U)) {
                return false;
            }
            if (((b0 == 0xF0U) && (b1 < 0x90U)) || ((b0 == 0xF4U) && (b1 > 0x8FU))) {
                return false;
            }
            i += 4U;
            continue;
        }
        return false;
    }
    return true;
}

/// @brief Return true when `value` represents a finite `IEEE-754` `64`-bit float.
/// @satisfies REQ-ID-008-03
/// @param value Candidate double-precision number.
/// @return True when exponent bits are not all ones (`NaN` and `Inf` rejected).
[[nodiscard]] constexpr bool isFiniteFloat64(double value) noexcept
{
    const uint64_t bits    = __builtin_bit_cast(uint64_t, value);
    const uint64_t expMask = 0x7FF0000000000000ULL;
    return (bits & expMask) != expMask;
}

/// @brief Validate and serialise one inline attribute payload with schema header.
/// @satisfies REQ-ID-008-03
/// @param attr Attribute descriptor specifying kind, name, and logical length.
/// @param outBuf Destination byte buffer.
/// @param outCap Capacity of `outBuf` in bytes.
/// @return `AttrStatus::Ok` or fail-closed validation status.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr AttrStatus encodeAttribute(const TypedAttribute& attr, uint8_t* outBuf, size_t outCap) noexcept
{
    const uint8_t kindVal = static_cast<uint8_t>(attr.kind);
    if ((kindVal < 1U) || (kindVal > 5U)) {
        return AttrStatus::InvalidArgs;
    }
    if ((outBuf == nullptr) || (attr.nameLen == 0U) || (attr.nameLen > kMaxAttrNameBytes)) {
        return AttrStatus::InvalidArgs;
    }
    for (size_t i = 0U; i < static_cast<size_t>(attr.nameLen); ++i) {
        if (attr.name[i] == '\0') {
            return AttrStatus::InvalidArgs;
        }
    }
    if (attr.valueLen > kMaxSpilledAttrBytes) {
        return AttrStatus::InvalidArgs;
    }
    if ((attr.kind == AttrKind::Int64) && (attr.valueLen != 8U)) {
        return AttrStatus::InvalidArgs;
    }
    if ((attr.kind == AttrKind::Float64) && (attr.valueLen != 8U)) {
        return AttrStatus::InvalidArgs;
    }
    if ((attr.kind == AttrKind::Digest256) && (attr.valueLen != 32U)) {
        return AttrStatus::InvalidArgs;
    }
    if (attr.spilled && (attr.valueLen <= kMaxInlineAttrBytes)) {
        return AttrStatus::InvalidArgs;
    }
    if (!attr.spilled && (attr.valueLen > kMaxInlineAttrBytes)) {
        return AttrStatus::InvalidArgs;
    }
    if (!attr.spilled && (attr.kind == AttrKind::Utf8) && !isValidUtf8(attr.inlineValue, attr.valueLen)) {
        return AttrStatus::InvalidUtf8;
    }
    if (!attr.spilled && (attr.kind == AttrKind::Float64)) {
        uint64_t bits = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            bits = bits | (static_cast<uint64_t>(attr.inlineValue[b]) << (b * 8U));
        }
        const uint64_t expMask = 0x7FF0000000000000ULL;
        if ((bits & expMask) == expMask) {
            return AttrStatus::NonFiniteFloat;
        }
    }
    const size_t bodyLen = attr.spilled ? 0U : static_cast<size_t>(attr.valueLen);
    const size_t needed  = 8U + static_cast<size_t>(attr.nameLen) + bodyLen;
    if (outCap < needed) {
        return AttrStatus::CorruptWire;
    }
    outBuf[0] = static_cast<uint8_t>(attr.kind);
    outBuf[1] = static_cast<uint8_t>(attr.spilled ? 1U : 0U);
    outBuf[2] = static_cast<uint8_t>(static_cast<uint32_t>(attr.nameLen) & 0xFFU);
    outBuf[3] = static_cast<uint8_t>((static_cast<uint32_t>(attr.nameLen) >> 8U) & 0xFFU);
    for (size_t b = 0U; b < 4U; ++b) {
        outBuf[4U + b] = static_cast<uint8_t>((attr.valueLen >> (static_cast<unsigned int>(b) * 8U)) & 0xFFU);
    }
    for (size_t i = 0U; i < static_cast<size_t>(attr.nameLen); ++i) {
        outBuf[8U + i] = static_cast<uint8_t>(attr.name[i]);
    }
    for (size_t i = 0U; i < bodyLen; ++i) {
        outBuf[8U + static_cast<size_t>(attr.nameLen) + i] = attr.inlineValue[i];
    }
    return AttrStatus::Ok;
}

/// @brief Decode and schema-validate one encoded attribute header and inline value.
/// @satisfies REQ-ID-008-03
/// @param wire Source encoded attribute buffer.
/// @param wireLen Length of `wire` in bytes.
/// @param outAttr Destination attribute populated on success.
/// @return `AttrStatus::Ok` or fail-closed validation status.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr AttrStatus decodeAttribute(
    const uint8_t* wire, size_t wireLen, TypedAttribute& outAttr) noexcept
{
    if ((wire == nullptr) || (wireLen < 8U)) {
        return AttrStatus::CorruptWire;
    }
    const uint8_t kVal  = wire[0];
    const uint8_t spill = wire[1];
    const uint16_t nLen
        = static_cast<uint16_t>(static_cast<uint32_t>(wire[2]) | (static_cast<uint32_t>(wire[3]) << 8U));
    uint32_t vLen = 0U;
    for (size_t b = 0U; b < 4U; ++b) {
        vLen = vLen | (static_cast<uint32_t>(wire[4U + b]) << (b * 8U));
    }
    if ((kVal < 1U) || (kVal > 5U) || (spill > 1U) || (nLen == 0U) || (nLen > kMaxAttrNameBytes)
        || (vLen > kMaxSpilledAttrBytes)) {
        return AttrStatus::CorruptWire;
    }
    const bool isSpilled = (spill == 1U);
    if (isSpilled && (vLen <= kMaxInlineAttrBytes)) {
        return AttrStatus::CorruptWire;
    }
    if (!isSpilled && (vLen > kMaxInlineAttrBytes)) {
        return AttrStatus::CorruptWire;
    }
    const AttrKind kind = static_cast<AttrKind>(kVal);
    if (((kind == AttrKind::Int64) || (kind == AttrKind::Float64)) && (vLen != 8U)) {
        return AttrStatus::CorruptWire;
    }
    if ((kind == AttrKind::Digest256) && (vLen != 32U)) {
        return AttrStatus::CorruptWire;
    }
    const size_t bodyLen = isSpilled ? 0U : static_cast<size_t>(vLen);
    if (wireLen < (8U + static_cast<size_t>(nLen) + bodyLen)) {
        return AttrStatus::CorruptWire;
    }
    for (size_t i = 0U; i < static_cast<size_t>(nLen); ++i) {
        if (wire[8U + i] == 0U) {
            return AttrStatus::CorruptWire;
        }
    }
    if (!isSpilled && (kind == AttrKind::Utf8) && !isValidUtf8(wire + 8U + static_cast<size_t>(nLen), vLen)) {
        return AttrStatus::InvalidUtf8;
    }
    if (!isSpilled && (kind == AttrKind::Float64)) {
        uint64_t bits = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            bits = bits | (static_cast<uint64_t>(wire[8U + static_cast<size_t>(nLen) + b]) << (b * 8U));
        }
        const uint64_t expMask = 0x7FF0000000000000ULL;
        if ((bits & expMask) == expMask) {
            return AttrStatus::NonFiniteFloat;
        }
    }
    outAttr          = TypedAttribute { };
    outAttr.kind     = kind;
    outAttr.spilled  = isSpilled;
    outAttr.nameLen  = nLen;
    outAttr.valueLen = vLen;
    for (size_t i = 0U; i < static_cast<size_t>(nLen); ++i) {
        outAttr.name[i] = static_cast<char>(wire[8U + i]);
    }
    for (size_t i = 0U; i < bodyLen; ++i) {
        outAttr.inlineValue[i] = wire[8U + static_cast<size_t>(nLen) + i];
    }
    return AttrStatus::Ok;
}

/// @brief Validate an external spilled attribute payload (`257..65536 B`) against its schema kind.
/// @satisfies REQ-ID-008-03
/// @param kind Attribute schema kind.
/// @param data Pointer to spilled payload bytes.
/// @param len Logical payload byte length (`kMaxInlineAttrBytes + 1 .. kMaxSpilledAttrBytes`).
/// @return `AttrStatus::Ok`, `InvalidArgs`, or `InvalidUtf8`.
[[nodiscard]] constexpr AttrStatus validateSpilledPayload(AttrKind kind, const uint8_t* data, size_t len) noexcept
{
    const uint8_t kindVal = static_cast<uint8_t>(kind);
    if ((kindVal < 1U) || (kindVal > 5U) || (data == nullptr)) {
        return AttrStatus::InvalidArgs;
    }
    if ((len <= kMaxInlineAttrBytes) || (len > kMaxSpilledAttrBytes)) {
        return AttrStatus::InvalidArgs;
    }
    if ((kind == AttrKind::Int64) || (kind == AttrKind::Float64) || (kind == AttrKind::Digest256)) {
        return AttrStatus::InvalidArgs;
    }
    if ((kind == AttrKind::Utf8) && !isValidUtf8(data, len)) {
        return AttrStatus::InvalidUtf8;
    }
    return AttrStatus::Ok;
}

} // namespace ironduke::meta
