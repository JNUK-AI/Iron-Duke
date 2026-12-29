#pragma once

#include "ironduke/ipc/IronDukeProtocol.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Dedicated Ring-3 server opcodes, shared-buffer framing, block adapters, SMP dispatch, and lifecycle.
namespace ironduke::ipc {

/// @brief Total fixed byte width of one `SharedIpcFrame` (`8192 B`).
inline constexpr size_t kFrameBytes = 8192U;

/// @brief Fixed path region width inside `SharedIpcFrame` (`256 B`).
inline constexpr size_t kPathBytes = 256U;

/// @brief Fixed payload region width inside `SharedIpcFrame` (`7848 B`).
inline constexpr size_t kPayloadBytes = 7848U;

/// @brief Fixed credential tail width inside `SharedIpcFrame` (`88 B`).
inline constexpr size_t kCredsTailBytes = 88U;

static_assert((kPathBytes + kPayloadBytes + kCredsTailBytes) == kFrameBytes, "SharedIpcFrame must equal 8192 B");

/// @brief Status codes returned by shared-buffer frame encoding and decoding calls.
/// @satisfies REQ-ID-009-02
enum class FrameStatus : uint8_t {
    /// @brief Frame passed opcode, path, payload, and credential tail checks.
    Ok = 0U,
    /// @brief Opcode lay outside the valid `IronDukeOp` set.
    InvalidOpcode = 1U,
    /// @brief Path lacked null termination inside `kPathBytes`.
    InvalidPath = 2U,
    /// @brief Declared payload length exceeded `kPayloadBytes`.
    PayloadTooLarge = 3U,
    /// @brief Credential tail failed integrity or authentication verification.
    InvalidCredsTail = 4U,
};

/// @brief Fixed `88 B` tail carrying caller identity, opcode, length, and authentication tag.
/// @satisfies REQ-ID-009-02
struct IpcCredentialsTail {
    /// @brief Caller effective user identifier.
    uint32_t uid { 0U };
    /// @brief Caller effective group identifier.
    uint32_t gid { 0U };
    /// @brief Caller process identifier.
    uint32_t pid { 0U };
    /// @brief Caller thread identifier.
    uint32_t tid { 0U };
    /// @brief Wire `IronDukeOp` opcode.
    uint64_t opcode { 0ULL };
    /// @brief Active byte length inside the `7848 B` payload region.
    uint32_t payloadLength { 0U };
    /// @brief Request flags (`0` reserved baseline).
    uint32_t flags { 0U };
    /// @brief Keyed `BLAKE3` tag authenticating path, payload, and tail header.
    security::Digest256 authTag { };
    /// @brief Zeroed reserved padding bytes completing `88 B`.
    uint8_t reserved[24] { };
};

static_assert(sizeof(IpcCredentialsTail) == 88U, "IpcCredentialsTail must equal 88 B");

/// @brief Fixed `8192 B` shared-memory frame passed between `vfs.elf` and `ironduke.elf`.
/// @satisfies REQ-ID-009-02
struct SharedIpcFrame {
    /// @brief Raw bytes partitioned into `256 B` path, `7848 B` payload, and `88 B` tail.
    uint8_t bytes[kFrameBytes] { };
};

/// @brief Decoded request extracted from a validated `8192 B` `SharedIpcFrame`.
/// @satisfies REQ-ID-009-02
struct DecodedIpcRequest {
    /// @brief Validated `IronDukeOp` opcode.
    IronDukeOp opcode { IronDukeOp::MountVolume };
    /// @brief Null-terminated path length (`0..255`).
    size_t pathLen { 0U };
    /// @brief Copied null-terminated path string.
    char path[kPathBytes] { };
    /// @brief Active payload length (`0..7848`).
    uint32_t payloadLength { 0U };
    /// @brief Caller identity fields from the credential tail.
    IpcCredentialsTail tail { };
};

/// @brief Encode and authenticate a request into a fixed `8192 B` `SharedIpcFrame`.
/// @satisfies REQ-ID-009-02
/// @param authKey `32 B` `BLAKE3` key authenticating the frame tail.
/// @param req Request header and path metadata.
/// @param payload Source payload pointer (nullable when `payloadLength == 0`).
/// @param outFrame Destination `8192 B` frame buffer.
/// @return `FrameStatus::Ok` or fail-closed error status.
// clean-allow: CC-004
[[nodiscard]] constexpr FrameStatus encodeFrame(const security::Digest256& authKey, const DecodedIpcRequest& req,
    const uint8_t* payload, SharedIpcFrame& outFrame) noexcept
{
    const uint64_t rawOp = static_cast<uint64_t>(req.opcode);
    if (!isValidIronDukeOp(rawOp)) {
        return FrameStatus::InvalidOpcode;
    }
    if (req.pathLen >= kPathBytes) {
        return FrameStatus::InvalidPath;
    }
    if ((req.payloadLength > kPayloadBytes) || ((req.payloadLength > 0U) && (payload == nullptr))) {
        return FrameStatus::PayloadTooLarge;
    }
    for (size_t i = 0U; i < kFrameBytes; ++i) {
        outFrame.bytes[i] = 0U;
    }
    for (size_t i = 0U; i < req.pathLen; ++i) {
        if (req.path[i] == '\0') {
            return FrameStatus::InvalidPath;
        }
        outFrame.bytes[i] = static_cast<uint8_t>(req.path[i]);
    }
    for (size_t i = 0U; i < static_cast<size_t>(req.payloadLength); ++i) {
        outFrame.bytes[kPathBytes + i] = payload[i];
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
    const size_t tOff = kPathBytes + kPayloadBytes;
    writeLe32(outFrame.bytes + tOff + 0U, req.tail.uid);
    writeLe32(outFrame.bytes + tOff + 4U, req.tail.gid);
    writeLe32(outFrame.bytes + tOff + 8U, req.tail.pid);
    writeLe32(outFrame.bytes + tOff + 12U, req.tail.tid);
    writeLe64(outFrame.bytes + tOff + 16U, rawOp);
    writeLe32(outFrame.bytes + tOff + 24U, req.payloadLength);
    writeLe32(outFrame.bytes + tOff + 28U, req.tail.flags);
    const security::Digest256 tag = security::keyedHash(authKey, outFrame.bytes, tOff + 32U);
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outFrame.bytes[tOff + 32U + b] = tag.bytes[b];
    }
    return FrameStatus::Ok;
}

/// @brief Validate and decode an `8192 B` `SharedIpcFrame` with bounded path and tail tag checks.
/// @satisfies REQ-ID-009-02
/// @param authKey `32 B` `BLAKE3` key authenticating the frame tail.
/// @param frame Candidate `8192 B` frame received from `vfs.elf`.
/// @param outReq Destination decoded request descriptor.
/// @return `FrameStatus::Ok` or fail-closed error status.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr FrameStatus decodeFrame(
    const security::Digest256& authKey, const SharedIpcFrame& frame, DecodedIpcRequest& outReq) noexcept
{
    auto readLe32 = [](const uint8_t* src) constexpr noexcept -> uint32_t {
        uint32_t v = 0U;
        for (size_t b = 0U; b < 4U; ++b) {
            v = v | (static_cast<uint32_t>(src[b]) << (b * 8U));
        }
        return v;
    };
    auto readLe64 = [](const uint8_t* src) constexpr noexcept -> uint64_t {
        uint64_t v = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            v = v | (static_cast<uint64_t>(src[b]) << (b * 8U));
        }
        return v;
    };
    const size_t tOff    = kPathBytes + kPayloadBytes;
    const uint64_t rawOp = readLe64(frame.bytes + tOff + 16U);
    if (!isValidIronDukeOp(rawOp)) {
        return FrameStatus::InvalidOpcode;
    }
    const uint32_t payLen = readLe32(frame.bytes + tOff + 24U);
    if (payLen > kPayloadBytes) {
        return FrameStatus::PayloadTooLarge;
    }
    size_t pathLen = kPathBytes;
    for (size_t i = 0U; i < kPathBytes; ++i) {
        if (frame.bytes[i] == 0U) {
            pathLen = i;
            break;
        }
    }
    if (pathLen >= kPathBytes) {
        return FrameStatus::InvalidPath;
    }
    uint32_t reservedOr = 0U;
    for (size_t i = 0U; i < 24U; ++i) {
        reservedOr |= static_cast<uint32_t>(frame.bytes[tOff + 64U + i]);
    }
    if (reservedOr != 0U) {
        return FrameStatus::InvalidCredsTail;
    }
    security::Digest256 storedTag { };
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        storedTag.bytes[b] = frame.bytes[tOff + 32U + b];
    }
    const security::Digest256 expectedTag = security::keyedHash(authKey, frame.bytes, tOff + 32U);
    if (!security::constantTimeDigestEqual(storedTag, expectedTag)) {
        return FrameStatus::InvalidCredsTail;
    }
    outReq               = DecodedIpcRequest { };
    outReq.opcode        = static_cast<IronDukeOp>(rawOp);
    outReq.pathLen       = pathLen;
    outReq.payloadLength = payLen;
    for (size_t i = 0U; i < pathLen; ++i) {
        outReq.path[i] = static_cast<char>(frame.bytes[i]);
    }
    outReq.tail.uid           = readLe32(frame.bytes + tOff + 0U);
    outReq.tail.gid           = readLe32(frame.bytes + tOff + 4U);
    outReq.tail.pid           = readLe32(frame.bytes + tOff + 8U);
    outReq.tail.tid           = readLe32(frame.bytes + tOff + 12U);
    outReq.tail.opcode        = rawOp;
    outReq.tail.payloadLength = payLen;
    outReq.tail.flags         = readLe32(frame.bytes + tOff + 28U);
    outReq.tail.authTag       = storedTag;
    return FrameStatus::Ok;
}

} // namespace ironduke::ipc
