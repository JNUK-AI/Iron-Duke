#pragma once

#include "ironduke/cli/ExitCodeClassifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Operator command routing, rootless image formatting, accessible diagnostics, exit codes, and conformance.
namespace ironduke::cli {

/// @brief Maximum diagnostic message length in bytes (`128 B`).
inline constexpr size_t kMaxDiagMessageBytes = 128U;

/// @brief Maximum formatted diagnostic output buffer size in bytes (`512 B`).
inline constexpr size_t kMaxDiagOutputBytes = 512U;

/// @brief Diagnostic rendering mode selected by operator flags.
/// @satisfies REQ-ID-010-03
enum class OutputMode : uint8_t {
    /// @brief Accessible monochrome plain-text output in British English with metric units.
    PlainText = 0U,
    /// @brief Deterministic machine-readable structured output with zero escape codes.
    Json = 1U,
};

/// @brief Diagnostic event pairing exit code, byte metric, and short message.
/// @satisfies REQ-ID-010-03
struct DiagnosticRecord {
    /// @brief Classified exit code (`0..4`).
    IronDukeExitCode code { IronDukeExitCode::Ok };
    /// @brief Metric quantity in bytes reported with the event.
    uint64_t bytesMetric { 0ULL };
    /// @brief Active message byte length (`0..128`).
    size_t messageLen { 0U };
    /// @brief Null-terminated British English diagnostic message.
    char message[kMaxDiagMessageBytes + 1U] { };
};

/// @brief Return true when the environment or flag disables colour output.
/// @satisfies REQ-ID-010-03
/// @param noColorEnv Pointer to `NO_COLOR` environment value (nullable).
/// @param noColourFlag True when caller passed `--no-colour`.
/// @return True when the formatter suppresses colour escape sequences.
[[nodiscard]] constexpr bool shouldDisableColour(const char* noColorEnv, bool noColourFlag) noexcept
{
    if (noColourFlag) {
        return true;
    }
    return (noColorEnv != nullptr) && (noColorEnv[0] != '\0');
}

/// @brief Return true when `text` contains any terminal escape byte (`0x1B`).
/// @satisfies REQ-ID-010-03
/// @param text Candidate output buffer.
/// @param len Byte length to scan.
/// @return True if any byte equals `0x1B`.
[[nodiscard]] constexpr bool containsEscapeSequence(const char* text, size_t len) noexcept
{
    if (text == nullptr) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        if (static_cast<uint8_t>(text[i]) == 0x1BU) {
            return true;
        }
    }
    return false;
}

/// @brief Format a diagnostic record as monochrome plain text with metric bytes.
/// @satisfies REQ-ID-010-03
/// @param rec Diagnostic record to render.
/// @param outBuf Destination character buffer (`kMaxDiagOutputBytes`).
/// @param outLen Output written length excluding trailing null terminator.
/// @param monochrome True when colour escape sequences are suppressed.
/// @return True when rendering completed within buffer limits.
// clean-allow: CC-004
[[nodiscard]] constexpr bool renderPlainText(
    const DiagnosticRecord& rec, char (&outBuf)[kMaxDiagOutputBytes], size_t& outLen, bool monochrome = true) noexcept
{
    outLen        = 0U;
    auto pushChar = [&](char ch) constexpr noexcept -> bool {
        if ((outLen + 1U) >= kMaxDiagOutputBytes) {
            return false;
        }
        const uint8_t b = static_cast<uint8_t>(ch);
        outBuf[outLen]  = (monochrome && (b == 0x1BU)) ? '?' : ch;
        ++outLen;
        return true;
    };
    auto pushStr = [&](const char* s) constexpr noexcept -> bool {
        for (size_t i = 0U; (s != nullptr) && (s[i] != '\0'); ++i) {
            if (!pushChar(s[i])) {
                return false;
            }
        }
        return true;
    };
    auto pushU64 = [&](uint64_t v) constexpr noexcept -> bool {
        char digits[24] { };
        size_t n = 0U;
        if (v == 0ULL) {
            return pushChar('0');
        }
        while (v > 0ULL) {
            digits[n] = static_cast<char>(static_cast<uint64_t>('0') + (v % 10ULL));
            v /= 10ULL;
            ++n;
        }
        while (n > 0U) {
            --n;
            if (!pushChar(digits[n])) {
                return false;
            }
        }
        return true;
    };
    bool ok        = pushStr("irondukectl: [");
    ok             = ok && (pushStr(exitCodeLabel(rec.code)));
    ok             = ok && (pushStr("] "));
    ok             = ok && (pushStr(rec.message));
    ok             = ok && (pushStr(" ("));
    ok             = ok && (pushU64(rec.bytesMetric));
    ok             = ok && (pushStr(" B)\n"));
    outBuf[outLen] = '\0';
    return ok;
}

/// @brief Format a diagnostic record as deterministic structured output without escape codes.
/// @satisfies REQ-ID-010-03
/// @param rec Diagnostic record to render.
/// @param outBuf Destination character buffer (`kMaxDiagOutputBytes`).
/// @param outLen Output written length excluding trailing null terminator.
/// @return True when rendering completed within buffer limits.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr bool renderJson(
    const DiagnosticRecord& rec, char (&outBuf)[kMaxDiagOutputBytes], size_t& outLen) noexcept
{
    outLen        = 0U;
    auto pushChar = [&](char ch) constexpr noexcept -> bool {
        if ((outLen + 1U) >= kMaxDiagOutputBytes) {
            return false;
        }
        outBuf[outLen] = ch;
        ++outLen;
        return true;
    };
    auto pushStr = [&](const char* s, bool sanitize) constexpr noexcept -> bool {
        const char hex[] = "0123456789abcdef";
        for (size_t i = 0U; (s != nullptr) && (i < kMaxDiagMessageBytes) && (s[i] != '\0'); ++i) {
            const uint8_t b = static_cast<uint8_t>(s[i]);
            if (sanitize && ((b == '"') || (b == '\\'))) {
                if (!pushChar('\\') || !pushChar(s[i])) {
                    return false;
                }
            } else if (sanitize && (b == '\n')) {
                if (!pushChar('\\') || !pushChar('n')) {
                    return false;
                }
            } else if (sanitize && (b == '\r')) {
                if (!pushChar('\\') || !pushChar('r')) {
                    return false;
                }
            } else if (sanitize && (b == '\t')) {
                if (!pushChar('\\') || !pushChar('t')) {
                    return false;
                }
            } else if (sanitize && (b < 0x20U)) {
                if (!pushChar('\\') || !pushChar('u') || !pushChar('0') || !pushChar('0')
                    || !pushChar(hex[(static_cast<uint32_t>(b) >> 4U) & 0x0FU])
                    || !pushChar(hex[static_cast<uint32_t>(b) & 0x0FU])) {
                    return false;
                }
            } else if (!pushChar(s[i])) {
                return false;
            } else {
                // Keep output progressing.
            }
        }
        return true;
    };
    auto pushU64 = [&](uint64_t v) constexpr noexcept -> bool {
        char digits[24] { };
        size_t n = 0U;
        if (v == 0ULL) {
            return pushChar('0');
        }
        while (v > 0ULL) {
            digits[n] = static_cast<char>(static_cast<uint64_t>('0') + (v % 10ULL));
            v /= 10ULL;
            ++n;
        }
        while (n > 0U) {
            --n;
            if (!pushChar(digits[n])) {
                return false;
            }
        }
        return true;
    };
    const IronDukeExitCode safeCode
        = (static_cast<uint8_t>(rec.code) <= static_cast<uint8_t>(IronDukeExitCode::StorageFault))
        ? rec.code
        : IronDukeExitCode::UsageError;
    bool ok        = pushStr("{\"code\":", false);
    ok             = ok && (pushU64(static_cast<uint64_t>(safeCode)));
    ok             = ok && (pushStr(",\"label\":\"", false));
    ok             = ok && (pushStr(exitCodeLabel(safeCode), false));
    ok             = ok && (pushStr("\",\"bytes\":", false));
    ok             = ok && (pushU64(rec.bytesMetric));
    ok             = ok && (pushStr(",\"message\":\"", false));
    ok             = ok && (pushStr(rec.message, true));
    ok             = ok && (pushStr("\"}\n", false));
    outBuf[outLen] = '\0';
    return ok;
}

} // namespace ironduke::cli
