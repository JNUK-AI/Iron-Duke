#pragma once

#include "ironduke/access/CapabilityBadge.hpp"
#include "ironduke/access/PosixDacEvaluator.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Provenance ledgers, schema-typed attributes, namespace guards, and Q15 vector indexes.
namespace ironduke::meta {

/// @brief Supported extended-attribute security namespace prefixes.
/// @satisfies REQ-ID-008-04
enum class AttrNamespace : uint8_t {
    /// @brief Unrecognised or empty prefix rejected fail-closed.
    Unknown = 0U,
    /// @brief General user-owned attributes (`user.*`).
    User = 1U,
    /// @brief Model and workflow metadata attributes (`ai.*`).
    Ai = 2U,
    /// @brief Privileged security and label attributes (`security.*`).
    Security = 3U,
};

/// @brief Outcome codes emitted by attribute namespace authorisation checks.
/// @satisfies REQ-ID-008-04
enum class AttrAuthStatus : uint8_t {
    /// @brief Caller satisfied namespace, credential, and capability checks.
    Allowed = 0U,
    /// @brief Attribute name lacked a valid user, AI, or security prefix.
    InvalidNamespace = 1U,
    /// @brief Caller lacked required privilege or capability right for write access.
    Denied = 2U,
};

/// @brief Classify an attribute name into user, AI, security, or `Unknown`.
/// @satisfies REQ-ID-008-04
/// @param name Pointer to attribute name bytes.
/// @param nameLen Byte length of `name`.
/// @return Matching `AttrNamespace` enum value or `Unknown`.
[[nodiscard]] constexpr AttrNamespace classifyNamespace(const char* name, size_t nameLen) noexcept
{
    if (name == nullptr) {
        return AttrNamespace::Unknown;
    }
    for (size_t i = 0U; i < nameLen; ++i) {
        if (name[i] == '\0') {
            return AttrNamespace::Unknown;
        }
    }
    auto matchesPrefix = [&](const char* prefix, size_t pLen) constexpr noexcept -> bool {
        if ((name == nullptr) || (nameLen <= pLen)) {
            return false;
        }
        for (size_t i = 0U; i < pLen; ++i) {
            if (name[i] != prefix[i]) {
                return false;
            }
        }
        return true;
    };
    if (matchesPrefix("user.", 5U)) {
        return AttrNamespace::User;
    }
    if (matchesPrefix("ai.", 3U)) {
        return AttrNamespace::Ai;
    }
    if (matchesPrefix("security.", 9U)) {
        return AttrNamespace::Security;
    }
    return AttrNamespace::Unknown;
}

/// @brief Authorise a write to an extended attribute across namespace policies.
/// @satisfies REQ-ID-008-04
/// @param name Attribute name string carrying a namespace prefix.
/// @param nameLen Byte length of `name`.
/// @param creds Caller effective user and group credentials.
/// @param badgeRights Verified capability badge rights mask held by caller.
/// @return `AttrAuthStatus::Allowed`, `InvalidNamespace`, or `Denied`.
[[nodiscard]] constexpr AttrAuthStatus authoriseAttrWrite(
    const char* name, size_t nameLen, const access::CallerCreds& creds, uint32_t badgeRights) noexcept
{
    const AttrNamespace ns = classifyNamespace(name, nameLen);
    if (ns == AttrNamespace::Unknown) {
        return AttrAuthStatus::InvalidNamespace;
    }
    if (ns == AttrNamespace::Security) {
        const bool isRoot   = (creds.effectiveUid == 0U);
        const bool hasAdmin = ((badgeRights & access::kRightAdminSecurity) != 0U);
        return (isRoot && hasAdmin) ? AttrAuthStatus::Allowed : AttrAuthStatus::Denied;
    }
    const bool hasWrite = ((badgeRights & access::kRightWrite) != 0U);
    return hasWrite ? AttrAuthStatus::Allowed : AttrAuthStatus::Denied;
}

/// @brief Authorise a read of an extended attribute across namespace policies.
/// @satisfies REQ-ID-008-04
/// @param name Attribute name string carrying a namespace prefix.
/// @param nameLen Byte length of `name`.
/// @param badgeRights Verified capability badge rights mask held by caller.
/// @return `AttrAuthStatus::Allowed`, `InvalidNamespace`, or `Denied`.
[[nodiscard]] constexpr AttrAuthStatus authoriseAttrRead(
    const char* name, size_t nameLen, uint32_t badgeRights) noexcept
{
    const AttrNamespace ns = classifyNamespace(name, nameLen);
    if (ns == AttrNamespace::Unknown) {
        return AttrAuthStatus::InvalidNamespace;
    }
    return ((badgeRights & access::kRightRead) != 0U) ? AttrAuthStatus::Allowed : AttrAuthStatus::Denied;
}

} // namespace ironduke::meta
