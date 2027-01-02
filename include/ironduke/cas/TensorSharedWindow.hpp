#pragma once

#include "ironduke/access/AuthorityGate.hpp"
#include "ironduke/cas/ImmutableExtentPin.hpp"
#include "ironduke/cas/TensorExtentAligner.hpp"
#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/disk/CheckedArithmetic.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Content-addressed deduplication, GGUF tensor alignment, immutable pins, and shared windows.
namespace ironduke::cas {

/// @brief Maximum byte size of one zero-copy shared tensor window (`4 MB`).
inline constexpr size_t kMaxWindowBytes = 4194304U;

/// @brief Maximum `4096 B` page count inside one zero-copy shared tensor window.
inline constexpr size_t kMaxWindowPages = 1024U;

/// @brief Maximum simultaneously active shared tensor window descriptors.
inline constexpr size_t kMaxActiveWindows = 32U;

/// @brief Protection flag permitting read-only non-executable tensor window mapping.
inline constexpr uint32_t kWindowProtReadOnly = 0x01U;

/// @brief Protection flag denoting forbidden write access inside a shared tensor window.
inline constexpr uint32_t kWindowProtWrite = 0x02U;

/// @brief Protection flag denoting forbidden execute access inside a shared tensor window.
inline constexpr uint32_t kWindowProtExec = 0x04U;

/// @brief Default cap on simultaneous shared windows exported to one client.
inline constexpr size_t kDefaultClientWindowCap = 4U;

/// @brief Default per-client byte quota across active shared tensor windows (`16 MB`).
inline constexpr uint64_t kDefaultClientByteQuota = 16777216ULL;

/// @brief Default global byte quota across all active shared tensor windows (`64 MB`).
inline constexpr uint64_t kDefaultGlobalByteQuota = 67108864ULL;

/// @brief Status codes returned by read-only shared tensor window export and release.
/// @satisfies REQ-ID-006-05
enum class WindowStatus : uint8_t {
    /// @brief Verified window exported and pinned or released cleanly.
    Ok = 0U,
    /// @brief Caller supplied zero identifiers or mismatched page counts.
    InvalidArgs = 1U,
    /// @brief Requested protection flags allowed write or execute access.
    WxViolation = 2U,
    /// @brief Requested window exceeded `4194304 B` (`1024` pages) or was empty.
    SizeExceeded = 3U,
    /// @brief Tensor file offset or starting block missed `4096 B` alignment.
    UnalignedExtent = 4U,
    /// @brief Merkle identity or `BLAKE3` digest check failed before export.
    MerkleFailed = 5U,
    /// @brief Client or global shared-memory region quota was exhausted.
    QuotaExceeded = 6U,
    /// @brief Active window descriptor table reached `kMaxActiveWindows`.
    TableFull = 7U,
    /// @brief Underlying immutable pin table refused to pin the extent.
    PinFailed = 8U,
    /// @brief Target window identifier was not active.
    NotFound = 9U,
    /// @brief Authority gate denied capability badge or discretionary read permission.
    AccessDenied = 10U,
};

/// @brief Export request binding client identity, extent alignment, protection flags, and Merkle proof.
/// @satisfies REQ-ID-006-05
struct TensorExportRequest {
    /// @brief Non-zero client identifier receiving the read-only window.
    uint64_t clientId { 0ULL };
    /// @brief Non-zero owning subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief File byte offset aligned to `4096 B`.
    uint64_t alignedFileOffset { 0ULL };
    /// @brief Physical block extent storing the verified tensor payload.
    cow::ExtentRange extent { };
    /// @brief Exact tensor payload byte length inside `[1 B, 4194304 B]`.
    size_t byteLength { 0U };
    /// @brief Requested protection flags (must equal `kWindowProtReadOnly`).
    uint32_t requestedProtFlags { 0U };
    /// @brief Parent-stored expected identity and `BLAKE3` digest.
    security::ParentPointer expectedParent { };
    /// @brief Observed `BLAKE3` digest computed across the tensor extent blocks.
    security::Digest256 observedDigest { };
    /// @brief Observed commit generation verified against `expectedParent.identity.generation`.
    uint64_t observedGeneration { 0ULL };
    /// @brief Optional authority gate context enforcing capability and `DAC` checks.
    const access::AuthorityContext* authContext { nullptr };
    /// @brief Optional capability badge presented when `authContext` is non-null.
    const access::CapabilityBadge* callerBadge { nullptr };
    /// @brief Optional caller credentials presented when `authContext` is non-null.
    const access::CallerCreds* callerCreds { nullptr };
    /// @brief Optional target inode metadata presented when `authContext` is non-null.
    const posix::InodeRecord* targetInode { nullptr };
};

/// @brief Descriptor representing one live read-only non-executable shared tensor window.
/// @satisfies REQ-ID-006-05
struct SharedWindowDesc {
    /// @brief Unique non-zero descriptor identifier.
    uint64_t windowId { 0ULL };
    /// @brief Client owning this mapped window.
    uint64_t clientId { 0ULL };
    /// @brief Subvolume owning the pinned tensor extent.
    uint64_t subvolumeId { 0ULL };
    /// @brief Pinned contiguous physical block extent.
    cow::ExtentRange extent { };
    /// @brief Exact mapped tensor length in bytes.
    size_t byteLength { 0U };
    /// @brief Page count rounding `byteLength` up to `4096 B` pages.
    size_t pageCount { 0U };
    /// @brief Enforced protection flags (always `kWindowProtReadOnly`).
    uint32_t protFlags { 0U };
    /// @brief True while this descriptor holds a live mapping and pin.
    bool active { false };
};

/// @brief Bounded mapper exporting verified immutable tensors within strict byte and slot quotas.
/// @satisfies REQ-ID-006-05
struct TensorWindowMapper {
    /// @brief Maximum concurrent windows permitted per client.
    size_t maxWindowsPerClient { kDefaultClientWindowCap };
    /// @brief Maximum total bytes mapped simultaneously per client.
    uint64_t maxBytesPerClient { kDefaultClientByteQuota };
    /// @brief Maximum total bytes mapped simultaneously across all clients.
    uint64_t maxTotalMappedBytes { kDefaultGlobalByteQuota };
    /// @brief Current total bytes mapped across all active windows.
    uint64_t totalMappedBytes { 0ULL };
    /// @brief Current count of active window descriptors.
    size_t activeWindowCount { 0U };
    /// @brief Monotonic sequence generator issuing window identifiers.
    uint64_t nextWindowId { 1ULL };
    /// @brief Fixed-capacity descriptor table of active shared windows.
    SharedWindowDesc windows[kMaxActiveWindows] { };
};

/// @brief Sum mapped bytes and count active shared windows owned by `clientId`.
/// @satisfies REQ-ID-006-05
/// @param mapper Window mapper state to inspect.
/// @param clientId Target client identifier.
/// @param outWindowCount Output count of active windows owned by `clientId`.
/// @return Total bytes currently mapped for `clientId`.
[[nodiscard]] constexpr uint64_t clientMappedBytes(
    const TensorWindowMapper& mapper, uint64_t clientId, size_t& outWindowCount) noexcept
{
    uint64_t total = 0ULL;
    outWindowCount = 0U;
    for (size_t i = 0U; i < kMaxActiveWindows; ++i) {
        if (mapper.windows[i].active && (mapper.windows[i].clientId == clientId)) {
            total += static_cast<uint64_t>(mapper.windows[i].byteLength);
            ++outWindowCount;
        }
    }
    return total;
}

/// @brief Compute an identity-bound `BLAKE3` Merkle digest across one contiguous tensor extent.
/// @satisfies REQ-ID-006-05
/// @param blocks Array of contiguous `4096 B` tensor blocks.
/// @param blockCount Number of blocks inside `[1, 1024]`.
/// @param subvolumeId Owning subvolume identifier.
/// @param startBlock First logical block index of the extent.
/// @param generation Commit generation bound into every block digest.
/// @return Combined `256`-bit `BLAKE3` digest or zero digest on invalid input.
[[nodiscard]] constexpr security::Digest256 computeTensorExtentDigest(const disk::BlockBuffer* blocks,
    size_t blockCount, uint64_t subvolumeId, uint64_t startBlock, uint64_t generation) noexcept
{
    security::Digest256 acc { };
    if ((blocks == nullptr) || (blockCount == 0U) || (blockCount > kMaxWindowPages)) {
        return acc;
    }
    acc = security::computeBlockMerkleDigest(blocks[0], { subvolumeId, startBlock, generation });
    for (size_t i = 1U; i < blockCount; ++i) {
        const security::Digest256 cur = security::computeBlockMerkleDigest(
            blocks[i], { subvolumeId, (startBlock <= (UINT64_MAX - i)) ? (startBlock + i) : UINT64_MAX, generation });
        uint8_t pair[security::kBlake3DigestBytes * 2U] { };
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            pair[b]                                = acc.bytes[b];
            pair[security::kBlake3DigestBytes + b] = cur.bytes[b];
        }
        acc = security::hashBytes(pair, sizeof(pair));
    }
    return acc;
}

/// @brief Verify `4096 B` file alignment and volume block bounds for a tensor window extent.
/// @satisfies REQ-ID-006-05
/// @param req Candidate shared tensor export request.
/// @return True when file offset and physical extent stay aligned inside volume limits.
[[nodiscard]] constexpr bool isAlignedWindowExtent(const TensorExportRequest& req) noexcept
{
    const uint64_t alignMask = static_cast<uint64_t>(kTensorAlignBytes - 1U);
    return ((req.alignedFileOffset & alignMask) == 0ULL) && (req.extent.startBlock >= cow::kFirstAllocatableBlock)
        && (req.extent.startBlock <= (disk::kMaxVolumeBlocks - req.extent.blockCount));
}

/// @brief Validate identifiers, protection flags, `4 MB` limit, and `4096 B` alignment of an export request.
/// @satisfies REQ-ID-006-05
/// @param req Candidate shared tensor export request.
/// @return `WindowStatus::Ok` or fail-closed rejection code.
[[nodiscard]] constexpr WindowStatus validateWindowRequest(const TensorExportRequest& req) noexcept
{
    if ((req.clientId == 0ULL) || (req.subvolumeId == 0ULL)) {
        return WindowStatus::InvalidArgs;
    }
    if (req.requestedProtFlags != kWindowProtReadOnly) {
        return WindowStatus::WxViolation;
    }
    if ((req.byteLength == 0U) || (req.byteLength > kMaxWindowBytes) || (req.extent.blockCount == 0ULL)
        || (req.extent.blockCount > static_cast<uint64_t>(kMaxWindowPages))) {
        return WindowStatus::SizeExceeded;
    }
    if (!isAlignedWindowExtent(req)) {
        return WindowStatus::UnalignedExtent;
    }
    uint64_t expectedPages = 0ULL;
    if (!disk::checkedCeilDiv(
            static_cast<uint64_t>(req.byteLength), static_cast<uint64_t>(kTensorAlignBytes), expectedPages)
        || (req.extent.blockCount != expectedPages)) {
        return WindowStatus::InvalidArgs;
    }
    return WindowStatus::Ok;
}

/// @brief Verify Merkle integrity, enforce quotas, pin extents, and export a read-only shared window.
/// @satisfies REQ-ID-006-05
/// @param mapper Window mapper tracking quotas and active descriptors.
/// @param pinTable Pin table receiving an immutable pin over the mapped extent.
/// @param req Export request carrying protection flags, size, and Merkle digest.
/// @param outWindow Output descriptor populated on success.
/// @return `WindowStatus::Ok` or fail-closed rejection leaving state unchanged.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr WindowStatus exportWindow(TensorWindowMapper& mapper, ImmutableExtentPinTable& pinTable,
    const TensorExportRequest& req, SharedWindowDesc& outWindow) noexcept
{
    outWindow                    = SharedWindowDesc { };
    const WindowStatus reqStatus = validateWindowRequest(req);
    if (reqStatus != WindowStatus::Ok) {
        return reqStatus;
    }
    if (req.authContext != nullptr) {
        if ((req.callerBadge == nullptr) || (req.callerCreds == nullptr) || (req.targetInode == nullptr)
            || (req.authContext->targetSubvolumeId != req.subvolumeId)) {
            return WindowStatus::AccessDenied;
        }
        access::DacRequest dacReq { };
        dacReq.requestedMask                 = access::kAccessRead;
        const access::AuthorityDecision auth = access::authoriseOperation(
            *req.authContext, *req.callerBadge, *req.callerCreds, *req.targetInode, dacReq);
        if (!auth.granted) {
            return WindowStatus::AccessDenied;
        }
    }
    const security::BlockIdentity observedId {
        req.subvolumeId,
        req.extent.startBlock,
        req.observedGeneration,
    };
    if (security::verifyIdentityAndDigest(req.expectedParent, observedId, req.observedDigest)
        != security::VerifyStatus::Ok) {
        return WindowStatus::MerkleFailed;
    }
    size_t clientWindows       = 0U;
    const uint64_t clientBytes = clientMappedBytes(mapper, req.clientId, clientWindows);
    const uint64_t reqBytes    = static_cast<uint64_t>(req.byteLength);
    if ((clientWindows >= mapper.maxWindowsPerClient) || (clientBytes > mapper.maxBytesPerClient)
        || (reqBytes > (mapper.maxBytesPerClient - clientBytes))
        || (mapper.totalMappedBytes > mapper.maxTotalMappedBytes)
        || (reqBytes > (mapper.maxTotalMappedBytes - mapper.totalMappedBytes))) {
        return WindowStatus::QuotaExceeded;
    }
    size_t slot = kMaxActiveWindows;
    for (size_t i = 0U; i < kMaxActiveWindows; ++i) {
        if (!mapper.windows[i].active) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxActiveWindows) {
        return WindowStatus::TableFull;
    }
    if (pinExtent(pinTable, req.subvolumeId, req.extent) != PinStatus::Ok) {
        return WindowStatus::PinFailed;
    }
    if (mapper.nextWindowId == UINT64_MAX) {
        return WindowStatus::TableFull;
    }
    const size_t pages        = static_cast<size_t>(req.extent.blockCount);
    const uint64_t assignedId = mapper.nextWindowId++;
    mapper.windows[slot]
        = { assignedId, req.clientId, req.subvolumeId, req.extent, req.byteLength, pages, kWindowProtReadOnly, true };
    mapper.totalMappedBytes += reqBytes;
    ++mapper.activeWindowCount;
    outWindow = mapper.windows[slot];
    return WindowStatus::Ok;
}

/// @brief Release an active shared tensor window and decrement its immutable extent pin.
/// @satisfies REQ-ID-006-05
/// @param mapper Window mapper owning the active descriptor.
/// @param pinTable Pin table releasing the associated tensor extent pin.
/// @param windowId Non-zero identifier of the window to release.
/// @return `WindowStatus::Ok` or `NotFound`.
[[nodiscard]] constexpr WindowStatus releaseWindow(
    TensorWindowMapper& mapper, ImmutableExtentPinTable& pinTable, uint64_t windowId) noexcept
{
    if (windowId == 0ULL) {
        return WindowStatus::NotFound;
    }
    for (size_t i = 0U; i < kMaxActiveWindows; ++i) {
        if (mapper.windows[i].active && (mapper.windows[i].windowId == windowId)) {
            if (unpinExtent(pinTable, mapper.windows[i].subvolumeId, mapper.windows[i].extent) != PinStatus::Ok) {
                return WindowStatus::NotFound;
            }
            mapper.totalMappedBytes -= static_cast<uint64_t>(mapper.windows[i].byteLength);
            mapper.windows[i].windowId    = 0ULL;
            mapper.windows[i].clientId    = 0ULL;
            mapper.windows[i].subvolumeId = 0ULL;
            mapper.windows[i].extent      = cow::ExtentRange { };
            mapper.windows[i].byteLength  = 0U;
            mapper.windows[i].pageCount   = 0U;
            mapper.windows[i].protFlags   = 0U;
            mapper.windows[i].active      = false;
            --mapper.activeWindowCount;
            return WindowStatus::Ok;
        }
    }
    return WindowStatus::NotFound;
}

} // namespace ironduke::cas
