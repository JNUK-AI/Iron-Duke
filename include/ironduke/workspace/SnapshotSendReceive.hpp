#pragma once

#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/workspace/MerkleTreeDiff.hpp"
#include "ironduke/workspace/SnapshotEngine.hpp"
#include "ironduke/workspace/SubvolumeManager.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Subvolume lifecycles, snapshots, rollback, Merkle diffs, agent sandboxes, commits, and streams.
namespace ironduke::workspace {

/// @brief Fixed wire width in bytes of one snapshot stream header (`80 B` prefix + `32 B` tag).
inline constexpr size_t kStreamHeaderWireBytes = 112U;

/// @brief Fixed wire width in bytes of one serialised snapshot delta record.
inline constexpr size_t kStreamDeltaWireBytes = 64U;

/// @brief Maximum delta records emitted inside one bounded snapshot stream packet.
inline constexpr size_t kMaxStreamDeltas = 32U;

/// @brief Byte width of the signed stream header prefix preceding the `BLAKE3` tag.
inline constexpr size_t kStreamSignedHeaderPrefixBytes = 80U;

/// @brief Little-endian magic tag identifying an `Iron Duke` replication stream (`"IDRS"`).
inline constexpr uint32_t kStreamMagic = 0x53524449U;

/// @brief Stream format version validated before staging received deltas.
inline constexpr uint32_t kStreamVersion = 1U;

/// @brief Mode tag denoting a full snapshot replication stream.
inline constexpr uint32_t kStreamModeFull = 0U;

/// @brief Mode tag denoting an incremental delta stream anchored to a parent snapshot.
inline constexpr uint32_t kStreamModeIncremental = 1U;

/// @brief Status codes returned by snapshot stream emission, validation, and staged receive.
/// @satisfies REQ-ID-007-07
enum class StreamStatus : uint8_t {
    /// @brief Stream emitted, validated, or published cleanly.
    Ok = 0U,
    /// @brief Caller supplied zero identifiers or incomplete contexts.
    InvalidArgs = 1U,
    /// @brief Target snapshot was missing from the source engine.
    SnapshotMissing = 2U,
    /// @brief Incremental parent snapshot was missing from source or destination.
    ParentMissing = 3U,
    /// @brief Destination parent root digest did not match the stream header.
    ParentMismatch = 4U,
    /// @brief Diff exceeded `kMaxStreamDeltas` bounded stream capacity.
    TooManyDeltas = 5U,
    /// @brief Stream header or delta wire fields failed structural validation.
    CorruptStream = 6U,
    /// @brief Keyed `256`-bit `BLAKE3` stream authentication tag failed.
    AuthFailed = 7U,
    /// @brief Destination already contained `targetSnapshotId`.
    AlreadyExists = 8U,
    /// @brief Staging shadow `B+tree` failed to apply received delta records.
    TreeFailure = 9U,
};

/// @brief Fixed `112 B` little-endian wire buffer for one snapshot stream header.
/// @satisfies REQ-ID-007-07
struct StreamHeaderWire {
    /// @brief `80 B` signed metadata fields followed by `32 B` keyed `BLAKE3` tag.
    uint8_t bytes[kStreamHeaderWireBytes] { };
};

static_assert(sizeof(StreamHeaderWire) == 112U, "StreamHeaderWire must equal 112 B");

/// @brief Fixed `64 B` little-endian wire buffer for one snapshot delta entry.
/// @satisfies REQ-ID-007-07
struct StreamDeltaWire {
    /// @brief `kind`, `reserved`, `pathKey`, `blockIdx`, and `32 B` digest.
    uint8_t bytes[kStreamDeltaWireBytes] { };
};

static_assert(sizeof(StreamDeltaWire) == 64U, "StreamDeltaWire must equal 64 B");

/// @brief Bounded replication stream packet bundling one signed header and delta records.
/// @satisfies REQ-ID-007-07
struct SnapshotStreamPacket {
    /// @brief Signed `112 B` stream header.
    StreamHeaderWire header { };
    /// @brief Fixed-capacity delta payload array.
    StreamDeltaWire deltas[kMaxStreamDeltas] { };
    /// @brief Optional caller-owned array storing `4096 B` block payloads indexed by delta slot.
    disk::BlockBuffer* payloads { nullptr };
    /// @brief Number of `4096 B` entries available inside `payloads`.
    size_t payloadCapacity { 0U };
    /// @brief Number of delta records carrying an attached `4096 B` block payload.
    size_t payloadCount { 0U };
};

/// @brief Emission request configuring full or incremental snapshot stream generation.
/// @satisfies REQ-ID-007-07
struct StreamEmitRequest {
    /// @brief Stream mode (`kStreamModeFull` or `kStreamModeIncremental`).
    uint32_t mode { kStreamModeFull };
    /// @brief Parent snapshot identifier (`0` for full streams).
    cow::SubvolumeId parentSnapshotId { };
    /// @brief Target snapshot identifier exported in this stream.
    cow::SubvolumeId targetSnapshotId { };
    /// @brief Root `B+tree` level of the parent snapshot.
    uint32_t parentTreeLevel { 0U };
    /// @brief Root `B+tree` level of the target snapshot.
    uint32_t targetTreeLevel { 0U };
};

/// @brief Receive context carrying authentication key and hidden staging identifier.
/// @satisfies REQ-ID-007-07
struct StreamReceiveContext {
    /// @brief Shared `32 B` keyed `BLAKE3` stream authentication key.
    security::Digest256 authKey { };
    /// @brief Hidden temporary subvolume ID staging deltas before atomic publish.
    cow::SubvolumeId tempStagingId { };
    /// @brief Root `B+tree` level of the destination incremental parent snapshot.
    uint32_t parentTreeLevel { 0U };
};

/// @brief Compute the keyed `256`-bit `BLAKE3` authentication tag over a stream packet.
/// @satisfies REQ-ID-007-07
/// @param authKey Shared `32 B` stream authentication key.
/// @param header Header wire buffer whose leading `80 B` are authenticated.
/// @param deltas Pointer to `deltaCount` delta wire records.
/// @param deltaCount Number of active delta records inside `[0, kMaxStreamDeltas]`.
/// @param payloads Optional `4096 B` payload blocks hashed into the authentication tag.
/// @param payloadCapacity Number of block slots addressable inside `payloads`.
/// @return Fixed `32 B` keyed `BLAKE3` authentication tag.
// clean-allow: CC-002
[[nodiscard]] constexpr security::Digest256 computeStreamAuthTag(const security::Digest256& authKey,
    const StreamHeaderWire& header, const StreamDeltaWire* deltas, size_t deltaCount,
    const disk::BlockBuffer* payloads = nullptr, size_t payloadCapacity = 0U) noexcept
{
    uint8_t buf[kStreamSignedHeaderPrefixBytes
        + (kMaxStreamDeltas * (kStreamDeltaWireBytes + security::kBlake3DigestBytes))] { };
    const size_t safeCount = (deltaCount > kMaxStreamDeltas) ? kMaxStreamDeltas : deltaCount;
    size_t offset          = 0U;
    for (size_t i = 0U; i < kStreamSignedHeaderPrefixBytes; ++i) {
        buf[offset] = header.bytes[i];
        ++offset;
    }
    if (deltas != nullptr) {
        for (size_t d = 0U; d < safeCount; ++d) {
            for (size_t b = 0U; b < kStreamDeltaWireBytes; ++b) {
                buf[offset] = deltas[d].bytes[b];
                ++offset;
            }
            if ((deltas[d].bytes[1] == 1U) && (payloads != nullptr) && (d < payloadCapacity)) {
                const security::Digest256 payloadHash
                    = security::hashBytes(payloads[d].bytes, static_cast<size_t>(disk::kBlockBytes));
                for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
                    buf[offset] = payloadHash.bytes[b];
                    ++offset;
                }
            }
        }
    }
    return security::keyedHash(authKey, buf, offset);
}

/// @brief Validate structural fields and keyed `BLAKE3` authentication of one stream packet.
/// @satisfies REQ-ID-007-07
/// @param authKey Shared `32 B` stream authentication key.
/// @param packet Candidate replication stream packet.
/// @param outDeltaCount Output verified delta record count.
/// @return `StreamStatus::Ok`, `CorruptStream`, or `AuthFailed`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr StreamStatus validateStreamPacket(
    const security::Digest256& authKey, const SnapshotStreamPacket& packet, size_t& outDeltaCount) noexcept
{
    outDeltaCount = 0U;
    auto readLe32 = [&](size_t off) constexpr noexcept -> uint32_t {
        uint32_t v = 0U;
        for (size_t b = 0U; b < 4U; ++b) {
            v = v | (static_cast<uint32_t>(packet.header.bytes[off + b]) << (b * 8U));
        }
        return v;
    };
    auto readLe64 = [&](size_t off) constexpr noexcept -> uint64_t {
        uint64_t v = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            v = v | (static_cast<uint64_t>(packet.header.bytes[off + b]) << (b * 8U));
        }
        return v;
    };
    const uint32_t magic      = readLe32(0U);
    const uint32_t version    = readLe32(4U);
    const uint32_t mode       = readLe32(8U);
    const uint32_t deltaCount = readLe32(12U);
    const uint64_t parentId   = readLe64(16U);
    const uint64_t targetId   = readLe64(24U);
    const uint64_t targetGen  = readLe64(32U);
    const uint64_t reserved   = readLe64(40U);
    if ((magic != kStreamMagic) || (version != kStreamVersion) || (deltaCount > kMaxStreamDeltas) || (reserved != 0ULL)
        || (targetId == 0ULL) || (targetGen == 0ULL)) {
        return StreamStatus::CorruptStream;
    }
    if ((mode != kStreamModeFull) && (mode != kStreamModeIncremental)) {
        return StreamStatus::CorruptStream;
    }
    if (((mode == kStreamModeFull) && (parentId != 0ULL)) || ((mode == kStreamModeIncremental) && (parentId == 0ULL))) {
        return StreamStatus::CorruptStream;
    }
    for (size_t d = 0U; d < deltaCount; ++d) {
        if ((packet.deltas[d].bytes[0] > 2U) || (packet.deltas[d].bytes[1] > 1U)) {
            return StreamStatus::CorruptStream;
        }
        for (size_t p = 2U; p < 8U; ++p) {
            if (packet.deltas[d].bytes[p] != 0U) {
                return StreamStatus::CorruptStream;
            }
        }
        uint64_t deltaBlk = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            deltaBlk = deltaBlk | (static_cast<uint64_t>(packet.deltas[d].bytes[24U + b]) << (b * 8U));
        }
        if (deltaBlk >= disk::kMaxVolumeBlocks) {
            return StreamStatus::CorruptStream;
        }
        if ((packet.deltas[d].bytes[0] == 2U) && (packet.deltas[d].bytes[1] != 0U)) {
            return StreamStatus::CorruptStream;
        }
        if ((packet.deltas[d].bytes[1] == 1U) && ((packet.payloads == nullptr) || (d >= packet.payloadCapacity))) {
            return StreamStatus::CorruptStream;
        }
    }
    security::Digest256 storedTag { };
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        storedTag.bytes[b] = packet.header.bytes[kStreamSignedHeaderPrefixBytes + b];
    }
    const security::Digest256 expectedTag = computeStreamAuthTag(
        authKey, packet.header, packet.deltas, deltaCount, packet.payloads, packet.payloadCapacity);
    if (!security::constantTimeDigestEqual(storedTag, expectedTag)) {
        return StreamStatus::AuthFailed;
    }
    outDeltaCount = static_cast<size_t>(deltaCount);
    return StreamStatus::Ok;
}

/// @brief Emit a `BLAKE3`-authenticated full or incremental snapshot replication stream.
/// @satisfies REQ-ID-007-07
/// @param store Backing block store containing source snapshot nodes.
/// @param engine Snapshot registry anchoring parent and target snapshots.
/// @param authKey Shared `32 B` stream authentication key.
/// @param req Emission mode and snapshot identifiers.
/// @param outPacket Output authenticated stream packet.
/// @return `StreamStatus::Ok` or fail-closed error status.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr StreamStatus emitSnapshotStream(const cow::ShadowBlockStore& store,
    const SnapshotEngine& engine, const security::Digest256& authKey, const StreamEmitRequest& req,
    SnapshotStreamPacket& outPacket) noexcept
{
    disk::BlockBuffer* const savedPayloads = outPacket.payloads;
    const size_t savedCap                  = outPacket.payloadCapacity;
    outPacket                              = SnapshotStreamPacket { };
    outPacket.payloads                     = savedPayloads;
    outPacket.payloadCapacity              = savedCap;
    if ((req.targetSnapshotId.value == 0ULL)
        || ((req.mode != kStreamModeFull) && (req.mode != kStreamModeIncremental))) {
        return StreamStatus::InvalidArgs;
    }
    size_t targetSlot = 0U;
    if (!findSnapshotSlot(engine, req.targetSnapshotId, targetSlot)) {
        return StreamStatus::SnapshotMissing;
    }
    cow::ShadowTreeRoot parentRoot { };
    if (req.mode == kStreamModeIncremental) {
        size_t parentSlot = 0U;
        if (!findSnapshotSlot(engine, req.parentSnapshotId, parentSlot)) {
            return StreamStatus::ParentMissing;
        }
        const SnapshotMeta& p = engine.snapshots[parentSlot];
        parentRoot = { p.snapshotId.value, p.rootBlockIdx, p.capturedGeneration, req.parentTreeLevel, p.rootDigest };
    }
    const SnapshotMeta& t = engine.snapshots[targetSlot];
    const cow::ShadowTreeRoot targetRoot { t.snapshotId.value, t.rootBlockIdx, t.capturedGeneration,
        req.targetTreeLevel, t.rootDigest };
    TreeDiffResult diff { };
    if (diffSubvolumeTrees(store, parentRoot, targetRoot, diff) != DiffStatus::Ok) {
        return StreamStatus::TreeFailure;
    }
    if (diff.deltaCount > kMaxStreamDeltas) {
        return StreamStatus::TooManyDeltas;
    }
    security::Digest256 parentLogicalDigest { };
    if ((req.mode == kStreamModeIncremental) && (parentRoot.blockIdx != 0ULL)) {
        cow::BTreeChildPtr stack[kMaxDiffWorkStack] { };
        size_t stackLen = 1U;
        stack[0]        = { parentRoot.blockIdx, parentRoot.generation, parentRoot.rootDigest };
        while (stackLen > 0U) {
            --stackLen;
            cow::BTreeNode node { };
            if (cow::readVerifiedTreeNode(store, stack[stackLen], node) != cow::TreeStatus::Ok) {
                return StreamStatus::TreeFailure;
            }
            const size_t entryCount = static_cast<size_t>(node.header.entryCount);
            if (node.header.level != cow::kBTreeLeafLevel) {
                if ((stackLen + entryCount) > kMaxDiffWorkStack) {
                    return StreamStatus::TreeFailure;
                }
                for (size_t i = entryCount; i > 0U; --i) {
                    stack[stackLen] = node.entries[i - 1U].child;
                    ++stackLen;
                }
                continue;
            }
            for (size_t i = 0U; i < entryCount; ++i) {
                uint8_t foldBuf[80] { };
                for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
                    foldBuf[b]       = parentLogicalDigest.bytes[b];
                    foldBuf[48U + b] = node.entries[i].child.digest.bytes[b];
                }
                for (size_t b = 0U; b < 8U; ++b) {
                    foldBuf[32U + b] = static_cast<uint8_t>((node.entries[i].key.objectId >> (b * 8U)) & 0xFFULL);
                    foldBuf[40U + b] = static_cast<uint8_t>((node.entries[i].key.offset >> (b * 8U)) & 0xFFULL);
                }
                parentLogicalDigest = security::hashBytes(foldBuf, sizeof(foldBuf));
            }
        }
    }
    auto writeLe32 = [&](uint8_t* dst, uint32_t v) constexpr noexcept {
        for (size_t b = 0U; b < 4U; ++b) {
            dst[b] = static_cast<uint8_t>((v >> (b * 8U)) & 0xFFU);
        }
    };
    auto writeLe64 = [&](uint8_t* dst, uint64_t v) constexpr noexcept {
        for (size_t b = 0U; b < 8U; ++b) {
            dst[b] = static_cast<uint8_t>((v >> (b * 8U)) & 0xFFULL);
        }
    };
    writeLe32(outPacket.header.bytes + 0U, kStreamMagic);
    writeLe32(outPacket.header.bytes + 4U, kStreamVersion);
    writeLe32(outPacket.header.bytes + 8U, req.mode);
    writeLe32(outPacket.header.bytes + 12U, static_cast<uint32_t>(diff.deltaCount));
    writeLe64(outPacket.header.bytes + 16U, (req.mode == kStreamModeIncremental) ? req.parentSnapshotId.value : 0ULL);
    writeLe64(outPacket.header.bytes + 24U, t.snapshotId.value);
    writeLe64(outPacket.header.bytes + 32U, t.capturedGeneration);
    writeLe64(outPacket.header.bytes + 40U, 0ULL);
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outPacket.header.bytes[48U + b] = parentLogicalDigest.bytes[b];
    }
    for (size_t d = 0U; d < diff.deltaCount; ++d) {
        outPacket.deltas[d].bytes[0] = static_cast<uint8_t>(diff.deltas[d].kind);
        outPacket.deltas[d].bytes[1] = 0U;
        if ((diff.deltas[d].kind != DeltaKind::Removed) && (outPacket.payloads != nullptr)
            && (d < outPacket.payloadCapacity)) {
            disk::BlockBuffer raw { };
            bool foundBlock = false;
            if (store.cache != nullptr) {
                foundBlock = (cow::getCachedBlock(*store.cache, diff.deltas[d].afterPtr.blockIdx, raw)
                    == cow::CacheStatus::Hit);
            }
            if (!foundBlock && (store.deviceRead != nullptr)) {
                foundBlock = store.deviceRead(store.deviceCtx, diff.deltas[d].afterPtr.blockIdx, raw);
            }
            for (size_t s = 0U; !foundBlock && (s < cow::kMaxShadowStoreBlocks); ++s) {
                if (store.occupied[s] && (store.blockIndices[s] == diff.deltas[d].afterPtr.blockIdx)) {
                    raw        = store.blocks[s];
                    foundBlock = true;
                    break;
                }
            }
            if (foundBlock) {
                outPacket.payloads[d]        = raw;
                outPacket.deltas[d].bytes[1] = 1U;
                ++outPacket.payloadCount;
            }
        }
        writeLe64(outPacket.deltas[d].bytes + 8U, diff.deltas[d].pathKey.objectId);
        writeLe64(outPacket.deltas[d].bytes + 16U, diff.deltas[d].pathKey.offset);
        writeLe64(outPacket.deltas[d].bytes + 24U, diff.deltas[d].afterPtr.blockIdx);
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            outPacket.deltas[d].bytes[32U + b] = diff.deltas[d].afterPtr.digest.bytes[b];
        }
    }
    const security::Digest256 tag = computeStreamAuthTag(
        authKey, outPacket.header, outPacket.deltas, diff.deltaCount, outPacket.payloads, outPacket.payloadCapacity);
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outPacket.header.bytes[kStreamSignedHeaderPrefixBytes + b] = tag.bytes[b];
    }
    return StreamStatus::Ok;
}

/// @brief Validate, stage inside a hidden subvolume, and atomically publish a received snapshot.
/// @satisfies REQ-ID-007-07
/// @param dstEngine Destination snapshot registry receiving the published snapshot.
/// @param dstMgr Destination subvolume manager holding staged and final roots.
/// @param dstCtx Destination shadow mutation context applying received deltas.
/// @param recvCtx Authentication key and temporary staging subvolume identifier.
/// @param packet Received replication stream packet.
/// @return `StreamStatus::Ok` or fail-closed error leaving destination unpublished.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline StreamStatus receiveSnapshotStream(SnapshotEngine& dstEngine, SubvolumeManager& dstMgr,
    cow::ShadowMutationContext& dstCtx, const StreamReceiveContext& recvCtx,
    const SnapshotStreamPacket& packet) noexcept
{
    if ((dstCtx.store == nullptr) || (dstCtx.allocator == nullptr) || (recvCtx.tempStagingId.value == 0ULL)) {
        return StreamStatus::InvalidArgs;
    }
    size_t deltaCount          = 0U;
    const StreamStatus validRc = validateStreamPacket(recvCtx.authKey, packet, deltaCount);
    if (validRc != StreamStatus::Ok) {
        return validRc;
    }
    auto readLe32 = [&](const uint8_t* src) constexpr noexcept -> uint32_t {
        uint32_t v = 0U;
        for (size_t b = 0U; b < 4U; ++b) {
            v = v | (static_cast<uint32_t>(src[b]) << (b * 8U));
        }
        return v;
    };
    auto readLe64 = [&](const uint8_t* src) constexpr noexcept -> uint64_t {
        uint64_t v = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            v = v | (static_cast<uint64_t>(src[b]) << (b * 8U));
        }
        return v;
    };
    const uint32_t mode      = readLe32(packet.header.bytes + 8U);
    const uint64_t parentId  = readLe64(packet.header.bytes + 16U);
    const uint64_t targetId  = readLe64(packet.header.bytes + 24U);
    const uint64_t targetGen = readLe64(packet.header.bytes + 32U);
    size_t existing          = 0U;
    if (findSnapshotSlot(dstEngine, cow::SubvolumeId { targetId }, existing)
        || findSubvolumeSlot(dstMgr, cow::SubvolumeId { targetId }, existing)) {
        return StreamStatus::AlreadyExists;
    }
    cow::ShadowTreeRoot stagedRoot { recvCtx.tempStagingId.value, 0ULL, 0ULL, cow::kBTreeLeafLevel, { } };
    if (mode == kStreamModeIncremental) {
        size_t parentSlot = 0U;
        if (!findSnapshotSlot(dstEngine, cow::SubvolumeId { parentId }, parentSlot)) {
            return StreamStatus::ParentMissing;
        }
        security::Digest256 hdrParentDigest { };
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            hdrParentDigest.bytes[b] = packet.header.bytes[48U + b];
        }
        stagedRoot = {
            recvCtx.tempStagingId.value,
            dstEngine.snapshots[parentSlot].rootBlockIdx,
            dstEngine.snapshots[parentSlot].capturedGeneration,
            recvCtx.parentTreeLevel,
            dstEngine.snapshots[parentSlot].rootDigest,
        };
        security::Digest256 dstParentLogical { };
        cow::BTreeChildPtr stack[kMaxDiffWorkStack] { };
        size_t stackLen = (stagedRoot.blockIdx != 0ULL) ? 1U : 0U;
        stack[0]        = { stagedRoot.blockIdx, stagedRoot.generation, stagedRoot.rootDigest };
        while (stackLen > 0U) {
            --stackLen;
            cow::BTreeNode node { };
            if (cow::readVerifiedTreeNode(*dstCtx.store, stack[stackLen], node) != cow::TreeStatus::Ok) {
                return StreamStatus::TreeFailure;
            }
            const size_t entryCount = static_cast<size_t>(node.header.entryCount);
            if (node.header.level != cow::kBTreeLeafLevel) {
                if ((stackLen + entryCount) > kMaxDiffWorkStack) {
                    return StreamStatus::TreeFailure;
                }
                for (size_t i = entryCount; i > 0U; --i) {
                    stack[stackLen] = node.entries[i - 1U].child;
                    ++stackLen;
                }
                continue;
            }
            for (size_t i = 0U; i < entryCount; ++i) {
                uint8_t foldBuf[80] { };
                for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
                    foldBuf[b]       = dstParentLogical.bytes[b];
                    foldBuf[48U + b] = node.entries[i].child.digest.bytes[b];
                }
                for (size_t b = 0U; b < 8U; ++b) {
                    foldBuf[32U + b] = static_cast<uint8_t>((node.entries[i].key.objectId >> (b * 8U)) & 0xFFULL);
                    foldBuf[40U + b] = static_cast<uint8_t>((node.entries[i].key.offset >> (b * 8U)) & 0xFFULL);
                }
                dstParentLogical = security::hashBytes(foldBuf, sizeof(foldBuf));
            }
        }
        if (!security::constantTimeDigestEqual(hdrParentDigest, dstParentLogical)) {
            return StreamStatus::ParentMismatch;
        }
    }
    if (createSubvolume(dstMgr, recvCtx.tempStagingId, stagedRoot.blockIdx, targetGen, stagedRoot.rootDigest)
        != SubvolMgrStatus::Ok) {
        return StreamStatus::TreeFailure;
    }
    cow::ExtentRange allocExts[kMaxStreamDeltas] { };
    size_t allocExtCount = 0U;
    uint64_t writtenRamBlocks[kMaxStreamDeltas] { };
    size_t writtenRamCount = 0U;
    auto drainStaging      = [&]() noexcept {
        const uint64_t drainGen = (targetGen > dstCtx.allocator->committedGeneration)
            ? targetGen
            : ((dstCtx.allocator->committedGeneration == UINT64_MAX) ? UINT64_MAX
                                                                     : (dstCtx.allocator->committedGeneration + 1ULL));
        for (size_t pass = 0U; pass <= kMaxSubvolOwnedExtents; ++pass) {
            const DeleteBatchResult del = deleteSubvolumeBatch(
                dstMgr, *dstCtx.allocator, recvCtx.tempStagingId, kMaxDeleteReclaimBatch, drainGen);
            if ((del.status != SubvolMgrStatus::Ok) || del.completed) {
                break;
            }
        }
    };
    auto rollbackPayloads = [&]() noexcept {
        size_t sSlot = 0U;
        if (findSubvolumeSlot(dstMgr, recvCtx.tempStagingId, sSlot)) {
            dstMgr.slots[sSlot].extentCount = 0U;
        }
        for (size_t w = 0U; w < writtenRamCount; ++w) {
            for (size_t s = 0U; s < cow::kMaxShadowStoreBlocks; ++s) {
                if (!dstCtx.store->occupied[s] || (dstCtx.store->blockIndices[s] != writtenRamBlocks[w])) {
                    continue;
                }
                dstCtx.store->occupied[s]     = false;
                dstCtx.store->blockIndices[s] = 0ULL;
                dstCtx.store->blocks[s]       = disk::BlockBuffer { };
                if (dstCtx.store->count > 0U) {
                    --dstCtx.store->count;
                }
                break;
            }
        }
        while (allocExtCount > 0U) {
            --allocExtCount;
            if (dstCtx.store->cache != nullptr) {
                for (uint64_t off = 0ULL; off < allocExts[allocExtCount].blockCount; ++off) {
                    cow::releaseAbortedShadowBlock(dstCtx.store, allocExts[allocExtCount].startBlock + off);
                }
            }
            if (cow::reclaimUncommittedExtent(*dstCtx.allocator, allocExts[allocExtCount]) != cow::AllocStatus::Ok) {
                break;
            }
        }
        writtenRamCount = 0U;
    };
    cow::TransactionBatch treeBatch { };
    const uint64_t batchPriorGen = (targetGen > 0ULL) ? (targetGen - 1ULL) : 0ULL;
    if (cow::beginBatch(treeBatch, batchPriorGen, stagedRoot.blockIdx) != cow::BatchStatus::Ok) {
        drainStaging();
        return StreamStatus::TreeFailure;
    }
    cow::ShadowMutationContext stagedTreeCtx = dstCtx;
    stagedTreeCtx.batch                      = &treeBatch;
    stagedTreeCtx.retireReplacedNodes        = true;
    auto abortAllTree                        = [&]() noexcept {
        if (treeBatch.state == cow::BatchState::Active) {
            if (cow::abortBatch(treeBatch, *dstCtx.allocator) != cow::BatchStatus::Ok) {
                // Best-effort abort during receive unwinding.
            }
        }
        rollbackPayloads();
        drainStaging();
    };
    for (size_t d = 0U; d < deltaCount; ++d) {
        const DeltaKind kind = static_cast<DeltaKind>(packet.deltas[d].bytes[0]);
        const cow::BTreeKey key {
            readLe64(packet.deltas[d].bytes + 8U),
            readLe64(packet.deltas[d].bytes + 16U),
        };
        cow::BTreeChildPtr ptr { readLe64(packet.deltas[d].bytes + 24U), targetGen, { } };
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            ptr.digest.bytes[b] = packet.deltas[d].bytes[32U + b];
        }
        if ((kind != DeltaKind::Removed) && (packet.deltas[d].bytes[1] == 1U)) {
            cow::ExtentRange dstExt { };
            if (cow::allocateExtent(*dstCtx.allocator, 1ULL, dstExt) != cow::AllocStatus::Ok) {
                abortAllTree();
                return StreamStatus::TreeFailure;
            }
            bool stored = (dstCtx.store->deviceWrite != nullptr)
                && dstCtx.store->deviceWrite(dstCtx.store->deviceCtx, dstExt.startBlock, packet.payloads[d]);
            for (size_t s = 0U; (dstCtx.store->deviceWrite == nullptr) && (s < cow::kMaxShadowStoreBlocks); ++s) {
                if (dstCtx.store->occupied[s]) {
                    continue;
                }
                dstCtx.store->occupied[s]     = true;
                dstCtx.store->blockIndices[s] = dstExt.startBlock;
                dstCtx.store->blocks[s]       = packet.payloads[d];
                ++dstCtx.store->count;
                writtenRamBlocks[writtenRamCount] = dstExt.startBlock;
                ++writtenRamCount;
                stored = true;
                break;
            }
            if (!stored) {
                allocExts[allocExtCount] = dstExt;
                ++allocExtCount;
                abortAllTree();
                return StreamStatus::TreeFailure;
            }
            if (dstCtx.store->cache != nullptr) {
                const cow::CacheStatus crc
                    = cow::putCleanBlock(*dstCtx.store->cache, dstExt.startBlock, targetGen, packet.payloads[d]);
                if ((crc != cow::CacheStatus::Ok) && (crc != cow::CacheStatus::AllPinnedFull)) {
                    allocExts[allocExtCount] = dstExt;
                    ++allocExtCount;
                    abortAllTree();
                    return StreamStatus::TreeFailure;
                }
            }
            allocExts[allocExtCount] = dstExt;
            ++allocExtCount;
            if (attachSubvolumeExtent(dstMgr, recvCtx.tempStagingId, dstExt) != SubvolMgrStatus::Ok) {
                abortAllTree();
                return StreamStatus::TreeFailure;
            }
            ptr.blockIdx = dstExt.startBlock;
        }
        cow::ShadowTreeRoot nextRoot { };
        const cow::TreeStatus rc = (kind == DeltaKind::Removed)
            ? cow::removeShadow(stagedTreeCtx, stagedRoot, key, nextRoot)
            : cow::insertShadow(stagedTreeCtx, stagedRoot, { key, ptr }, nextRoot);
        if (rc != cow::TreeStatus::Ok) {
            abortAllTree();
            return StreamStatus::TreeFailure;
        }
        stagedRoot = nextRoot;
    }
    size_t stageSlot = 0U;
    if (!findSubvolumeSlot(dstMgr, recvCtx.tempStagingId, stageSlot)) {
        abortAllTree();
        return StreamStatus::TreeFailure;
    }
    dstMgr.slots[stageSlot].rootBlockIdx = stagedRoot.blockIdx;
    dstMgr.slots[stageSlot].rootLevel    = stagedRoot.level;
    dstMgr.slots[stageSlot].generation   = targetGen;
    dstMgr.slots[stageSlot].rootDigest   = stagedRoot.rootDigest;
    const SnapshotStatus snapRc
        = takeSnapshot(dstEngine, dstMgr, *dstCtx.allocator, recvCtx.tempStagingId, cow::SubvolumeId { targetId });
    if (snapRc != SnapshotStatus::Ok) {
        abortAllTree();
        return StreamStatus::TreeFailure;
    }
    for (size_t i = 0U; i < treeBatch.retireCount; ++i) {
        const cow::ExtentRange r = treeBatch.stagedRetires[i];
        bool isTemp              = false;
        for (size_t k = 0U; k < treeBatch.allocCount; ++k) {
            if ((treeBatch.stagedAllocs[k].range.startBlock == r.startBlock)
                && (treeBatch.stagedAllocs[k].range.blockCount == r.blockCount)) {
                isTemp = true;
                break;
            }
        }
        if (isTemp) {
            for (uint64_t off = 0ULL; off < r.blockCount; ++off) {
                cow::releaseAbortedShadowBlock(dstCtx.store, r.startBlock + off);
            }
            if (cow::reclaimUncommittedExtent(*dstCtx.allocator, r) != cow::AllocStatus::Ok) {
                break;
            }
        }
    }
    treeBatch.state = cow::BatchState::Committed;
    drainStaging();
    size_t finalSnapSlot = 0U;
    if (findSnapshotSlot(dstEngine, cow::SubvolumeId { targetId }, finalSnapSlot)) {
        dstEngine.snapshots[finalSnapSlot].parentSubvolumeId = cow::SubvolumeId { parentId };
    }
    return StreamStatus::Ok;
}

} // namespace ironduke::workspace
