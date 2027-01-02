#pragma once

#include "ironduke/disk/CheckedArithmetic.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/raid/DegradedPoolController.hpp"
#include "ironduke/raid/RaidProfilePolicy.hpp"
#include "ironduke/raid/RaidZParityEngine.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"
#include "ironduke/security/ReedSolomonParity.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Read-only GPT discovery, UEFI block translation, boot fallback, verified loading, and handoff.
namespace ironduke::boot {

/// @brief Legacy `512 B` `UEFI` firmware media block size.
inline constexpr size_t kUefiSector512Bytes = 512U;

/// @brief Native `4096 B` `UEFI` firmware media block size.
inline constexpr size_t kUefiSector4096Bytes = 4096U;

/// @brief Fixed `Iron Duke` logical filesystem block width (`4096 B`).
inline constexpr size_t kFilesystemBlockBytes = 4096U;

/// @brief Status codes returned by read-only `UEFI` partition block translation and reads.
/// @satisfies REQ-ID-011-02
enum class UefiReadStatus : uint8_t {
    /// @brief Read completed within partition bounds and passed media validation.
    Ok = 0U,
    /// @brief Firmware media was absent or partition bounds fell below `1 MB`.
    InvalidMedia = 1U,
    /// @brief Firmware block size differed from `512 B` and `4096 B`.
    UnsupportedBlockSize = 2U,
    /// @brief Requested filesystem block escaped the partition `LBA` span.
    OutOfPartitionBounds = 3U,
    /// @brief Firmware reader reported an underlying I/O failure.
    FirmwareIoError = 4U,
    /// @brief Surviving `RAID` members lost quorum or failed digest checks.
    QuorumLost = 5U,
};

/// @brief Immutable descriptor bounding read-only `UEFI` access to one `GPT` partition.
/// @satisfies REQ-ID-011-02
struct FirmwareMediaDescriptor {
    /// @brief Logical firmware block size (`512 B` or `4096 B`).
    uint32_t mediaBlockBytes { static_cast<uint32_t>(kUefiSector512Bytes) };
    /// @brief Inclusive starting `LBA` of the validated `GPT` partition.
    uint64_t partitionFirstLba { 0ULL };
    /// @brief Inclusive ending `LBA` of the validated `GPT` partition.
    uint64_t partitionLastLba { 0ULL };
    /// @brief True while firmware reports the backing block device present.
    bool mediaPresent { false };
};

/// @brief Strictly read-only `UEFI` firmware block reader concept with zero mutating methods.
/// @satisfies REQ-ID-011-02
template <typename Reader>
concept FirmwareBlockReader = requires(const Reader& reader, uint64_t startLba, size_t blockCount, uint8_t* outBytes) {
    { reader.blockBytes() == 0U };
    { reader.isPresent() ? true : false };
    { reader.readFirmwareBlocks(startLba, blockCount, outBytes) ? true : false };
};

/// @brief Validate media presence, `512 B` or `4096 B` block width, and minimum `1 MB` span.
/// @satisfies REQ-ID-011-02
/// @param media Firmware media descriptor describing the boot partition.
/// @return `UefiReadStatus::Ok`, `InvalidMedia`, or `UnsupportedBlockSize`.
[[nodiscard]] constexpr UefiReadStatus validateUefiPartitionMedia(const FirmwareMediaDescriptor& media) noexcept
{
    if (!media.mediaPresent || (media.partitionFirstLba > media.partitionLastLba)) {
        return UefiReadStatus::InvalidMedia;
    }
    const bool is512  = media.mediaBlockBytes == static_cast<uint32_t>(kUefiSector512Bytes);
    const bool is4096 = media.mediaBlockBytes == static_cast<uint32_t>(kUefiSector4096Bytes);
    if (!is512 && !is4096) {
        return UefiReadStatus::UnsupportedBlockSize;
    }
    uint64_t lbaCount = 0ULL;
    if (!disk::checkedInclusiveSpan(media.partitionFirstLba, media.partitionLastLba, lbaCount)) {
        return UefiReadStatus::InvalidMedia;
    }
    const uint64_t lbasPerBlock  = is512 ? 8ULL : 1ULL;
    const uint64_t totalFsBlocks = lbaCount / lbasPerBlock;
    if ((totalFsBlocks < disk::kMinVolumeBlocks) || (totalFsBlocks > disk::kMaxVolumeBlocks)) {
        return UefiReadStatus::InvalidMedia;
    }
    return UefiReadStatus::Ok;
}

/// @brief Translate one `4096 B` filesystem block index onto partition-bounded firmware `LBA`s.
/// @satisfies REQ-ID-011-02
/// @param media Validated firmware media descriptor.
/// @param fsBlockIdx Logical `4096 B` block index relative to partition start.
/// @param outStartLba Output inclusive starting firmware `LBA`.
/// @param outBlockCount Output firmware block count (`8` for `512 B`, `1` for `4096 B`).
/// @return `UefiReadStatus::Ok` or fail-closed error status.
[[nodiscard]] constexpr UefiReadStatus translateFilesystemBlockToLba(
    const FirmwareMediaDescriptor& media, uint64_t fsBlockIdx, uint64_t& outStartLba, size_t& outBlockCount) noexcept
{
    const UefiReadStatus medRc = validateUefiPartitionMedia(media);
    if (medRc != UefiReadStatus::Ok) {
        return medRc;
    }
    const uint64_t lbasPerBlock = (media.mediaBlockBytes == static_cast<uint32_t>(kUefiSector512Bytes)) ? 8ULL : 1ULL;
    uint64_t spanLbas           = 0ULL;
    if (!disk::checkedInclusiveSpan(media.partitionFirstLba, media.partitionLastLba, spanLbas)) {
        return UefiReadStatus::InvalidMedia;
    }
    const uint64_t maxFsBlocks = spanLbas / lbasPerBlock;
    if (fsBlockIdx >= maxFsBlocks) {
        return UefiReadStatus::OutOfPartitionBounds;
    }
    outStartLba   = media.partitionFirstLba + (fsBlockIdx * lbasPerBlock);
    outBlockCount = static_cast<size_t>(lbasPerBlock);
    return UefiReadStatus::Ok;
}

/// @brief Read one `4096 B` filesystem block from a read-only `UEFI` firmware device.
/// @satisfies REQ-ID-011-02
/// @tparam Reader Read-only firmware reader providing `blockBytes`, `isPresent`, and `readFirmwareBlocks`.
/// @param reader Const read-only firmware block device reference.
/// @param media Partition-bounded firmware media descriptor.
/// @param fsBlockIdx Logical `4096 B` block index inside the partition.
/// @param outBlock Output `4096 B` block buffer populated on success.
/// @return `UefiReadStatus::Ok` or fail-closed error status.
template <typename Reader>
[[nodiscard]] constexpr UefiReadStatus readPartitionBlock(const Reader& reader, const FirmwareMediaDescriptor& media,
    uint64_t fsBlockIdx, disk::BlockBuffer& outBlock) noexcept
{
    if (!reader.isPresent() || (reader.blockBytes() != media.mediaBlockBytes)) {
        return UefiReadStatus::InvalidMedia;
    }
    uint64_t startLba         = 0ULL;
    size_t sectorCount        = 0U;
    const UefiReadStatus trRc = translateFilesystemBlockToLba(media, fsBlockIdx, startLba, sectorCount);
    if (trRc != UefiReadStatus::Ok) {
        return trRc;
    }
    if (!reader.readFirmwareBlocks(startLba, sectorCount, outBlock.bytes)) {
        return UefiReadStatus::FirmwareIoError;
    }
    return UefiReadStatus::Ok;
}

/// @brief Read a verified `4096 B` block across a two-member degraded `RAID-1` mirror.
/// @satisfies REQ-ID-011-02
/// @tparam Reader Const read-only firmware reader type.
/// @param readers Two const firmware reader pointers (`nullptr` denotes offline member).
/// @param media Shared partition media descriptor.
/// @param fsBlockIdx Logical `4096 B` block index inside the partition.
/// @param expectedDigest Expected `256`-bit `BLAKE3` raw block digest.
/// @param outBlock Output verified `4096 B` block buffer.
/// @return `UefiReadStatus::Ok` or `QuorumLost`.
// clean-allow: CC-004
template <typename Reader>
[[nodiscard]] constexpr UefiReadStatus readMirroredPartitionBlock(const Reader* const (&readers)[2],
    const FirmwareMediaDescriptor& media, uint64_t fsBlockIdx, const security::Digest256& expectedDigest,
    disk::BlockBuffer& outBlock) noexcept
{
    raid::PoolHealthState health { };
    health.memberCount = 2U;
    health.policy      = { raid::RaidProfile::Raid1, raid::RaidProfile::Raid1 };
    for (size_t i = 0U; i < 2U; ++i) {
        const bool ok     = (readers[i] != nullptr) && readers[i]->isPresent();
        health.members[i] = ok ? raid::MemberHealth::Online : raid::MemberHealth::Missing;
    }
    if (!raid::canBootUefiDegraded(health)) {
        return UefiReadStatus::QuorumLost;
    }
    for (size_t i = 0U; i < 2U; ++i) {
        if ((readers[i] == nullptr) || !readers[i]->isPresent()) {
            continue;
        }
        disk::BlockBuffer candidate { };
        if (readPartitionBlock(*readers[i], media, fsBlockIdx, candidate) != UefiReadStatus::Ok) {
            continue;
        }
        if (security::constantTimeDigestEqual(security::hashBlock(candidate), expectedDigest)) {
            outBlock = candidate;
            return UefiReadStatus::Ok;
        }
    }
    return UefiReadStatus::QuorumLost;
}

/// @brief Request parameters for verified three-member `RAID-Z1` boot shard reads.
/// @satisfies REQ-ID-011-02
struct RaidZ1ReadRequest {
    /// @brief Logical `4096 B` stripe block index inside the partition.
    uint64_t fsBlockIdx { 0ULL };
    /// @brief Requested logical data shard index (`0` or `1`).
    size_t targetDataShard { 0U };
    /// @brief Expected `256`-bit `BLAKE3` digest of the target data shard.
    security::Digest256 expectedDigest { };
    /// @brief Logical `RAID-Z1` stripe index controlling rotated member placement.
    uint64_t stripeIndex { 0ULL };
    /// @brief Optional owning subvolume ID enabling domain-separated Merkle verification.
    uint64_t subvolumeId { 0ULL };
    /// @brief Optional block generation paired with `subvolumeId` for Merkle verification.
    uint64_t generation { 0ULL };
};

/// @brief Verify one decoded `RAID-Z1` target shard against its expected digest.
/// @satisfies REQ-ID-011-02
/// @satisfies REQ-ID-011-06
/// @param blk Candidate `4096 B` block buffer to verify.
/// @param req Stripe read request carrying expected digest and Merkle identity.
/// @return `true` when the block digest matches `req.expectedDigest`.
[[nodiscard]] constexpr bool verifyRaidZ1TargetShard(
    const disk::BlockBuffer& blk, const RaidZ1ReadRequest& req) noexcept
{
    if (req.subvolumeId == 0ULL) {
        return security::constantTimeDigestEqual(security::hashBlock(blk), req.expectedDigest);
    }
    uint64_t stripeBase   = 0ULL;
    uint64_t shardBlockId = 0ULL;
    if ((req.generation == 0ULL) || !disk::checkedMultiply(req.stripeIndex, 2ULL, stripeBase)
        || !disk::checkedAdd(stripeBase, static_cast<uint64_t>(req.targetDataShard), shardBlockId)) {
        return false;
    }
    const security::Digest256 got
        = security::computeBlockMerkleDigest(blk, { req.subvolumeId, shardBlockId, req.generation });
    return security::constantTimeDigestEqual(got, req.expectedDigest);
}

/// @brief Read or reconstruct one verified data block from a three-member `RAID-Z1` stripe.
/// @satisfies REQ-ID-011-02
/// @tparam Reader Const read-only firmware reader type.
/// @param readers Three const reader pointers in pool member slot order `{m0, m1, m2}`.
/// @param media Shared partition media descriptor.
/// @param req Stripe offset, rotation index, target shard, and expected digest.
/// @param outBlock Output `4096 B` data block buffer (zeroed on failure).
/// @return `UefiReadStatus::Ok`, `InvalidMedia`, or `QuorumLost`.
template <typename Reader>
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr UefiReadStatus readRaidZ1StripeDataBlock(const Reader* const (&readers)[3],
    const FirmwareMediaDescriptor& media, const RaidZ1ReadRequest& req, disk::BlockBuffer& outBlock) noexcept
{
    if (req.targetDataShard >= 2U) {
        return UefiReadStatus::InvalidMedia;
    }
    disk::BlockBuffer shards[3] { };
    bool present[3] { };
    raid::PoolHealthState health { };
    health.memberCount = 3U;
    health.policy      = { raid::RaidProfile::RaidZ1, raid::RaidProfile::RaidZ1 };
    for (size_t s = 0U; s < 3U; ++s) {
        const size_t memberIdx
            = raid::memberIndexForShard(req.stripeIndex, static_cast<uint8_t>(3U), static_cast<uint8_t>(s));
        const bool ok = (readers[memberIdx] != nullptr) && readers[memberIdx]->isPresent()
            && (readPartitionBlock(*readers[memberIdx], media, req.fsBlockIdx, shards[s]) == UefiReadStatus::Ok);
        present[s]        = ok;
        health.members[s] = ok ? raid::MemberHealth::Online : raid::MemberHealth::Faulted;
    }
    auto zeroShards = [&]() constexpr noexcept {
        for (size_t s = 0U; s < 3U; ++s) {
            security::volatileZero(shards[s].bytes, sizeof(shards[s].bytes));
        }
    };
    if (!raid::canBootUefiDegraded(health)) {
        zeroShards();
        outBlock = disk::BlockBuffer { };
        return UefiReadStatus::QuorumLost;
    }
    if (present[req.targetDataShard]) {
        if (verifyRaidZ1TargetShard(shards[req.targetDataShard], req)) {
            outBlock = shards[req.targetDataShard];
            zeroShards();
            return UefiReadStatus::Ok;
        }
        present[req.targetDataShard] = false;
    }
    security::StripeView view { };
    for (size_t i = 0U; i < 2U; ++i) {
        view.dataBlocks[i]  = &shards[i];
        view.dataPresent[i] = present[i];
    }
    view.parityBlocks[0]  = &shards[2];
    view.parityPresent[0] = present[2];
    const security::ParityStatus rc
        = security::reconstructShards({ 2U, 1U }, view, static_cast<size_t>(disk::kBlockBytes));
    const bool ok = (rc == security::ParityStatus::Ok) && verifyRaidZ1TargetShard(shards[req.targetDataShard], req);
    outBlock      = ok ? shards[req.targetDataShard] : disk::BlockBuffer { };
    zeroShards();
    return ok ? UefiReadStatus::Ok : UefiReadStatus::QuorumLost;
}

} // namespace ironduke::boot
