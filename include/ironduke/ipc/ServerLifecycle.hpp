#pragma once

#include "ironduke/disk/CheckpointCommitter.hpp"
#include "ironduke/disk/MountRecovery.hpp"
#include "ironduke/ipc/BlkIpcAdapter.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Dedicated Ring-3 server opcodes, shared-buffer framing, block adapters, SMP dispatch, and lifecycle.
namespace ironduke::ipc {

/// @brief Operational lifecycle states of the `ironduke.elf` `Ring-3` server.
/// @satisfies REQ-ID-009-05
enum class ServerState : uint8_t {
    /// @brief Server is stopped and holds no active mount.
    Stopped = 0U,
    /// @brief Server recovered a valid superblock and serves requests.
    Mounted = 1U,
    /// @brief Server entered fail-closed fault state after recovery or flush error.
    Faulted = 2U,
};

/// @brief Status codes returned by lifecycle startup, checkpoint, and shutdown calls.
/// @satisfies REQ-ID-009-05
enum class LifecycleStatus : uint8_t {
    /// @brief Transition completed and checkpoint state is durable.
    Ok = 0U,
    /// @brief Backing `blk.elf` adapter was disconnected or invalid.
    DeviceError = 1U,
    /// @brief Zero valid superblock slots existed during recovery.
    NoValidSuperblock = 2U,
    /// @brief Checkpoint commit or `blk.elf` flush barrier failed.
    CheckpointFailed = 3U,
    /// @brief Server state disallowed the requested lifecycle transition.
    InvalidState = 4U,
};

/// @brief Lifecycle controller tracking mounted generation and checkpoint history.
/// @satisfies REQ-ID-009-05
struct ServerLifecycle {
    /// @brief Current operational state.
    ServerState state { ServerState::Stopped };
    /// @brief Latest durably committed superblock generation.
    uint64_t mountedGeneration { 0ULL };
    /// @brief Total blocks on the mounted volume.
    uint64_t totalBlocks { 0ULL };
    /// @brief Active subvolume root tree block index.
    uint64_t rootTreeBlock { 0ULL };
    /// @brief Superblock feature flags preserved across checkpoints.
    uint32_t flags { 0U };
    /// @brief Extent allocation tree root block index preserved across checkpoints.
    uint64_t extentTreeRoot { 0ULL };
    /// @brief Content-addressed digest tree root block index preserved across checkpoints.
    uint64_t casTreeRoot { 0ULL };
    /// @brief Active boot environment subvolume identifier preserved across checkpoints.
    uint64_t activeBootSubvolId { 0ULL };
    /// @brief Root `BLAKE3` digest authenticating `rootTreeBlock` across checkpoints.
    uint8_t subvolumeTreeRootDigest[disk::kSuperblockDigestBytes] { };
    /// @brief Root `BLAKE3` digest authenticating `extentTreeRoot` across checkpoints.
    uint8_t extentTreeRootDigest[disk::kSuperblockDigestBytes] { };
    /// @brief Root `BLAKE3` digest authenticating `casTreeRoot` across checkpoints.
    uint8_t casTreeRootDigest[disk::kSuperblockDigestBytes] { };
    /// @brief Count of clean checkpoint commits executed since startup.
    uint64_t checkpointsCommitted { 0ULL };
};

/// @brief Recover and mount the highest valid superblock generation after start or restart.
/// @satisfies REQ-ID-009-05
/// @param lifecycle Lifecycle state updated on success or fault.
/// @param adapter Connected `BlkIpcAdapter` fronting `blk.elf`.
/// @return `LifecycleStatus::Ok`, `DeviceError`, or `NoValidSuperblock`.
[[nodiscard]] inline LifecycleStatus startAndRecover(ServerLifecycle& lifecycle, BlkIpcAdapter& adapter) noexcept
{
    if (!adapter.isInitialised()) {
        lifecycle.state = ServerState::Faulted;
        return LifecycleStatus::DeviceError;
    }
    const disk::RecoveryChoice rec = disk::selectLatestValidSuperblock(adapter);
    if (rec.status != disk::RecoveryStatus::Ok) {
        lifecycle.state = ServerState::Faulted;
        return (rec.status == disk::RecoveryStatus::InvalidDevice) ? LifecycleStatus::DeviceError
                                                                   : LifecycleStatus::NoValidSuperblock;
    }
    lifecycle.state              = ServerState::Mounted;
    lifecycle.mountedGeneration  = rec.header.generation;
    lifecycle.totalBlocks        = rec.header.totalBlocks;
    lifecycle.rootTreeBlock      = rec.header.subvolumeTreeRoot;
    lifecycle.flags              = rec.header.flags;
    lifecycle.extentTreeRoot     = rec.header.extentTreeRoot;
    lifecycle.casTreeRoot        = rec.header.casTreeRoot;
    lifecycle.activeBootSubvolId = rec.header.activeBootSubvolId;
    for (size_t b = 0U; b < disk::kSuperblockDigestBytes; ++b) {
        lifecycle.subvolumeTreeRootDigest[b] = rec.header.subvolumeTreeRootDigest[b];
        lifecycle.extentTreeRootDigest[b]    = rec.header.extentTreeRootDigest[b];
        lifecycle.casTreeRootDigest[b]       = rec.header.casTreeRootDigest[b];
    }
    return LifecycleStatus::Ok;
}

/// @brief Commit a two-barrier live checkpoint while preserving the prior generation on failure.
/// @satisfies REQ-ID-009-05
/// @param lifecycle Lifecycle state updated only after barrier two succeeds.
/// @param adapter Connected `BlkIpcAdapter` fronting `blk.elf`.
/// @param nextRoot New subvolume root tree block index.
/// @param writes Pointer to staged shadow block writes (nullable when `writeCount == 0`).
/// @param writeCount Count of staged shadow block writes.
/// @return `LifecycleStatus::Ok`, `InvalidState`, `DeviceError`, or `CheckpointFailed`.
[[nodiscard]] inline LifecycleStatus commitLiveCheckpoint(ServerLifecycle& lifecycle, BlkIpcAdapter& adapter,
    uint64_t nextRoot, const disk::ShadowBlockWrite* const writes, size_t writeCount) noexcept
{
    if (lifecycle.state != ServerState::Mounted) {
        return LifecycleStatus::InvalidState;
    }
    if (lifecycle.mountedGeneration == UINT64_MAX) {
        return LifecycleStatus::CheckpointFailed;
    }
    if (!adapter.isInitialised()) {
        return LifecycleStatus::DeviceError;
    }
    disk::SuperblockHeader nextHdr { };
    nextHdr.flags              = lifecycle.flags;
    nextHdr.generation         = lifecycle.mountedGeneration + 1ULL;
    nextHdr.totalBlocks        = lifecycle.totalBlocks;
    nextHdr.subvolumeTreeRoot  = nextRoot;
    nextHdr.extentTreeRoot     = lifecycle.extentTreeRoot;
    nextHdr.casTreeRoot        = lifecycle.casTreeRoot;
    nextHdr.activeBootSubvolId = lifecycle.activeBootSubvolId;
    for (size_t b = 0U; b < disk::kSuperblockDigestBytes; ++b) {
        nextHdr.subvolumeTreeRootDigest[b] = lifecycle.subvolumeTreeRootDigest[b];
        nextHdr.extentTreeRootDigest[b]    = lifecycle.extentTreeRootDigest[b];
        nextHdr.casTreeRootDigest[b]       = lifecycle.casTreeRootDigest[b];
    }
    const disk::CommitOutcome res
        = disk::commitCheckpoint(adapter, lifecycle.mountedGeneration, nextHdr, writes, writeCount);
    if (res.status != disk::CommitStatus::Ok) {
        return LifecycleStatus::CheckpointFailed;
    }
    lifecycle.mountedGeneration = nextHdr.generation;
    lifecycle.rootTreeBlock     = nextRoot;
    ++lifecycle.checkpointsCommitted;
    return LifecycleStatus::Ok;
}

/// @brief Commit a final checkpoint on shutdown and transition cleanly to `Stopped`.
/// @satisfies REQ-ID-009-05
/// @param lifecycle Lifecycle state updated atomically on commit success.
/// @param adapter Connected `BlkIpcAdapter` fronting `blk.elf`.
/// @param finalRoot Final subvolume root tree block index persisted before stop.
/// @return `LifecycleStatus::Ok`, `InvalidState`, `DeviceError`, or `CheckpointFailed`.
[[nodiscard]] inline LifecycleStatus shutdownCleanly(
    ServerLifecycle& lifecycle, BlkIpcAdapter& adapter, uint64_t finalRoot) noexcept
{
    if (lifecycle.state != ServerState::Mounted) {
        return LifecycleStatus::InvalidState;
    }
    const LifecycleStatus crc = commitLiveCheckpoint(lifecycle, adapter, finalRoot, nullptr, 0U);
    if (crc != LifecycleStatus::Ok) {
        lifecycle.state = ServerState::Faulted;
        return crc;
    }
    lifecycle.state = ServerState::Stopped;
    return LifecycleStatus::Ok;
}

} // namespace ironduke::ipc
