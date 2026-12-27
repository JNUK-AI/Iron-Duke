#pragma once

#include "ironduke/ipc/IronDukeProtocol.hpp"
#include "ironduke/ipc/SharedBufferCodec.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Dedicated Ring-3 server opcodes, shared-buffer framing, block adapters, SMP dispatch, and lifecycle.
namespace ironduke::ipc {

/// @brief Maximum concurrent `SMP` worker endpoints served by `ironduke.elf`.
inline constexpr size_t kMaxWorkers = 4U;

/// @brief Maximum queued requests buffered across worker endpoints.
inline constexpr size_t kMaxPendingRequests = 16U;

/// @brief Status codes returned by the `SMP` dispatcher and lock ordering guards.
/// @satisfies REQ-ID-009-04
enum class DispatchStatus : uint8_t {
    /// @brief Request completed under valid lock discipline.
    Ok = 0U,
    /// @brief Worker index exceeded `kMaxWorkers` or frame opcode was invalid.
    InvalidArgs = 1U,
    /// @brief Lock acquisition violated strict monotonic rank order.
    LockOrderViolation = 2U,
    /// @brief Mutating commit waited because another exclusive writer held the lock.
    Busy = 3U,
    /// @brief Request required a mounted volume before `MountVolume`.
    NotMounted = 4U,
};

/// @brief Strictly increasing lock ranks preventing `SMP` lock inversion deadlocks.
/// @satisfies REQ-ID-009-04
enum class LockRank : uint8_t {
    /// @brief No lock currently held by this worker.
    None = 0U,
    /// @brief Shared reader lock allowing up to four concurrent verified reads.
    ReadShared = 1U,
    /// @brief Exclusive commit lock serialising copy-on-write state transitions.
    CommitExclusive = 2U,
    /// @brief Highest rank guarding checkpoint superblock flush barriers.
    CheckpointFlush = 3U,
};

/// @brief Per-worker dispatch state tracking lock rank and completed request counters.
/// @satisfies REQ-ID-009-04
struct WorkerSlot {
    /// @brief Highest lock rank currently held by this worker.
    LockRank heldRank { LockRank::None };
    /// @brief True while this worker holds a shared read lock.
    bool holdingRead { false };
    /// @brief True while this worker holds the exclusive commit lock.
    bool holdingCommit { false };
    /// @brief True while this worker holds the checkpoint flush lock.
    bool holdingFlush { false };
    /// @brief Total read requests completed on this worker endpoint.
    uint64_t readsCompleted { 0ULL };
    /// @brief Total mutating commits completed on this worker endpoint.
    uint64_t commitsCompleted { 0ULL };
};

/// @brief Bounded four-worker `SMP` dispatcher enforcing monotonic lock ordering.
/// @satisfies REQ-ID-009-04
struct SmpServerDispatcher {
    /// @brief True once a valid superblock generation is mounted.
    bool volumeMounted { false };
    /// @brief Number of workers currently holding shared read locks (`0..4`).
    size_t activeReaders { 0U };
    /// @brief True when one worker holds the exclusive commit lock.
    bool commitLockHeld { false };
    /// @brief True when one worker holds the checkpoint flush lock.
    bool flushLockHeld { false };
    /// @brief Per-worker lock and statistics slots.
    WorkerSlot workers[kMaxWorkers] { };
    /// @brief Last `IronDukeOp` accepted by the dispatcher.
    IronDukeOp lastOpcode { IronDukeOp::MountVolume };
};

/// @brief Acquire `rank` on `workerIdx` only when strictly greater than its held rank.
/// @satisfies REQ-ID-009-04
/// @param dispatcher Server dispatcher owning lock state.
/// @param workerIdx Worker slot index (`0..3`).
/// @param rank Target lock rank to acquire.
/// @return `DispatchStatus::Ok`, `InvalidArgs`, `LockOrderViolation`, or `Busy`.
// clean-allow: CC-004
[[nodiscard]] constexpr DispatchStatus acquireLockOrdered(
    SmpServerDispatcher& dispatcher, size_t workerIdx, LockRank rank) noexcept
{
    if ((workerIdx >= kMaxWorkers) || (rank == LockRank::None)) {
        return DispatchStatus::InvalidArgs;
    }
    WorkerSlot& w = dispatcher.workers[workerIdx];
    if (static_cast<uint8_t>(rank) <= static_cast<uint8_t>(w.heldRank)) {
        return DispatchStatus::LockOrderViolation;
    }
    if (rank == LockRank::ReadShared) {
        if (dispatcher.commitLockHeld || dispatcher.flushLockHeld) {
            return DispatchStatus::Busy;
        }
        w.holdingRead = true;
        w.heldRank    = LockRank::ReadShared;
        ++dispatcher.activeReaders;
        return DispatchStatus::Ok;
    }
    const size_t otherReaders = dispatcher.activeReaders - (w.holdingRead ? 1U : 0U);
    if (rank == LockRank::CommitExclusive) {
        if (dispatcher.commitLockHeld || dispatcher.flushLockHeld || (otherReaders > 0U)) {
            return DispatchStatus::Busy;
        }
        w.holdingCommit           = true;
        w.heldRank                = LockRank::CommitExclusive;
        dispatcher.commitLockHeld = true;
        return DispatchStatus::Ok;
    }
    const bool otherCommit = dispatcher.commitLockHeld && !w.holdingCommit;
    if (dispatcher.flushLockHeld || otherCommit || (otherReaders > 0U)) {
        return DispatchStatus::Busy;
    }
    w.holdingFlush           = true;
    w.heldRank               = LockRank::CheckpointFlush;
    dispatcher.flushLockHeld = true;
    return DispatchStatus::Ok;
}

/// @brief Release `rank` on `workerIdx` in reverse acquisition order.
/// @satisfies REQ-ID-009-04
/// @param dispatcher Server dispatcher owning lock state.
/// @param workerIdx Worker slot index (`0..3`).
/// @param rank Lock rank to release (must equal `heldRank`).
/// @return `DispatchStatus::Ok`, `InvalidArgs`, or `LockOrderViolation`.
[[nodiscard]] constexpr DispatchStatus releaseLockOrdered(
    SmpServerDispatcher& dispatcher, size_t workerIdx, LockRank rank) noexcept
{
    if ((workerIdx >= kMaxWorkers) || (rank == LockRank::None)) {
        return DispatchStatus::InvalidArgs;
    }
    WorkerSlot& w = dispatcher.workers[workerIdx];
    if (w.heldRank != rank) {
        return DispatchStatus::LockOrderViolation;
    }
    if (rank == LockRank::CheckpointFlush) {
        w.holdingFlush           = false;
        dispatcher.flushLockHeld = false;
        w.heldRank
            = w.holdingCommit ? LockRank::CommitExclusive : (w.holdingRead ? LockRank::ReadShared : LockRank::None);
        return DispatchStatus::Ok;
    }
    if (rank == LockRank::CommitExclusive) {
        w.holdingCommit           = false;
        dispatcher.commitLockHeld = false;
        w.heldRank                = w.holdingRead ? LockRank::ReadShared : LockRank::None;
        return DispatchStatus::Ok;
    }
    w.holdingRead = false;
    w.heldRank    = LockRank::None;
    if (dispatcher.activeReaders > 0U) {
        --dispatcher.activeReaders;
    }
    return DispatchStatus::Ok;
}

/// @brief Dispatch a decoded `IPC` request across one of four `SMP` worker endpoints.
/// @satisfies REQ-ID-009-04
/// @param dispatcher Server dispatcher tracking lock state and mount status.
/// @param workerIdx Worker slot index (`0..3`).
/// @param req Decoded and authenticated `IPC` request.
/// @return `DispatchStatus::Ok`, `InvalidArgs`, `NotMounted`, or `Busy`.
[[nodiscard]] constexpr DispatchStatus dispatchRequest(
    SmpServerDispatcher& dispatcher, size_t workerIdx, const DecodedIpcRequest& req) noexcept
{
    if ((workerIdx >= kMaxWorkers) || !isValidIronDukeOp(static_cast<uint64_t>(req.opcode))) {
        return DispatchStatus::InvalidArgs;
    }
    if (!dispatcher.volumeMounted && opRequiresVolumeMount(req.opcode)) {
        return DispatchStatus::NotMounted;
    }
    const bool mutating      = isMutatingIronDukeOp(req.opcode);
    const LockRank rank      = mutating ? LockRank::CommitExclusive : LockRank::ReadShared;
    const DispatchStatus lrc = acquireLockOrdered(dispatcher, workerIdx, rank);
    if (lrc != DispatchStatus::Ok) {
        return lrc;
    }
    if (req.opcode == IronDukeOp::MountVolume) {
        dispatcher.volumeMounted = true;
    } else if (req.opcode == IronDukeOp::Shutdown) {
        dispatcher.volumeMounted = false;
    } else {
        // Keep mount state unchanged for regular requests.
    }
    dispatcher.lastOpcode = req.opcode;
    if (mutating) {
        ++dispatcher.workers[workerIdx].commitsCompleted;
    } else {
        ++dispatcher.workers[workerIdx].readsCompleted;
    }
    (void)releaseLockOrdered(dispatcher, workerIdx, rank); // clean-allow: MISRA-M23-039
    return DispatchStatus::Ok;
}

} // namespace ironduke::ipc
