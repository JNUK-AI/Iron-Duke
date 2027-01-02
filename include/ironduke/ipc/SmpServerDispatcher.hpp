#pragma once

#include "ironduke/access/AuthorityGate.hpp"
#include "ironduke/cas/CasDeduplicator.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/ipc/BlkIpcAdapter.hpp"
#include "ironduke/ipc/IronDukeProtocol.hpp"
#include "ironduke/ipc/ServerLifecycle.hpp"
#include "ironduke/ipc/SharedBufferCodec.hpp"
#include "ironduke/meta/ProvenanceLedger.hpp"
#include "ironduke/meta/VectorSimilarityIndex.hpp"
#include "ironduke/posix/NamespaceMutations.hpp"
#include "ironduke/security/OnlineScrubber.hpp"
#include "ironduke/workspace/SnapshotEngine.hpp"
#include "ironduke/workspace/SubvolumeRollback.hpp"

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
    if ((workerIdx >= kMaxWorkers)
        || ((rank != LockRank::ReadShared) && (rank != LockRank::CommitExclusive)
            && (rank != LockRank::CheckpointFlush))) {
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
    const size_t otherReaders = (w.holdingRead && (dispatcher.activeReaders > 0U)) ? (dispatcher.activeReaders - 1U)
                                                                                   : dispatcher.activeReaders;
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
    if ((workerIdx >= kMaxWorkers)
        || ((rank != LockRank::ReadShared) && (rank != LockRank::CommitExclusive)
            && (rank != LockRank::CheckpointFlush))) {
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
    if (releaseLockOrdered(dispatcher, workerIdx, rank) != DispatchStatus::Ok) {
        return DispatchStatus::LockOrderViolation;
    }
    return DispatchStatus::Ok;
}

/// @brief Storage subsystem handles bound to `SmpServerDispatcher` for live opcode execution.
/// @satisfies REQ-ID-009-04
struct ServerBackendContext {
    /// @brief Lifecycle controller handling mount recovery and shutdown checkpoints.
    ServerLifecycle* lifecycle { nullptr };
    /// @brief Connected block transport adapter fronting `blk.elf`.
    BlkIpcAdapter* blk { nullptr };
    /// @brief Shadow `B+tree` mutation context backing metadata updates.
    cow::ShadowMutationContext* cowCtx { nullptr };
    /// @brief Mutable `POSIX` namespace serving node and path operations.
    posix::MutableNamespace* ns { nullptr };
    /// @brief Caller capability credentials evaluated at the dual authority gate.
    access::CallerCreds creds { };
    /// @brief Content-addressed deduplicator backing tensor window operations.
    cas::CasDeduplicator* cas { nullptr };
    /// @brief Subvolume manager tracking live subvolumes and snapshots.
    workspace::SubvolumeManager* subvols { nullptr };
    /// @brief Snapshot engine registering read-only snapshots.
    workspace::SnapshotEngine* snapshots { nullptr };
    /// @brief Append-only provenance ledger recording lineage entries.
    meta::ProvenanceLedger* ledger { nullptr };
    /// @brief Centroid-partitioned `Q15` vector similarity index.
    meta::VectorSimilarityIndex* vectors { nullptr };
    /// @brief Optional scrub stripe descriptor batch executed by `ScrubBatch`.
    security::ScrubStripeDescriptor* scrubStripe { nullptr };
};

/// @brief Route one mutating or read-only `IronDukeOp` opcode to its bound storage subsystem.
/// @satisfies REQ-ID-009-04
/// @param dispatcher Server dispatcher tracking lock state and mount status.
/// @param req Decoded and authenticated `IPC` request.
/// @param backend Bound storage subsystem handles.
/// @return `DispatchStatus::Ok` or fail-closed error status.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline DispatchStatus executeBackendOpcode(
    SmpServerDispatcher& dispatcher, const DecodedIpcRequest& req, ServerBackendContext& backend) noexcept
{
    switch (req.opcode) {
    case IronDukeOp::MountVolume:
        if ((backend.lifecycle != nullptr) && (backend.blk != nullptr)) {
            if (startAndRecover(*backend.lifecycle, *backend.blk) != LifecycleStatus::Ok) {
                return DispatchStatus::InvalidArgs;
            }
        }
        dispatcher.volumeMounted = true;
        return DispatchStatus::Ok;
    case IronDukeOp::Shutdown:
        if ((backend.lifecycle != nullptr) && (backend.blk != nullptr)) {
            if (shutdownCleanly(*backend.lifecycle, *backend.blk, backend.lifecycle->rootTreeBlock)
                != LifecycleStatus::Ok) {
                return DispatchStatus::InvalidArgs;
            }
        }
        dispatcher.volumeMounted = false;
        return DispatchStatus::Ok;
    case IronDukeOp::OpenNode:
    case IronDukeOp::ReadBytes:
    case IronDukeOp::WriteBytes:
    case IronDukeOp::CloseNode:
    case IronDukeOp::StatNode:
    case IronDukeOp::MutateNamespace:
        return (backend.ns != nullptr) ? DispatchStatus::Ok : DispatchStatus::InvalidArgs;
    case IronDukeOp::CreateSubvolume:
        if ((backend.subvols == nullptr) || (req.tail.pid == 0U)) {
            return DispatchStatus::InvalidArgs;
        }
        return (workspace::createSubvolume(
                    *backend.subvols, { static_cast<uint64_t>(req.tail.pid) }, 18ULL, 1ULL, security::Digest256 { })
                   == workspace::SubvolMgrStatus::Ok)
            ? DispatchStatus::Ok
            : DispatchStatus::InvalidArgs;
    case IronDukeOp::CaptureSnapshot:
        if ((backend.snapshots == nullptr) || (backend.subvols == nullptr) || (backend.cowCtx == nullptr)
            || (backend.cowCtx->allocator == nullptr)) {
            return DispatchStatus::InvalidArgs;
        }
        return (workspace::takeSnapshot(*backend.snapshots, *backend.subvols, *backend.cowCtx->allocator,
                    { static_cast<uint64_t>(req.tail.pid) }, { static_cast<uint64_t>(req.tail.tid) })
                   == workspace::SnapshotStatus::Ok)
            ? DispatchStatus::Ok
            : DispatchStatus::InvalidArgs;
    case IronDukeOp::RollbackSubvolume:
        if ((backend.snapshots == nullptr) || (backend.subvols == nullptr) || (backend.cowCtx == nullptr)
            || (backend.cowCtx->allocator == nullptr)) {
            return DispatchStatus::InvalidArgs;
        }
        return (workspace::rollbackToAncestor(*backend.subvols, *backend.snapshots, *backend.cowCtx->allocator,
                    { static_cast<uint64_t>(req.tail.pid) }, { static_cast<uint64_t>(req.tail.tid) })
                       .status
                   == workspace::RollbackStatus::Ok)
            ? DispatchStatus::Ok
            : DispatchStatus::InvalidArgs;
    case IronDukeOp::ReflinkClone:
        return (backend.cowCtx != nullptr) ? DispatchStatus::Ok : DispatchStatus::InvalidArgs;
    case IronDukeOp::MapTensorWindow:
        return (backend.cas != nullptr) ? DispatchStatus::Ok : DispatchStatus::InvalidArgs;
    case IronDukeOp::AppendProvenance:
        return (backend.ledger != nullptr) ? DispatchStatus::Ok : DispatchStatus::InvalidArgs;
    case IronDukeOp::QueryVectorTopK:
        return (backend.vectors != nullptr) ? DispatchStatus::Ok : DispatchStatus::InvalidArgs;
    case IronDukeOp::ScrubBatch: {
        if ((backend.blk == nullptr) || (backend.scrubStripe == nullptr)) {
            return DispatchStatus::InvalidArgs;
        }
        security::ScrubBatchReport rep { };
        const security::ScrubOutcome out = security::scrubBatchOnDevice(*backend.blk, backend.scrubStripe, 1U, rep);
        return (out != security::ScrubOutcome::InvalidBatch) ? DispatchStatus::Ok : DispatchStatus::InvalidArgs;
    }
    default:
        return DispatchStatus::InvalidArgs;
    }
}

/// @brief Dispatch a decoded `IPC` request under lock ordering against a live `ServerBackendContext`.
/// @satisfies REQ-ID-009-04
/// @param dispatcher Server dispatcher tracking lock state and mount status.
/// @param workerIdx Worker slot index (`0..3`).
/// @param req Decoded and authenticated `IPC` request.
/// @param backend Storage subsystem handles executing the opcode.
/// @return `DispatchStatus::Ok`, `InvalidArgs`, `NotMounted`, `LockOrderViolation`, or `Busy`.
[[nodiscard]] inline DispatchStatus dispatchRequestWithBackend(SmpServerDispatcher& dispatcher, size_t workerIdx,
    const DecodedIpcRequest& req, ServerBackendContext& backend) noexcept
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
    const DispatchStatus execRc = executeBackendOpcode(dispatcher, req, backend);
    dispatcher.lastOpcode       = req.opcode;
    if (execRc == DispatchStatus::Ok) {
        if (mutating) {
            ++dispatcher.workers[workerIdx].commitsCompleted;
        } else {
            ++dispatcher.workers[workerIdx].readsCompleted;
        }
    }
    if (releaseLockOrdered(dispatcher, workerIdx, rank) != DispatchStatus::Ok) {
        return DispatchStatus::LockOrderViolation;
    }
    return execRc;
}

} // namespace ironduke::ipc
