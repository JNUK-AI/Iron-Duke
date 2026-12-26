#pragma once

#include "ironduke/cow/ExtentAllocator.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Shadow-paged copy-on-write B+tree engine, extent allocator, batches, cache, and subvolume roots.
namespace ironduke::cow {

/// @brief Maximum staged allocations or retirements tracked inside one batch.
inline constexpr size_t kMaxBatchStagedOps = 64U;

/// @brief Lifecycle states for one multi-block copy-on-write transaction batch.
/// @satisfies REQ-ID-003-04
enum class BatchState : uint8_t {
    /// @brief Batch is idle before activation.
    Idle = 0U,
    /// @brief Batch accepts staged allocations and retirements.
    Active = 1U,
    /// @brief Batch committed its staged root and queued retirements.
    Committed = 2U,
    /// @brief Batch aborted and reclaimed all staged shadow allocations.
    Aborted = 3U,
};

/// @brief Status codes emitted by transaction batch lifecycle calls.
/// @satisfies REQ-ID-003-04
enum class BatchStatus : uint8_t {
    /// @brief Operation succeeded.
    Ok = 0U,
    /// @brief Batch state disallowed the requested operation.
    InvalidState = 1U,
    /// @brief Caller supplied invalid generation or extent arguments.
    InvalidArgs = 2U,
    /// @brief Batch staged operation table reached `kMaxBatchStagedOps`.
    BatchFull = 3U,
    /// @brief Allocator ran out of space and triggered automatic abort.
    OutOfSpace = 4U,
    /// @brief Allocator tracking table filled and triggered automatic abort.
    TableFull = 5U,
    /// @brief Staged retirement target was missing from the allocator.
    NotFound = 6U,
};

/// @brief Record of one staged shadow extent allocation owned by an active batch.
/// @satisfies REQ-ID-003-04
struct StagedAlloc {
    /// @brief Allocated shadow extent range.
    ExtentRange range { };
    /// @brief True while this slot remains owned and un-reclaimed.
    bool valid { false };
};

/// @brief Rollback-safe container staging shadow allocations and deferred retirements.
/// @satisfies REQ-ID-003-04
struct TransactionBatch {
    /// @brief Current batch lifecycle state.
    BatchState state { BatchState::Idle };
    /// @brief Target generation assigned when the batch commits.
    uint64_t targetGeneration { 0ULL };
    /// @brief Last committed root block preserved on abort.
    uint64_t priorRootBlock { 0ULL };
    /// @brief Candidate shadow root block published on commit.
    uint64_t stagedRootBlock { 0ULL };
    /// @brief Count of staged shadow allocations recorded.
    size_t allocCount { 0U };
    /// @brief Count of staged old-extent retirements recorded.
    size_t retireCount { 0U };
    /// @brief Fixed table of staged shadow allocations.
    StagedAlloc stagedAllocs[kMaxBatchStagedOps] { };
    /// @brief Fixed table of extents queued for quarantine upon commit.
    ExtentRange stagedRetires[kMaxBatchStagedOps] { };
};

/// @brief Begin an active transaction batch targeting `priorGeneration + 1`.
/// @satisfies REQ-ID-003-04
/// @param batch Output batch descriptor reset to `Active`.
/// @param priorGeneration Previously committed generation number.
/// @param priorRootBlock Previously committed root block preserved across abort.
/// @return `BatchStatus::Ok` or `InvalidArgs` on generation overflow.
[[nodiscard]] constexpr BatchStatus beginBatch(
    TransactionBatch& batch, uint64_t priorGeneration, uint64_t priorRootBlock) noexcept
{
    if (priorGeneration == UINT64_MAX) {
        return BatchStatus::InvalidArgs;
    }
    batch.state            = BatchState::Active;
    batch.targetGeneration = priorGeneration + 1ULL;
    batch.priorRootBlock   = priorRootBlock;
    batch.stagedRootBlock  = priorRootBlock;
    batch.allocCount       = 0U;
    batch.retireCount      = 0U;
    for (size_t i = 0U; i < kMaxBatchStagedOps; ++i) {
        batch.stagedAllocs[i].range.startBlock = 0ULL;
        batch.stagedAllocs[i].range.blockCount = 0ULL;
        batch.stagedAllocs[i].valid            = false;
        batch.stagedRetires[i].startBlock      = 0ULL;
        batch.stagedRetires[i].blockCount      = 0ULL;
    }
    return BatchStatus::Ok;
}

/// @brief Abort an active batch and reclaim every staged shadow allocation with zero leaks.
/// @satisfies REQ-ID-003-04
/// @param batch Active batch to roll back.
/// @param alloc Extent allocator reclaiming unreferenced staged blocks.
/// @return `BatchStatus::Ok` or `InvalidState` when batch is not active.
[[nodiscard]] constexpr BatchStatus abortBatch(TransactionBatch& batch, ExtentAllocator& alloc) noexcept
{
    if (batch.state != BatchState::Active) {
        return BatchStatus::InvalidState;
    }
    for (size_t i = 0U; i < batch.allocCount; ++i) {
        if (!batch.stagedAllocs[i].valid) {
            continue;
        }
        const ExtentRange r = batch.stagedAllocs[i].range;
        for (size_t j = 0U; j < alloc.entryCount; ++j) {
            const bool match = (alloc.entries[j].range.startBlock == r.startBlock)
                && (alloc.entries[j].range.blockCount == r.blockCount);
            if (!match || !alloc.entries[j].active) {
                continue;
            }
            if (alloc.entries[j].refCount > 1ULL) {
                alloc.entries[j].refCount = alloc.entries[j].refCount - 1ULL;
            } else {
                const uint64_t endBlk = alloc.entries[j].range.startBlock + alloc.entries[j].range.blockCount;
                if (endBlk == alloc.nextFreeBlock) {
                    alloc.nextFreeBlock = alloc.entries[j].range.startBlock;
                    --alloc.entryCount;
                    alloc.entries[j]                = alloc.entries[alloc.entryCount];
                    alloc.entries[alloc.entryCount] = ExtentRefEntry { };
                } else {
                    alloc.entries[j].active           = false;
                    alloc.entries[j].quarantined      = false;
                    alloc.entries[j].refCount         = 0ULL;
                    alloc.entries[j].retireGeneration = 0ULL;
                }
            }
            break;
        }
        batch.stagedAllocs[i].valid = false;
    }
    batch.allocCount      = 0U;
    batch.retireCount     = 0U;
    batch.stagedRootBlock = batch.priorRootBlock;
    batch.state           = BatchState::Aborted;
    return BatchStatus::Ok;
}

/// @brief Allocate a shadow extent inside an active batch and auto-abort on exhaustion.
/// @satisfies REQ-ID-003-04
/// @param batch Active transaction batch owning the allocation.
/// @param alloc Backing extent allocator.
/// @param blockCount Number of contiguous `4096 B` blocks requested.
/// @param outRange Output descriptor receiving the allocated range.
/// @return `BatchStatus::Ok`, `BatchFull`, `OutOfSpace`, `TableFull`, or `InvalidArgs`.
[[nodiscard]] constexpr BatchStatus allocateStaged(
    TransactionBatch& batch, ExtentAllocator& alloc, uint64_t blockCount, ExtentRange& outRange) noexcept
{
    if (batch.state != BatchState::Active) {
        return BatchStatus::InvalidState;
    }
    if (blockCount == 0ULL) {
        return BatchStatus::InvalidArgs;
    }
    if (batch.allocCount >= kMaxBatchStagedOps) {
        (void)abortBatch(batch, alloc); // clean-allow: MISRA-M23-039
        return BatchStatus::BatchFull;
    }
    const AllocStatus rc = allocateExtent(alloc, blockCount, outRange);
    if (rc == AllocStatus::OutOfSpace) {
        (void)abortBatch(batch, alloc); // clean-allow: MISRA-M23-039
        return BatchStatus::OutOfSpace;
    }
    if (rc == AllocStatus::TableFull) {
        (void)abortBatch(batch, alloc); // clean-allow: MISRA-M23-039
        return BatchStatus::TableFull;
    }
    if (rc != AllocStatus::Ok) {
        (void)abortBatch(batch, alloc); // clean-allow: MISRA-M23-039
        return BatchStatus::InvalidArgs;
    }
    batch.stagedAllocs[batch.allocCount].range = outRange;
    batch.stagedAllocs[batch.allocCount].valid = true;
    ++batch.allocCount;
    return BatchStatus::Ok;
}

/// @brief Queue a committed extent for quarantine when the active batch commits.
/// @satisfies REQ-ID-003-04
/// @param batch Active transaction batch.
/// @param range Previously committed extent range to retire on commit.
/// @return `BatchStatus::Ok`, `InvalidState`, `InvalidArgs`, or `BatchFull`.
[[nodiscard]] constexpr BatchStatus stageRetire(TransactionBatch& batch, const ExtentRange& range) noexcept
{
    if (batch.state != BatchState::Active) {
        return BatchStatus::InvalidState;
    }
    if (range.blockCount == 0ULL) {
        return BatchStatus::InvalidArgs;
    }
    if (batch.retireCount >= kMaxBatchStagedOps) {
        return BatchStatus::BatchFull;
    }
    batch.stagedRetires[batch.retireCount] = range;
    ++batch.retireCount;
    return BatchStatus::Ok;
}

/// @brief Commit an active batch by quarantining retired extents and publishing its root.
/// @satisfies REQ-ID-003-04
/// @param batch Active batch ready to commit.
/// @param alloc Extent allocator quarantining retired extents until checkpoint flush.
/// @param outCommittedRoot Output block index receiving the new root pointer.
/// @return `BatchStatus::Ok`, `InvalidState`, or `NotFound`.
// clean-allow: CC-004
[[nodiscard]] constexpr BatchStatus commitBatch(
    TransactionBatch& batch, ExtentAllocator& alloc, uint64_t& outCommittedRoot) noexcept
{
    if (batch.state != BatchState::Active) {
        return BatchStatus::InvalidState;
    }
    if ((batch.retireCount > 0U) && (batch.targetGeneration <= alloc.committedGeneration)) {
        return BatchStatus::InvalidArgs;
    }
    for (size_t i = 0U; i < batch.retireCount; ++i) {
        const ExtentRange r = batch.stagedRetires[i];
        size_t foundIdx     = alloc.entryCount;
        for (size_t j = 0U; j < alloc.entryCount; ++j) {
            if ((alloc.entries[j].range.startBlock == r.startBlock)
                && (alloc.entries[j].range.blockCount == r.blockCount) && alloc.entries[j].active
                && !alloc.entries[j].quarantined) {
                foundIdx = j;
                break;
            }
        }
        if (foundIdx == alloc.entryCount) {
            return BatchStatus::NotFound;
        }
        uint64_t occurrences = 0ULL;
        for (size_t k = 0U; k < batch.retireCount; ++k) {
            if ((batch.stagedRetires[k].startBlock == r.startBlock)
                && (batch.stagedRetires[k].blockCount == r.blockCount)) {
                ++occurrences;
            }
        }
        if (occurrences > alloc.entries[foundIdx].refCount) {
            return BatchStatus::NotFound;
        }
    }
    for (size_t i = 0U; i < batch.retireCount; ++i) {
        static_cast<void>(
            releaseExtent(alloc, batch.stagedRetires[i], batch.targetGeneration)); // clean-allow: MISRA-M23-039
    }
    for (size_t i = 0U; i < batch.allocCount; ++i) {
        batch.stagedAllocs[i].valid = false;
    }
    batch.state      = BatchState::Committed;
    outCommittedRoot = batch.stagedRootBlock;
    return BatchStatus::Ok;
}

} // namespace ironduke::cow
