#pragma once

#include "ironduke/cow/ArcBlockCache.hpp"
#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/TransactionBatch.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Shadow-paged copy-on-write B+tree engine, extent allocator, batches, cache, and subvolume roots.
namespace ironduke::cow {

/// @brief Maximum depth permitted for any shadow `B+tree` root (`8` levels).
inline constexpr size_t kMaxBTreeDepth = kMaxBTreeNodeLevels;

/// @brief Maximum `4096 B` blocks stored inside one fixed shadow backing pool.
inline constexpr size_t kMaxShadowStoreBlocks = 128U;

/// @brief Status codes returned by shadow `B+tree` lookup, insertion, and removal.
/// @satisfies REQ-ID-003-02
enum class TreeStatus : uint8_t {
    /// @brief Operation completed cleanly.
    Ok = 0U,
    /// @brief Caller provided null context or invalid parameters.
    InvalidArgs = 1U,
    /// @brief Requested key did not exist in the tree.
    NotFound = 2U,
    /// @brief Mutation would exceed `kMaxBTreeDepth` (`8`) levels.
    DepthExceeded = 3U,
    /// @brief Allocator or shadow store lacked capacity for a new node.
    OutOfSpace = 4U,
    /// @brief Wire decode, block identity, or `BLAKE3` digest check failed.
    CorruptNode = 5U,
    /// @brief New node attempted to overwrite a committed generation block.
    OverwriteRejected = 6U,
};

/// @brief Immutable root descriptor referencing one generation of a shadow `B+tree`.
/// @satisfies REQ-ID-003-02
struct ShadowTreeRoot {
    /// @brief Owning subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Root `4096 B` block index (`0` denotes an empty tree).
    uint64_t blockIdx { 0ULL };
    /// @brief Commit generation associated with this root.
    uint64_t generation { 0ULL };
    /// @brief Level of the root node (`0..7`).
    uint32_t level { kBTreeLeafLevel };
    /// @brief Expected `256`-bit `BLAKE3` digest of the root wire block.
    security::Digest256 rootDigest { };
};

/// @brief Backing store mapping logical block indices via cache, device callbacks, or RAM table.
/// @satisfies REQ-ID-003-02
struct ShadowBlockStore {
    /// @brief Callback type reading one `4096 B` wire block from backing storage.
    using ReadBlockFn = bool (*)(void*, uint64_t, disk::BlockBuffer&) noexcept;
    /// @brief Callback type writing one `4096 B` wire block to backing storage.
    using WriteBlockFn = bool (*)(void*, uint64_t, const disk::BlockBuffer&) noexcept;
    /// @brief Stored `4096 B` wire node buffers for standalone RAM mode.
    disk::BlockBuffer blocks[kMaxShadowStoreBlocks] { };
    /// @brief Occupancy flags per storage slot.
    bool occupied[kMaxShadowStoreBlocks] { };
    /// @brief Logical block indices bound to each occupied slot.
    uint64_t blockIndices[kMaxShadowStoreBlocks] { };
    /// @brief Count of occupied slots currently held.
    size_t count { 0U };
    /// @brief Optional opaque device context forwarded to read and write callbacks.
    void* deviceCtx { nullptr };
    /// @brief Optional block-device read callback bypassing the `128`-block RAM limit.
    ReadBlockFn deviceRead { nullptr };
    /// @brief Optional block-device write callback bypassing the `128`-block RAM limit.
    WriteBlockFn deviceWrite { nullptr };
    /// @brief Optional adaptive `ARC` block cache accelerating node reads and dirty pins.
    ArcBlockCache<kMaxCacheBlocks>* cache { nullptr };
};

/// @brief Mutation context pairing backing store, allocator, batching, and generation guards.
/// @satisfies REQ-ID-003-02
struct ShadowMutationContext {
    /// @brief Backing store holding committed and newly shadowed nodes.
    ShadowBlockStore* store { nullptr };
    /// @brief Extent allocator issuing fresh non-overlapping block indices.
    ExtentAllocator* allocator { nullptr };
    /// @brief Highest committed generation whose blocks remain immutable.
    uint64_t committedGeneration { 0ULL };
    /// @brief Target shadow generation assigned to every newly written node.
    uint64_t nextGeneration { 1ULL };
    /// @brief Optional transaction batch staging shadow allocations and node retirements.
    TransactionBatch* batch { nullptr };
    /// @brief When true without a batch, retire replaced nodes via `releaseExtent`.
    bool retireReplacedNodes { false };
};

/// @brief Locate the entry slot matching or immediately preceding `key`.
/// @satisfies REQ-ID-003-02
/// @param node Decoded `B+tree` node to search.
/// @param key Target `16 B` lookup key.
/// @param outExact Optional flag set true when `node.entries[slot].key == key`.
/// @return Slot index in `[0, entryCount)` or `0` for an empty node.
[[nodiscard]] constexpr size_t findChildSlot(
    const BTreeNode& node, const BTreeKey& key, bool* outExact = nullptr) noexcept
{
    if (outExact != nullptr) {
        *outExact = false;
    }
    const size_t count = static_cast<size_t>(node.header.entryCount);
    if (count == 0U) {
        return 0U;
    }
    size_t chosen = 0U;
    for (size_t i = 0U; i < count; ++i) {
        const int32_t cmp = compareKeys(node.entries[i].key, key);
        if (cmp == 0) {
            if (outExact != nullptr) {
                *outExact = true;
            }
            return i;
        }
        if (cmp < 0) {
            chosen = i;
        }
    }
    return chosen;
}

/// @brief Read, decode, and Merkle-verify one `B+tree` node from cache, device, or RAM store.
/// @satisfies REQ-ID-003-02
/// @param store Backing block store holding wire nodes.
/// @param ptr Parent-stored pointer carrying block address, generation, and digest.
/// @param outNode Destination decoded node populated on success.
/// @return `TreeStatus::Ok` or `CorruptNode` on missing or tampered nodes.
// clean-allow: CC-004
[[nodiscard]] constexpr TreeStatus readVerifiedTreeNode(
    const ShadowBlockStore& store, const BTreeChildPtr& ptr, BTreeNode& outNode) noexcept
{
    disk::BlockBuffer raw { };
    bool haveRaw    = false;
    bool fromCache  = false;
    bool fromDevice = false;
    if (store.cache != nullptr) {
        haveRaw   = (getCachedBlock(*store.cache, ptr.blockIdx, raw) == CacheStatus::Hit);
        fromCache = haveRaw;
    }
    if (!haveRaw && (store.deviceRead != nullptr) && !store.deviceRead(store.deviceCtx, ptr.blockIdx, raw)) {
        return TreeStatus::CorruptNode;
    }
    if (!haveRaw && (store.deviceRead != nullptr)) {
        haveRaw    = true;
        fromDevice = true;
    }
    if (!haveRaw) {
        for (size_t i = 0U; i < kMaxShadowStoreBlocks; ++i) {
            if (store.occupied[i] && (store.blockIndices[i] == ptr.blockIdx)) {
                raw     = store.blocks[i];
                haveRaw = true;
                break;
            }
        }
    }
    bool valid = haveRaw && decodeNode(raw, outNode)
        && security::constantTimeDigestEqual(outNode.nodeDigest, ptr.digest)
        && (outNode.header.nodeBlockIdx == ptr.blockIdx) && (outNode.header.generation == ptr.generation);
    if (!valid && fromCache && (store.deviceRead != nullptr)) {
        if (!store.deviceRead(store.deviceCtx, ptr.blockIdx, raw)) {
            return TreeStatus::CorruptNode;
        }
        fromDevice = true;
        valid      = decodeNode(raw, outNode) && security::constantTimeDigestEqual(outNode.nodeDigest, ptr.digest)
            && (outNode.header.nodeBlockIdx == ptr.blockIdx) && (outNode.header.generation == ptr.generation);
    }
    if (!valid) {
        return TreeStatus::CorruptNode;
    }
    if (fromDevice && (store.cache != nullptr)) {
        const CacheStatus cacheRc = putCleanBlock(*store.cache, ptr.blockIdx, ptr.generation, raw);
        if ((cacheRc != CacheStatus::Ok) && (cacheRc != CacheStatus::AllPinnedFull)) {
            return TreeStatus::CorruptNode;
        }
    }
    return TreeStatus::Ok;
}

/// @brief Release one uncommitted shadow block from RAM occupancy and `ARC` dirty pins.
/// @satisfies REQ-ID-003-08
/// @param store Owning `ShadowBlockStore` instance.
/// @param blockIdx Logical block index aborted before checkpoint commit.
constexpr void releaseAbortedShadowBlockImpl(ShadowBlockStore& store, uint64_t blockIdx) noexcept
{
    if ((store.cache != nullptr) && invalidateUncommittedBlock(*store.cache, blockIdx)
        && (store.deviceWrite != nullptr)) {
        return;
    }
    if (store.deviceWrite != nullptr) {
        return;
    }
    for (size_t s = 0U; s < kMaxShadowStoreBlocks; ++s) {
        if (store.occupied[s] && (store.blockIndices[s] == blockIdx)) {
            store.occupied[s]     = false;
            store.blockIndices[s] = 0ULL;
            store.count -= (store.count > 0U) ? 1U : 0U;
            break;
        }
    }
}

/// @brief Callback adapter releasing one uncommitted shadow block from RAM and `ARC` cache.
/// @satisfies REQ-ID-003-08
/// @param storeVoid Opaque pointer to the owning `ShadowBlockStore`.
/// @param blockIdx Logical block index aborted before checkpoint commit.
constexpr void releaseAbortedShadowBlock(void* storeVoid, uint64_t blockIdx) noexcept
{
    if (storeVoid != nullptr) {
        releaseAbortedShadowBlockImpl(*static_cast<ShadowBlockStore*>(storeVoid), blockIdx);
    }
}

/// @brief Roll back newly allocated unbatched shadow blocks on mutation error.
/// @satisfies REQ-ID-003-08
/// @param ctx Shadow mutation context owning store and allocator.
/// @param newBlocks Array of newly allocated block indices.
/// @param newCount Number of valid entries in `newBlocks`.
constexpr void rollbackShadowBlocks(
    const ShadowMutationContext& ctx, const uint64_t* newBlocks, size_t newCount) noexcept
{
    if (ctx.batch != nullptr) {
        return;
    }
    for (size_t r = newCount; r > 0U; --r) {
        const uint64_t blk = newBlocks[r - 1U];
        releaseAbortedShadowBlock(ctx.store, blk);
        if (reclaimUncommittedExtent(*ctx.allocator, { blk, 1ULL }) != AllocStatus::Ok) {
            break;
        }
    }
}

/// @brief Retire or stage-retire old shadow blocks replaced by a mutation.
/// @satisfies REQ-ID-003-08
/// @param ctx Shadow mutation context owning batch or allocator.
/// @param oldBlocks Array of replaced block indices.
/// @param oldCount Number of valid entries in `oldBlocks`.
/// @return True when every retirement succeeded or retirement is disabled.
[[nodiscard]] constexpr bool retireShadowBlocks(
    const ShadowMutationContext& ctx, const uint64_t* oldBlocks, size_t oldCount) noexcept
{
    if ((ctx.batch != nullptr)
        && ((ctx.batch->retireCount > kMaxBatchStagedOps)
            || (oldCount > (kMaxBatchStagedOps - ctx.batch->retireCount)))) {
        return false;
    }
    for (size_t r = 0U; r < oldCount; ++r) {
        const ExtentRange ext { oldBlocks[r], 1ULL };
        if ((ctx.batch != nullptr) && (stageRetire(*ctx.batch, ext) != BatchStatus::Ok)) {
            return false;
        }
        if ((ctx.batch == nullptr) && ctx.retireReplacedNodes
            && (releaseExtent(*ctx.allocator, ext, ctx.nextGeneration) != AllocStatus::Ok)) {
            return false;
        }
    }
    return true;
}

/// @brief Allocate a fresh shadow block and persist an encoded node without overwriting prior blocks.
/// @satisfies REQ-ID-003-02
/// @param ctx Mutation context enforcing strict shadow generation separation.
/// @param node Node to stamp with generation and freshly allocated block address.
/// @param outPtr Output parent pointer referencing the persisted shadow node.
/// @return `TreeStatus::Ok`, `InvalidArgs`, `OverwriteRejected`, or `OutOfSpace`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr TreeStatus writeShadowTreeNode(
    ShadowMutationContext& ctx, BTreeNode& node, BTreeChildPtr& outPtr) noexcept
{
    if ((ctx.store == nullptr) || (ctx.allocator == nullptr)) {
        return TreeStatus::InvalidArgs;
    }
    if (ctx.nextGeneration <= ctx.committedGeneration) {
        return TreeStatus::OverwriteRejected;
    }
    if ((ctx.store->deviceWrite == nullptr) && (ctx.store->count >= kMaxShadowStoreBlocks)) {
        return TreeStatus::OutOfSpace;
    }
    ExtentRange range { };
    const bool allocOk = (ctx.batch != nullptr)
        ? (allocateStaged(*ctx.batch, *ctx.allocator, 1ULL, range) == BatchStatus::Ok)
        : (allocateExtent(*ctx.allocator, 1ULL, range) == AllocStatus::Ok);
    if (!allocOk) {
        return TreeStatus::OutOfSpace;
    }
    if (ctx.batch != nullptr) {
        ctx.batch->abortBlockCtx = ctx.store;
        ctx.batch->abortBlockFn  = &releaseAbortedShadowBlock;
    }
    node.header.generation   = ctx.nextGeneration;
    node.header.nodeBlockIdx = range.startBlock;
    security::Digest256 digest { };
    if (ctx.store->deviceWrite != nullptr) {
        disk::BlockBuffer wire { };
        security::Digest256* const digestPtr = &digest;
        bool ok                              = encodeNode(node, wire, digestPtr);
        if (!ok) {
            if ((ctx.batch == nullptr) && (reclaimUncommittedExtent(*ctx.allocator, range) != AllocStatus::Ok)) {
                return TreeStatus::OutOfSpace;
            }
            return TreeStatus::InvalidArgs;
        }
        ok = ctx.store->deviceWrite(ctx.store->deviceCtx, range.startBlock, wire);
        if (ok && (ctx.store->cache != nullptr)) {
            ok = (pinDirty(*ctx.store->cache, range.startBlock, ctx.nextGeneration, wire) == CacheStatus::Ok);
        }
        if (!ok) {
            if ((ctx.batch == nullptr) && (reclaimUncommittedExtent(*ctx.allocator, range) != AllocStatus::Ok)) {
                return TreeStatus::OutOfSpace;
            }
            return TreeStatus::OutOfSpace;
        }
    } else {
        size_t slot = kMaxShadowStoreBlocks;
        for (size_t i = 0U; i < kMaxShadowStoreBlocks; ++i) {
            if (ctx.store->occupied[i] && (ctx.store->blockIndices[i] == range.startBlock)) {
                if ((ctx.batch == nullptr) && (reclaimUncommittedExtent(*ctx.allocator, range) != AllocStatus::Ok)) {
                    return TreeStatus::OutOfSpace;
                }
                return TreeStatus::OverwriteRejected;
            }
            if (!ctx.store->occupied[i] && (slot == kMaxShadowStoreBlocks)) {
                slot = i;
            }
        }
        if ((slot == kMaxShadowStoreBlocks) || !encodeNode(node, ctx.store->blocks[slot], &digest)) {
            if ((ctx.batch == nullptr) && (reclaimUncommittedExtent(*ctx.allocator, range) != AllocStatus::Ok)) {
                return TreeStatus::OutOfSpace;
            }
            return TreeStatus::OutOfSpace;
        }
        ctx.store->occupied[slot]     = true;
        ctx.store->blockIndices[slot] = range.startBlock;
        ++ctx.store->count;
    }
    outPtr.blockIdx   = range.startBlock;
    outPtr.generation = ctx.nextGeneration;
    outPtr.digest     = digest;
    return TreeStatus::Ok;
}

/// @brief Iteratively search a Merkle-verified shadow `B+tree` for `key`.
/// @satisfies REQ-ID-003-02
/// @param store Backing store holding tree nodes.
/// @param root Immutable root descriptor starting the search.
/// @param key Target `16 B` lookup key.
/// @param outValue Output child pointer populated on exact match.
/// @return `TreeStatus::Ok`, `NotFound`, `DepthExceeded`, or `CorruptNode`.
[[nodiscard]] constexpr TreeStatus lookup(
    const ShadowBlockStore& store, const ShadowTreeRoot& root, const BTreeKey& key, BTreeChildPtr& outValue) noexcept
{
    if (root.blockIdx == 0ULL) {
        return TreeStatus::NotFound;
    }
    if (root.level >= static_cast<uint32_t>(kMaxBTreeDepth)) {
        return TreeStatus::DepthExceeded;
    }
    BTreeChildPtr curPtr { root.blockIdx, root.generation, root.rootDigest };
    for (size_t depth = 0U; depth <= static_cast<size_t>(root.level); ++depth) {
        BTreeNode node { };
        const TreeStatus rc = readVerifiedTreeNode(store, curPtr, node);
        if ((rc != TreeStatus::Ok) || (node.header.level != (root.level - static_cast<uint32_t>(depth)))) {
            return (rc != TreeStatus::Ok) ? rc : TreeStatus::CorruptNode;
        }
        bool exact        = false;
        const size_t slot = findChildSlot(node, key, &exact);
        if (node.header.level == kBTreeLeafLevel) {
            if (!exact) {
                return TreeStatus::NotFound;
            }
            outValue = node.entries[slot].child;
            return TreeStatus::Ok;
        }
        if (node.header.entryCount == 0U) {
            return TreeStatus::CorruptNode;
        }
        curPtr = node.entries[slot].child;
    }
    return TreeStatus::DepthExceeded;
}

/// @brief Insert or update `entry` via shadow-copy splits while leaving `priorRoot` intact.
/// @satisfies REQ-ID-003-02
/// @param ctx Mutation context enforcing strict shadow allocation.
/// @param priorRoot Existing committed root descriptor (`blockIdx == 0` when empty).
/// @param entry Sorted key and value pointer to insert or replace.
/// @param outRoot Output root descriptor referencing the new shadow generation.
/// @return `TreeStatus::Ok` or fail-closed error leaving `priorRoot` valid.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline TreeStatus insertShadow(ShadowMutationContext& ctx, const ShadowTreeRoot& priorRoot,
    const BTreeNodeEntry& entry, ShadowTreeRoot& outRoot) noexcept
{
    if ((ctx.store == nullptr) || (ctx.allocator == nullptr)) {
        return TreeStatus::InvalidArgs;
    }
    if (ctx.nextGeneration <= ctx.committedGeneration) {
        return TreeStatus::OverwriteRejected;
    }
    if (priorRoot.level >= static_cast<uint32_t>(kMaxBTreeDepth)) {
        return TreeStatus::DepthExceeded;
    }
    if (priorRoot.blockIdx == 0ULL) {
        BTreeNode leaf { };
        leaf.header.subvolumeId = priorRoot.subvolumeId;
        leaf.header.level       = kBTreeLeafLevel;
        leaf.header.entryCount  = 1U;
        leaf.entries[0]         = entry;
        BTreeChildPtr ptr { };
        const TreeStatus rc = writeShadowTreeNode(ctx, leaf, ptr);
        if (rc != TreeStatus::Ok) {
            return rc;
        }
        outRoot = { priorRoot.subvolumeId, ptr.blockIdx, ptr.generation, kBTreeLeafLevel, ptr.digest };
        return TreeStatus::Ok;
    }
    BTreeNode path[kMaxBTreeDepth] { };
    size_t childSlots[kMaxBTreeDepth] { };
    size_t depth = 0U;
    BTreeChildPtr curPtr { priorRoot.blockIdx, priorRoot.generation, priorRoot.rootDigest };
    while (depth <= static_cast<size_t>(priorRoot.level)) {
        const TreeStatus rc = readVerifiedTreeNode(*ctx.store, curPtr, path[depth]);
        if ((rc != TreeStatus::Ok) || (path[depth].header.level != (priorRoot.level - static_cast<uint32_t>(depth)))) {
            return (rc != TreeStatus::Ok) ? rc : TreeStatus::CorruptNode;
        }
        const size_t slot = findChildSlot(path[depth], entry.key, nullptr);
        childSlots[depth] = slot;
        if (path[depth].header.level == kBTreeLeafLevel) {
            break;
        }
        if (path[depth].header.entryCount == 0U) {
            return TreeStatus::CorruptNode;
        }
        curPtr = path[depth].entries[slot].child;
        ++depth;
    }
    if (depth >= kMaxBTreeDepth) {
        return TreeStatus::DepthExceeded;
    }
    uint64_t newBlocks[kMaxBTreeDepth * 2U + 2U] { };
    size_t newCount = 0U;
    uint64_t oldBlocks[kMaxBTreeDepth + 1U] { };
    size_t oldCount  = 0U;
    auto rollbackNew = [&]() noexcept { rollbackShadowBlocks(ctx, newBlocks, newCount); };
    auto retireOld   = [&]() noexcept -> bool { return retireShadowBlocks(ctx, oldBlocks, oldCount); };
    bool hasCarry    = true;
    BTreeNodeEntry carryEntry { entry };
    bool replaceSlot = false;
    BTreeChildPtr updatedChild { };
    bool hasSplit = false;
    BTreeNodeEntry splitEntry { };
    for (size_t step = depth + 1U; step > 0U; --step) {
        const size_t idx      = step - 1U;
        BTreeNode& cur        = path[idx];
        const size_t pos      = childSlots[idx];
        oldBlocks[oldCount++] = cur.header.nodeBlockIdx;
        if (cur.header.level > kBTreeLeafLevel) {
            cur.entries[pos].child = updatedChild;
            if (compareKeys(entry.key, cur.entries[0].key) < 0) {
                cur.entries[0].key = entry.key;
            }
            if (!hasSplit) {
                const TreeStatus wrc = writeShadowTreeNode(ctx, cur, updatedChild);
                if (wrc != TreeStatus::Ok) {
                    rollbackNew();
                    return wrc;
                }
                newBlocks[newCount++] = updatedChild.blockIdx;
                continue;
            }
            carryEntry  = splitEntry;
            hasCarry    = true;
            replaceSlot = false;
        } else {
            bool exact            = false;
            const size_t matchPos = findChildSlot(cur, entry.key, &exact);
            replaceSlot           = exact && (matchPos < kMaxBTreeEntries);
        }
        if (replaceSlot) {
            cur.entries[pos]     = carryEntry;
            const TreeStatus wrc = writeShadowTreeNode(ctx, cur, updatedChild);
            if (wrc != TreeStatus::Ok) {
                rollbackNew();
                return wrc;
            }
            newBlocks[newCount++] = updatedChild.blockIdx;
            hasSplit              = false;
            hasCarry              = false;
            continue;
        }
        BTreeNodeEntry merged[kMaxBTreeEntries + 1U] { };
        const size_t origCount = static_cast<size_t>(cur.header.entryCount);
        size_t ins             = 0U;
        while ((ins < origCount) && (compareKeys(cur.entries[ins].key, carryEntry.key) < 0)) {
            merged[ins] = cur.entries[ins];
            ++ins;
        }
        merged[ins] = carryEntry;
        for (size_t k = ins; k < origCount; ++k) {
            merged[k + 1U] = cur.entries[k];
        }
        const size_t total = origCount + 1U;
        if (total <= kMaxBTreeEntries) {
            cur.header.entryCount = static_cast<uint32_t>(total);
            for (size_t k = 0U; k < total; ++k) {
                cur.entries[k] = merged[k];
            }
            const TreeStatus wrc = writeShadowTreeNode(ctx, cur, updatedChild);
            if (wrc != TreeStatus::Ok) {
                rollbackNew();
                return wrc;
            }
            newBlocks[newCount++] = updatedChild.blockIdx;
            hasSplit              = false;
            hasCarry              = false;
        } else {
            const size_t leftCount  = total / 2U;
            const size_t rightCount = total - leftCount;
            cur.header.entryCount   = static_cast<uint32_t>(leftCount);
            for (size_t k = 0U; k < leftCount; ++k) {
                cur.entries[k] = merged[k];
            }
            BTreeNode rightNode { };
            rightNode.header.subvolumeId = priorRoot.subvolumeId;
            rightNode.header.level       = cur.header.level;
            rightNode.header.entryCount  = static_cast<uint32_t>(rightCount);
            for (size_t k = 0U; k < rightCount; ++k) {
                rightNode.entries[k] = merged[leftCount + k];
            }
            BTreeChildPtr rightPtr { };
            const TreeStatus rrc = writeShadowTreeNode(ctx, rightNode, rightPtr);
            if (rrc != TreeStatus::Ok) {
                rollbackNew();
                return rrc;
            }
            newBlocks[newCount++] = rightPtr.blockIdx;
            const TreeStatus lrc  = writeShadowTreeNode(ctx, cur, updatedChild);
            if (lrc != TreeStatus::Ok) {
                rollbackNew();
                return lrc;
            }
            newBlocks[newCount++] = updatedChild.blockIdx;
            splitEntry.key        = rightNode.entries[0].key;
            splitEntry.child      = rightPtr;
            hasSplit              = true;
            hasCarry              = true;
        }
    }
    if (hasSplit && hasCarry) {
        const uint32_t newLevel = path[0].header.level + 1U;
        if (newLevel >= static_cast<uint32_t>(kMaxBTreeDepth)) {
            rollbackNew();
            return TreeStatus::DepthExceeded;
        }
        BTreeNode newRoot { };
        newRoot.header.subvolumeId = priorRoot.subvolumeId;
        newRoot.header.level       = newLevel;
        newRoot.header.entryCount  = 2U;
        newRoot.entries[0].key     = path[0].entries[0].key;
        newRoot.entries[0].child   = updatedChild;
        newRoot.entries[1]         = splitEntry;
        BTreeChildPtr rootPtr { };
        const TreeStatus rc = writeShadowTreeNode(ctx, newRoot, rootPtr);
        if (rc != TreeStatus::Ok) {
            rollbackNew();
            return rc;
        }
        newBlocks[newCount++] = rootPtr.blockIdx;
        if (!retireOld()) {
            rollbackNew();
            return TreeStatus::OutOfSpace;
        }
        outRoot = { priorRoot.subvolumeId, rootPtr.blockIdx, rootPtr.generation, newLevel, rootPtr.digest };
        return TreeStatus::Ok;
    }
    if (!retireOld()) {
        rollbackNew();
        return TreeStatus::OutOfSpace;
    }
    outRoot = { priorRoot.subvolumeId, updatedChild.blockIdx, updatedChild.generation, path[0].header.level,
        updatedChild.digest };
    return TreeStatus::Ok;
}

/// @brief Remove `key` with sibling borrow/merge, root collapse, and node retirement.
/// @satisfies REQ-ID-003-02
/// @param ctx Mutation context enforcing strict shadow generation separation.
/// @param priorRoot Existing root descriptor before removal.
/// @param key Target `16 B` key to remove.
/// @param outRoot Output root descriptor referencing the post-removal tree.
/// @return `TreeStatus::Ok`, `NotFound`, `OverwriteRejected`, `CorruptNode`, or `OutOfSpace`.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline TreeStatus removeShadow(
    ShadowMutationContext& ctx, const ShadowTreeRoot& priorRoot, const BTreeKey& key, ShadowTreeRoot& outRoot) noexcept
{
    if ((ctx.store == nullptr) || (ctx.allocator == nullptr)) {
        return TreeStatus::InvalidArgs;
    }
    if (ctx.nextGeneration <= ctx.committedGeneration) {
        return TreeStatus::OverwriteRejected;
    }
    if (priorRoot.blockIdx == 0ULL) {
        return TreeStatus::NotFound;
    }
    if (priorRoot.level >= static_cast<uint32_t>(kMaxBTreeDepth)) {
        return TreeStatus::DepthExceeded;
    }
    BTreeNode path[kMaxBTreeDepth] { };
    size_t childSlots[kMaxBTreeDepth] { };
    size_t depth = 0U;
    BTreeChildPtr curPtr { priorRoot.blockIdx, priorRoot.generation, priorRoot.rootDigest };
    while (depth <= static_cast<size_t>(priorRoot.level)) {
        const TreeStatus rc = readVerifiedTreeNode(*ctx.store, curPtr, path[depth]);
        if ((rc != TreeStatus::Ok) || (path[depth].header.level != (priorRoot.level - static_cast<uint32_t>(depth)))) {
            return (rc != TreeStatus::Ok) ? rc : TreeStatus::CorruptNode;
        }
        bool exact        = false;
        const size_t slot = findChildSlot(path[depth], key, &exact);
        childSlots[depth] = slot;
        if (path[depth].header.level == kBTreeLeafLevel) {
            if (!exact) {
                return TreeStatus::NotFound;
            }
            break;
        }
        if (path[depth].header.entryCount == 0U) {
            return TreeStatus::CorruptNode;
        }
        curPtr = path[depth].entries[slot].child;
        ++depth;
    }
    if (depth >= kMaxBTreeDepth) {
        return TreeStatus::DepthExceeded;
    }
    uint64_t newBlocks[kMaxBTreeDepth * 2U + 2U] { };
    size_t newCount = 0U;
    uint64_t oldBlocks[kMaxBTreeDepth * 2U + 2U] { };
    size_t oldCount           = 0U;
    auto rollbackNew          = [&]() noexcept { rollbackShadowBlocks(ctx, newBlocks, newCount); };
    auto retireOld            = [&]() noexcept -> bool { return retireShadowBlocks(ctx, oldBlocks, oldCount); };
    BTreeNode pending         = path[depth];
    const size_t lPos         = childSlots[depth];
    const size_t lCnt         = static_cast<size_t>(pending.header.entryCount);
    pending.header.entryCount = static_cast<uint32_t>(lCnt - 1U);
    for (size_t k = lPos; (k + 1U) < lCnt; ++k) {
        pending.entries[k] = pending.entries[k + 1U];
    }
    const size_t kMinEntries = kMaxBTreeEntries / 2U;
    for (size_t step = depth; step > 0U; --step) {
        BTreeNode parent    = path[step - 1U];
        const size_t pos    = childSlots[step - 1U];
        oldBlocks[oldCount] = pending.header.nodeBlockIdx;
        ++oldCount;
        const size_t pCnt = static_cast<size_t>(parent.header.entryCount);
        const size_t cCnt = static_cast<size_t>(pending.header.entryCount);
        if (cCnt == 0U) {
            parent.header.entryCount = static_cast<uint32_t>(pCnt - 1U);
            for (size_t k = pos; (k + 1U) < pCnt; ++k) {
                parent.entries[k] = parent.entries[k + 1U];
            }
            pending = parent;
            continue;
        }
        if ((cCnt < kMinEntries) && (pCnt >= 2U)) {
            const bool sibOnRight = (pos + 1U) < pCnt;
            const size_t sibPos   = sibOnRight ? (pos + 1U) : (pos - 1U);
            BTreeNode sib { };
            const TreeStatus sRead = readVerifiedTreeNode(*ctx.store, parent.entries[sibPos].child, sib);
            if (sRead != TreeStatus::Ok) {
                rollbackNew();
                return sRead;
            }
            oldBlocks[oldCount] = sib.header.nodeBlockIdx;
            ++oldCount;
            const size_t sCnt = static_cast<size_t>(sib.header.entryCount);
            if ((cCnt + sCnt) <= kMaxBTreeEntries) {
                BTreeNode combined { };
                combined.header.subvolumeId = priorRoot.subvolumeId;
                combined.header.level       = pending.header.level;
                combined.header.entryCount  = static_cast<uint32_t>(cCnt + sCnt);
                const BTreeNode& leftNode   = sibOnRight ? pending : sib;
                const BTreeNode& rightNode  = sibOnRight ? sib : pending;
                const size_t leftLen        = static_cast<size_t>(leftNode.header.entryCount);
                const size_t rightLen       = static_cast<size_t>(rightNode.header.entryCount);
                for (size_t k = 0U; k < leftLen; ++k) {
                    combined.entries[k] = leftNode.entries[k];
                }
                for (size_t k = 0U; k < rightLen; ++k) {
                    combined.entries[leftLen + k] = rightNode.entries[k];
                }
                BTreeChildPtr combinedPtr { };
                const TreeStatus mrc = writeShadowTreeNode(ctx, combined, combinedPtr);
                if (mrc != TreeStatus::Ok) {
                    rollbackNew();
                    return mrc;
                }
                newBlocks[newCount++]    = combinedPtr.blockIdx;
                const size_t keepPos     = sibOnRight ? pos : sibPos;
                const size_t dropPos     = sibOnRight ? sibPos : pos;
                parent.entries[keepPos]  = BTreeNodeEntry { combined.entries[0].key, combinedPtr };
                parent.header.entryCount = static_cast<uint32_t>(pCnt - 1U);
                for (size_t k = dropPos; (k + 1U) < pCnt; ++k) {
                    parent.entries[k] = parent.entries[k + 1U];
                }
                pending = parent;
                continue;
            }
            if (sibOnRight) {
                pending.entries[cCnt]     = sib.entries[0];
                pending.header.entryCount = static_cast<uint32_t>(cCnt + 1U);
                sib.header.entryCount     = static_cast<uint32_t>(sCnt - 1U);
                for (size_t k = 0U; (k + 1U) < sCnt; ++k) {
                    sib.entries[k] = sib.entries[k + 1U];
                }
            } else {
                for (size_t k = cCnt; k > 0U; --k) {
                    pending.entries[k] = pending.entries[k - 1U];
                }
                pending.entries[0]        = sib.entries[sCnt - 1U];
                pending.header.entryCount = static_cast<uint32_t>(cCnt + 1U);
                sib.header.entryCount     = static_cast<uint32_t>(sCnt - 1U);
            }
            BTreeChildPtr childPtr { };
            const TreeStatus crc = writeShadowTreeNode(ctx, pending, childPtr);
            if (crc != TreeStatus::Ok) {
                rollbackNew();
                return crc;
            }
            newBlocks[newCount++] = childPtr.blockIdx;
            BTreeChildPtr sibPtr { };
            const TreeStatus src = writeShadowTreeNode(ctx, sib, sibPtr);
            if (src != TreeStatus::Ok) {
                rollbackNew();
                return src;
            }
            newBlocks[newCount++]  = sibPtr.blockIdx;
            parent.entries[pos]    = BTreeNodeEntry { pending.entries[0].key, childPtr };
            parent.entries[sibPos] = BTreeNodeEntry { sib.entries[0].key, sibPtr };
            pending                = parent;
            continue;
        }
        BTreeChildPtr childPtr { };
        const TreeStatus crc = writeShadowTreeNode(ctx, pending, childPtr);
        if (crc != TreeStatus::Ok) {
            rollbackNew();
            return crc;
        }
        newBlocks[newCount++] = childPtr.blockIdx;
        parent.entries[pos]   = BTreeNodeEntry { pending.entries[0].key, childPtr };
        pending               = parent;
    }
    oldBlocks[oldCount++] = pending.header.nodeBlockIdx;
    if (pending.header.entryCount == 0U) {
        if (!retireOld()) {
            rollbackNew();
            return TreeStatus::OutOfSpace;
        }
        outRoot = { priorRoot.subvolumeId, 0ULL, ctx.nextGeneration, kBTreeLeafLevel, security::Digest256 { } };
        return TreeStatus::Ok;
    }
    if ((pending.header.level > kBTreeLeafLevel) && (pending.header.entryCount == 1U)) {
        if (!retireOld()) {
            rollbackNew();
            return TreeStatus::OutOfSpace;
        }
        const BTreeChildPtr& ch = pending.entries[0].child;
        outRoot = { priorRoot.subvolumeId, ch.blockIdx, ch.generation, pending.header.level - 1U, ch.digest };
        return TreeStatus::Ok;
    }
    BTreeChildPtr rootPtr { };
    const TreeStatus rc = writeShadowTreeNode(ctx, pending, rootPtr);
    if (rc != TreeStatus::Ok) {
        rollbackNew();
        return rc;
    }
    newBlocks[newCount++] = rootPtr.blockIdx;
    if (!retireOld()) {
        rollbackNew();
        return TreeStatus::OutOfSpace;
    }
    outRoot = { priorRoot.subvolumeId, rootPtr.blockIdx, rootPtr.generation, pending.header.level, rootPtr.digest };
    return TreeStatus::Ok;
}

} // namespace ironduke::cow
