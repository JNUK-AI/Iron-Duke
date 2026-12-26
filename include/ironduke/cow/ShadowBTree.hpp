#pragma once

#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/ExtentAllocator.hpp"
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

/// @brief Bounded in-memory backing store mapping logical block indices to `4096 B` nodes.
/// @satisfies REQ-ID-003-02
struct ShadowBlockStore {
    /// @brief Stored `4096 B` wire node buffers.
    disk::BlockBuffer blocks[kMaxShadowStoreBlocks] { };
    /// @brief Occupancy flags per storage slot.
    bool occupied[kMaxShadowStoreBlocks] { };
    /// @brief Logical block indices bound to each occupied slot.
    uint64_t blockIndices[kMaxShadowStoreBlocks] { };
    /// @brief Count of occupied slots currently held.
    size_t count { 0U };
};

/// @brief Mutation context pairing backing store, allocator, and generation guards.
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

/// @brief Read, decode, and Merkle-verify one `B+tree` node from `store`.
/// @satisfies REQ-ID-003-02
/// @param store Backing block store holding wire nodes.
/// @param ptr Parent-stored pointer carrying block address, generation, and digest.
/// @param outNode Destination decoded node populated on success.
/// @return `TreeStatus::Ok` or `CorruptNode` on missing or tampered nodes.
[[nodiscard]] constexpr TreeStatus readVerifiedTreeNode(
    const ShadowBlockStore& store, const BTreeChildPtr& ptr, BTreeNode& outNode) noexcept
{
    for (size_t i = 0U; i < kMaxShadowStoreBlocks; ++i) {
        if (store.occupied[i] && (store.blockIndices[i] == ptr.blockIdx)) {
            if (!decodeNode(store.blocks[i], outNode)) {
                return TreeStatus::CorruptNode;
            }
            const bool digestOk = security::constantTimeDigestEqual(outNode.nodeDigest, ptr.digest);
            const bool metaOk
                = (outNode.header.nodeBlockIdx == ptr.blockIdx) && (outNode.header.generation == ptr.generation);
            if (!digestOk || !metaOk) {
                return TreeStatus::CorruptNode;
            }
            return TreeStatus::Ok;
        }
    }
    return TreeStatus::CorruptNode;
}

/// @brief Allocate a fresh shadow block and persist an encoded node without overwriting prior blocks.
/// @satisfies REQ-ID-003-02
/// @param ctx Mutation context enforcing strict shadow generation separation.
/// @param node Node to stamp with generation and freshly allocated block address.
/// @param outPtr Output parent pointer referencing the persisted shadow node.
/// @return `TreeStatus::Ok`, `InvalidArgs`, `OverwriteRejected`, or `OutOfSpace`.
// clean-allow: CC-004
[[nodiscard]] constexpr TreeStatus writeShadowTreeNode(
    ShadowMutationContext& ctx, BTreeNode& node, BTreeChildPtr& outPtr) noexcept
{
    if ((ctx.store == nullptr) || (ctx.allocator == nullptr)) {
        return TreeStatus::InvalidArgs;
    }
    if (ctx.nextGeneration <= ctx.committedGeneration) {
        return TreeStatus::OverwriteRejected;
    }
    if (ctx.store->count >= kMaxShadowStoreBlocks) {
        return TreeStatus::OutOfSpace;
    }
    ExtentRange range { };
    if (allocateExtent(*ctx.allocator, 1ULL, range) != AllocStatus::Ok) {
        return TreeStatus::OutOfSpace;
    }
    size_t slot = kMaxShadowStoreBlocks;
    for (size_t i = 0U; i < kMaxShadowStoreBlocks; ++i) {
        if (ctx.store->occupied[i] && (ctx.store->blockIndices[i] == range.startBlock)) {
            return TreeStatus::OverwriteRejected;
        }
        if (!ctx.store->occupied[i] && (slot == kMaxShadowStoreBlocks)) {
            slot = i;
        }
    }
    if (slot == kMaxShadowStoreBlocks) {
        return TreeStatus::OutOfSpace;
    }
    node.header.generation   = ctx.nextGeneration;
    node.header.nodeBlockIdx = range.startBlock;
    security::Digest256 digest { };
    if (!encodeNode(node, ctx.store->blocks[slot], &digest)) {
        return TreeStatus::InvalidArgs;
    }
    ctx.store->occupied[slot]     = true;
    ctx.store->blockIndices[slot] = range.startBlock;
    ++ctx.store->count;
    outPtr.blockIdx   = range.startBlock;
    outPtr.generation = ctx.nextGeneration;
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outPtr.digest.bytes[b] = digest.bytes[b];
    }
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
    for (size_t depth = 0U; depth < kMaxBTreeDepth; ++depth) {
        BTreeNode node { };
        const TreeStatus rc = readVerifiedTreeNode(store, curPtr, node);
        if (rc != TreeStatus::Ok) {
            return rc;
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
        outRoot.subvolumeId = priorRoot.subvolumeId;
        outRoot.blockIdx    = ptr.blockIdx;
        outRoot.generation  = ptr.generation;
        outRoot.level       = kBTreeLeafLevel;
        outRoot.rootDigest  = ptr.digest;
        return TreeStatus::Ok;
    }
    BTreeNode path[kMaxBTreeDepth] { };
    size_t childSlots[kMaxBTreeDepth] { };
    size_t depth = 0U;
    BTreeChildPtr curPtr { priorRoot.blockIdx, priorRoot.generation, priorRoot.rootDigest };
    while (depth < kMaxBTreeDepth) {
        const TreeStatus rc = readVerifiedTreeNode(*ctx.store, curPtr, path[depth]);
        if (rc != TreeStatus::Ok) {
            return rc;
        }
        const size_t slot = findChildSlot(path[depth], entry.key, nullptr);
        childSlots[depth] = slot;
        if (path[depth].header.level == kBTreeLeafLevel) {
            break;
        }
        curPtr = path[depth].entries[slot].child;
        ++depth;
    }
    if (depth >= kMaxBTreeDepth) {
        return TreeStatus::DepthExceeded;
    }
    bool hasCarry = true;
    BTreeNodeEntry carryEntry { entry };
    bool replaceSlot = false;
    BTreeChildPtr updatedChild { };
    bool hasSplit = false;
    BTreeNodeEntry splitEntry { };
    for (size_t step = depth + 1U; step > 0U; --step) {
        const size_t idx = step - 1U;
        BTreeNode& cur   = path[idx];
        const size_t pos = childSlots[idx];
        if (cur.header.level > kBTreeLeafLevel) {
            cur.entries[pos].child = updatedChild;
            if (compareKeys(entry.key, cur.entries[0].key) < 0) {
                cur.entries[0].key = entry.key;
            }
            if (!hasSplit) {
                const TreeStatus wrc = writeShadowTreeNode(ctx, cur, updatedChild);
                if (wrc != TreeStatus::Ok) {
                    return wrc;
                }
                continue;
            }
            carryEntry  = splitEntry;
            hasCarry    = true;
            replaceSlot = false;
        } else {
            bool exact = false;
            (void)findChildSlot(cur, entry.key, &exact);
            replaceSlot = exact;
        }
        if (replaceSlot) {
            cur.entries[pos]     = carryEntry;
            const TreeStatus wrc = writeShadowTreeNode(ctx, cur, updatedChild);
            if (wrc != TreeStatus::Ok) {
                return wrc;
            }
            hasSplit = false;
            hasCarry = false;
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
                return wrc;
            }
            hasSplit = false;
            hasCarry = false;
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
                return rrc;
            }
            const TreeStatus lrc = writeShadowTreeNode(ctx, cur, updatedChild);
            if (lrc != TreeStatus::Ok) {
                return lrc;
            }
            splitEntry.key   = rightNode.entries[0].key;
            splitEntry.child = rightPtr;
            hasSplit         = true;
            hasCarry         = true;
        }
    }
    if (hasSplit && hasCarry) {
        const uint32_t newLevel = path[0].header.level + 1U;
        if (newLevel >= static_cast<uint32_t>(kMaxBTreeDepth)) {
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
            return rc;
        }
        outRoot.subvolumeId = priorRoot.subvolumeId;
        outRoot.blockIdx    = rootPtr.blockIdx;
        outRoot.generation  = rootPtr.generation;
        outRoot.level       = newLevel;
        outRoot.rootDigest  = rootPtr.digest;
        return TreeStatus::Ok;
    }
    outRoot.subvolumeId = priorRoot.subvolumeId;
    outRoot.blockIdx    = updatedChild.blockIdx;
    outRoot.generation  = updatedChild.generation;
    outRoot.level       = path[0].header.level;
    outRoot.rootDigest  = updatedChild.digest;
    return TreeStatus::Ok;
}

/// @brief Remove `key` using shadow copies while preserving `priorRoot` untouched.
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
    while (depth < kMaxBTreeDepth) {
        const TreeStatus rc = readVerifiedTreeNode(*ctx.store, curPtr, path[depth]);
        if (rc != TreeStatus::Ok) {
            return rc;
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
        curPtr = path[depth].entries[slot].child;
        ++depth;
    }
    if (depth >= kMaxBTreeDepth) {
        return TreeStatus::DepthExceeded;
    }
    BTreeNode& leaf        = path[depth];
    const size_t lPos      = childSlots[depth];
    const size_t lCnt      = static_cast<size_t>(leaf.header.entryCount);
    leaf.header.entryCount = static_cast<uint32_t>(lCnt - 1U);
    for (size_t k = lPos; (k + 1U) < lCnt; ++k) {
        leaf.entries[k] = leaf.entries[k + 1U];
    }
    if ((depth == 0U) && (leaf.header.entryCount == 0U)) {
        outRoot.subvolumeId = priorRoot.subvolumeId;
        outRoot.blockIdx    = 0ULL;
        outRoot.generation  = ctx.nextGeneration;
        outRoot.level       = kBTreeLeafLevel;
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            outRoot.rootDigest.bytes[b] = 0U;
        }
        return TreeStatus::Ok;
    }
    BTreeChildPtr updatedChild { };
    BTreeKey promotedKey { };
    bool childEmpty = (leaf.header.entryCount == 0U);
    if (!childEmpty) {
        promotedKey         = leaf.entries[0].key;
        const TreeStatus rc = writeShadowTreeNode(ctx, leaf, updatedChild);
        if (rc != TreeStatus::Ok) {
            return rc;
        }
    }
    for (size_t step = depth; step > 0U; --step) {
        const size_t idx = step - 1U;
        BTreeNode& cur   = path[idx];
        const size_t pos = childSlots[idx];
        if (childEmpty) {
            const size_t cCnt     = static_cast<size_t>(cur.header.entryCount);
            cur.header.entryCount = static_cast<uint32_t>(cCnt - 1U);
            for (size_t k = pos; (k + 1U) < cCnt; ++k) {
                cur.entries[k] = cur.entries[k + 1U];
            }
            if (cur.header.entryCount == 0U) {
                continue;
            }
            childEmpty  = false;
            promotedKey = cur.entries[0].key;
        } else {
            cur.entries[pos].key   = promotedKey;
            cur.entries[pos].child = updatedChild;
            promotedKey            = cur.entries[0].key;
        }
        const TreeStatus rc = writeShadowTreeNode(ctx, cur, updatedChild);
        if (rc != TreeStatus::Ok) {
            return rc;
        }
    }
    outRoot.subvolumeId = priorRoot.subvolumeId;
    outRoot.blockIdx    = updatedChild.blockIdx;
    outRoot.generation  = updatedChild.generation;
    outRoot.level       = path[0].header.level;
    outRoot.rootDigest  = updatedChild.digest;
    return TreeStatus::Ok;
}

} // namespace ironduke::cow
