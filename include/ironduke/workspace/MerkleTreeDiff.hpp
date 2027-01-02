#pragma once

#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Subvolume lifecycles, snapshots, rollback, Merkle diffs, agent sandboxes, commits, and streams.
namespace ironduke::workspace {

/// @brief Maximum path delta records emitted by one deterministic Merkle tree diff.
inline constexpr size_t kMaxTreeDeltas = 64U;

/// @brief Maximum leaf entries buffered from changed subtrees during one diff pass.
inline constexpr size_t kMaxDiffLeaves = 256U;

/// @brief Maximum iterative traversal stack depth replacing recursion over `B+tree` subtrees.
inline constexpr size_t kMaxDiffWorkStack = 128U;

/// @brief Classification of a path change between a base and target subvolume root.
/// @satisfies REQ-ID-007-04
enum class DeltaKind : uint8_t {
    /// @brief Key existed only inside the target subvolume tree.
    Added = 0U,
    /// @brief Key existed in both trees with differing block pointer or `BLAKE3` digest.
    Modified = 1U,
    /// @brief Key existed only inside the base subvolume tree.
    Removed = 2U,
};

/// @brief Status codes returned by Merkle-pruned subvolume tree diffing.
/// @satisfies REQ-ID-007-04
enum class DiffStatus : uint8_t {
    /// @brief Deterministic path deltas computed cleanly.
    Ok = 0U,
    /// @brief Tree roots exceeded maximum depth or overflowed leaf work buffers.
    InvalidTree = 1U,
    /// @brief Node verification failed during changed-subtree traversal.
    CorruptTree = 2U,
    /// @brief Path delta count exceeded `kMaxTreeDeltas`.
    DeltaOverflow = 3U,
};

/// @brief Deterministic record describing one added, modified, or removed leaf key.
/// @satisfies REQ-ID-007-04
struct TreeDeltaRecord {
    /// @brief Ordered `16 B` path or object key.
    cow::BTreeKey pathKey { };
    /// @brief Base child pointer (zeroed for `Added`).
    cow::BTreeChildPtr beforePtr { };
    /// @brief Target child pointer (zeroed for `Removed`).
    cow::BTreeChildPtr afterPtr { };
    /// @brief Delta operation category.
    DeltaKind kind { DeltaKind::Added };
};

/// @brief Outcome descriptor recording emitted deltas, skipped subtrees, and visited nodes.
/// @satisfies REQ-ID-007-04
struct TreeDiffResult {
    /// @brief Number of delta records stored in `deltas`.
    size_t deltaCount { 0U };
    /// @brief Subtrees skipped without reading children due to identical `BLAKE3` digests.
    size_t skippedSubtrees { 0U };
    /// @brief Total `B+tree` nodes read and verified during traversal.
    size_t nodesVisited { 0U };
    /// @brief Fixed-capacity ordered array of path delta records.
    TreeDeltaRecord deltas[kMaxTreeDeltas] { };
    /// @brief Terminal diff status code.
    DiffStatus status { DiffStatus::InvalidTree };
};

/// @brief Fixed-capacity sorted buffer collecting leaves from unpruned subtrees.
/// @satisfies REQ-ID-007-04
struct LeafCollectBuffer {
    /// @brief Number of valid entries populated inside `entries`.
    size_t count { 0U };
    /// @brief Sorted leaf entries ordered by `cow::compareKeys`.
    cow::BTreeNodeEntry entries[kMaxDiffLeaves] { };
};

/// @brief Test whether two `B+tree` child pointers reference the exact same Merkle subtree.
/// @satisfies REQ-ID-007-04
/// @param lhs First child pointer.
/// @param rhs Second child pointer.
/// @return True when block address, generation, and `256`-bit `BLAKE3` digest match identically.
[[nodiscard]] constexpr bool subtreesIdentical(const cow::BTreeChildPtr& lhs, const cow::BTreeChildPtr& rhs) noexcept
{
    return (lhs.blockIdx == rhs.blockIdx) && (lhs.generation == rhs.generation)
        && security::constantTimeDigestEqual(lhs.digest, rhs.digest);
}

/// @brief Insert one leaf entry into `buf` keeping keys sorted ascending without duplicates.
/// @satisfies REQ-ID-007-04
/// @param buf Sorted leaf collection buffer updated in place.
/// @param entry Leaf entry to insert.
/// @return True when inserted or updated within `kMaxDiffLeaves`.
[[nodiscard]] constexpr bool insertSortedLeaf(LeafCollectBuffer& buf, const cow::BTreeNodeEntry& entry) noexcept
{
    size_t pos = 0U;
    while (pos < buf.count) {
        const int32_t cmp = cow::compareKeys(buf.entries[pos].key, entry.key);
        if (cmp == 0) {
            buf.entries[pos] = entry;
            return true;
        }
        if (cmp > 0) {
            break;
        }
        ++pos;
    }
    if (buf.count >= kMaxDiffLeaves) {
        return false;
    }
    for (size_t i = buf.count; i > pos; --i) {
        buf.entries[i] = buf.entries[i - 1U];
    }
    buf.entries[pos] = entry;
    ++buf.count;
    return true;
}

/// @brief Collect all leaf entries inside one subtree iteratively without recursion.
/// @satisfies REQ-ID-007-04
/// @param store Backing block store containing Merkle-verified `B+tree` nodes.
/// @param startPtr Root child pointer of the subtree to expand.
/// @param startLevel Level of the node referenced by `startPtr`.
/// @param outLeaves Sorted buffer receiving collected leaf entries.
/// @param ioNodesVisited Running count of nodes read from `store`.
/// @return `DiffStatus::Ok`, `InvalidTree`, or `CorruptTree`.
[[nodiscard]] constexpr DiffStatus collectSubtreeLeaves(const cow::ShadowBlockStore& store,
    const cow::BTreeChildPtr& startPtr, uint32_t startLevel, LeafCollectBuffer& outLeaves,
    size_t& ioNodesVisited) noexcept
{
    if (startPtr.blockIdx == 0ULL) {
        return DiffStatus::Ok;
    }
    if (startLevel >= static_cast<uint32_t>(cow::kMaxBTreeDepth)) {
        return DiffStatus::InvalidTree;
    }
    cow::BTreeChildPtr stack[kMaxDiffWorkStack] { };
    size_t stackLen = 1U;
    stack[0]        = startPtr;
    while (stackLen > 0U) {
        --stackLen;
        const cow::BTreeChildPtr curPtr = stack[stackLen];
        cow::BTreeNode node { };
        if (cow::readVerifiedTreeNode(store, curPtr, node) != cow::TreeStatus::Ok) {
            return DiffStatus::CorruptTree;
        }
        ++ioNodesVisited;
        const size_t entryCount = static_cast<size_t>(node.header.entryCount);
        if (node.header.level == cow::kBTreeLeafLevel) {
            for (size_t i = 0U; i < entryCount; ++i) {
                if (!insertSortedLeaf(outLeaves, node.entries[i])) {
                    return DiffStatus::InvalidTree;
                }
            }
            continue;
        }
        if ((stackLen + entryCount) > kMaxDiffWorkStack) {
            return DiffStatus::InvalidTree;
        }
        if (entryCount == 0U) {
            return DiffStatus::CorruptTree;
        }
        for (size_t i = 0U; i < entryCount; ++i) {
            stack[stackLen] = node.entries[i].child;
            ++stackLen;
        }
    }
    return DiffStatus::Ok;
}

/// @brief Merge two sorted leaf buffers into deterministic added, modified, and removed deltas.
/// @satisfies REQ-ID-007-04
/// @param baseLeaves Sorted leaves extracted from changed base subtrees.
/// @param targetLeaves Sorted leaves extracted from changed target subtrees.
/// @param outResult Output diff result receiving ordered delta records.
/// @return `DiffStatus::Ok` or `DeltaOverflow`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr DiffStatus mergeCollectedLeaves(
    const LeafCollectBuffer& baseLeaves, const LeafCollectBuffer& targetLeaves, TreeDiffResult& outResult) noexcept
{
    auto pushDelta = [&](DeltaKind kind, const cow::BTreeKey& key, const cow::BTreeChildPtr& before,
                         const cow::BTreeChildPtr& after) constexpr noexcept -> bool {
        if (outResult.deltaCount >= kMaxTreeDeltas) {
            return false;
        }
        const size_t idx                = outResult.deltaCount;
        outResult.deltas[idx].pathKey   = key;
        outResult.deltas[idx].beforePtr = before;
        outResult.deltas[idx].afterPtr  = after;
        outResult.deltas[idx].kind      = kind;
        outResult.deltaCount            = idx + 1U;
        return true;
    };
    size_t bi = 0U;
    size_t ti = 0U;
    while ((bi < baseLeaves.count) || (ti < targetLeaves.count)) {
        const bool haveBase   = bi < baseLeaves.count;
        const bool haveTarget = ti < targetLeaves.count;
        const int32_t cmp     = (haveBase && haveTarget)
            ? cow::compareKeys(baseLeaves.entries[bi].key, targetLeaves.entries[ti].key)
            : (haveBase ? -1 : 1);
        if (cmp == 0) {
            if (!subtreesIdentical(baseLeaves.entries[bi].child, targetLeaves.entries[ti].child)
                && !pushDelta(DeltaKind::Modified, baseLeaves.entries[bi].key, baseLeaves.entries[bi].child,
                    targetLeaves.entries[ti].child)) {
                return DiffStatus::DeltaOverflow;
            }
            ++bi;
            ++ti;
            continue;
        }
        if (cmp < 0) {
            if (!pushDelta(DeltaKind::Removed, baseLeaves.entries[bi].key, baseLeaves.entries[bi].child, { })) {
                return DiffStatus::DeltaOverflow;
            }
            ++bi;
            continue;
        }
        if (!pushDelta(DeltaKind::Added, targetLeaves.entries[ti].key, { }, targetLeaves.entries[ti].child)) {
            return DiffStatus::DeltaOverflow;
        }
        ++ti;
    }
    return DiffStatus::Ok;
}

/// @brief Compute deterministic path deltas while pruning subtrees with identical `BLAKE3` digests.
/// @satisfies REQ-ID-007-04
/// @param store Backing block store containing Merkle-verified `B+tree` nodes.
/// @param baseRoot Base immutable subvolume tree root.
/// @param targetRoot Target immutable or live subvolume tree root.
/// @param outResult Output delta list, skipped subtree count, and visited node count.
/// @return `DiffStatus::Ok` or fail-closed traversal error.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr DiffStatus diffSubvolumeTrees(const cow::ShadowBlockStore& store,
    const cow::ShadowTreeRoot& baseRoot, const cow::ShadowTreeRoot& targetRoot, TreeDiffResult& outResult) noexcept
{
    outResult.deltaCount      = 0U;
    outResult.skippedSubtrees = 0U;
    outResult.nodesVisited    = 0U;
    outResult.status          = DiffStatus::InvalidTree;
    if ((baseRoot.level >= static_cast<uint32_t>(cow::kMaxBTreeDepth))
        || (targetRoot.level >= static_cast<uint32_t>(cow::kMaxBTreeDepth))) {
        outResult.status = DiffStatus::InvalidTree;
        return outResult.status;
    }
    const cow::BTreeChildPtr basePtr { baseRoot.blockIdx, baseRoot.generation, baseRoot.rootDigest };
    const cow::BTreeChildPtr targetPtr { targetRoot.blockIdx, targetRoot.generation, targetRoot.rootDigest };
    if ((baseRoot.blockIdx == 0ULL) && (targetRoot.blockIdx == 0ULL)) {
        outResult.skippedSubtrees = 1U;
        outResult.status          = DiffStatus::Ok;
        return outResult.status;
    }
    if ((baseRoot.blockIdx != 0ULL) && subtreesIdentical(basePtr, targetPtr)) {
        outResult.skippedSubtrees = 1U;
        outResult.status          = DiffStatus::Ok;
        return outResult.status;
    }
    cow::BTreeChildPtr bList[kMaxDiffWorkStack] { };
    cow::BTreeChildPtr tList[kMaxDiffWorkStack] { };
    cow::BTreeChildPtr nextB[kMaxDiffWorkStack] { };
    cow::BTreeChildPtr nextT[kMaxDiffWorkStack] { };
    size_t bCount = 0U;
    size_t tCount = 0U;
    if (baseRoot.blockIdx != 0ULL) {
        bList[bCount] = basePtr;
        ++bCount;
    }
    if (targetRoot.blockIdx != 0ULL) {
        tList[tCount] = targetPtr;
        ++tCount;
    }
    LeafCollectBuffer baseLeaves { };
    LeafCollectBuffer targetLeaves { };
    auto expandFrontier = [&](const cow::BTreeChildPtr* list, size_t count, const bool* matched, uint32_t level,
                              cow::BTreeChildPtr* outNext, size_t& outNextCount) constexpr noexcept -> DiffStatus {
        outNextCount = 0U;
        for (size_t i = 0U; i < count; ++i) {
            if (matched[i]) {
                continue;
            }
            cow::BTreeNode node { };
            if (cow::readVerifiedTreeNode(store, list[i], node) != cow::TreeStatus::Ok) {
                return DiffStatus::CorruptTree;
            }
            ++outResult.nodesVisited;
            if (node.header.level != level) {
                return DiffStatus::InvalidTree;
            }
            const size_t entryCount = static_cast<size_t>(node.header.entryCount);
            if ((outNextCount + entryCount) > kMaxDiffWorkStack) {
                return DiffStatus::InvalidTree;
            }
            for (size_t e = 0U; e < entryCount; ++e) {
                outNext[outNextCount] = node.entries[e].child;
                ++outNextCount;
            }
        }
        return DiffStatus::Ok;
    };
    auto collectFrontierLeaves = [&](const cow::BTreeChildPtr* list, size_t count, const bool* matched,
                                     LeafCollectBuffer& outBuf) constexpr noexcept -> DiffStatus {
        for (size_t i = 0U; i < count; ++i) {
            if (matched[i]) {
                continue;
            }
            cow::BTreeNode node { };
            if (cow::readVerifiedTreeNode(store, list[i], node) != cow::TreeStatus::Ok) {
                return DiffStatus::CorruptTree;
            }
            ++outResult.nodesVisited;
            if (node.header.level != cow::kBTreeLeafLevel) {
                return DiffStatus::InvalidTree;
            }
            const size_t entryCount = static_cast<size_t>(node.header.entryCount);
            for (size_t e = 0U; e < entryCount; ++e) {
                if (!insertSortedLeaf(outBuf, node.entries[e])) {
                    return DiffStatus::InvalidTree;
                }
            }
        }
        return DiffStatus::Ok;
    };
    uint32_t curLevel = (baseRoot.level > targetRoot.level) ? baseRoot.level : targetRoot.level;
    while (true) {
        const bool bActive = (baseRoot.blockIdx != 0ULL) && (curLevel <= baseRoot.level);
        const bool tActive = (targetRoot.blockIdx != 0ULL) && (curLevel <= targetRoot.level);
        bool bMatched[kMaxDiffWorkStack] { };
        bool tMatched[kMaxDiffWorkStack] { };
        for (size_t bi = 0U; bActive && tActive && (bi < bCount); ++bi) {
            for (size_t ti = 0U; ti < tCount; ++ti) {
                if (tMatched[ti] || !subtreesIdentical(bList[bi], tList[ti])) {
                    continue;
                }
                bMatched[bi] = true;
                tMatched[ti] = true;
                ++outResult.skippedSubtrees;
                break;
            }
        }
        if (curLevel == cow::kBTreeLeafLevel) {
            if (bActive) {
                const DiffStatus bRc = collectFrontierLeaves(bList, bCount, bMatched, baseLeaves);
                if (bRc != DiffStatus::Ok) {
                    outResult.status = bRc;
                    return bRc;
                }
            }
            if (tActive) {
                const DiffStatus tRc = collectFrontierLeaves(tList, tCount, tMatched, targetLeaves);
                if (tRc != DiffStatus::Ok) {
                    outResult.status = tRc;
                    return tRc;
                }
            }
            break;
        }
        if (bActive) {
            size_t nextBCount    = 0U;
            const DiffStatus bRc = expandFrontier(bList, bCount, bMatched, curLevel, nextB, nextBCount);
            if (bRc != DiffStatus::Ok) {
                outResult.status = bRc;
                return bRc;
            }
            for (size_t i = 0U; i < nextBCount; ++i) {
                bList[i] = nextB[i];
            }
            bCount = nextBCount;
        }
        if (tActive) {
            size_t nextTCount    = 0U;
            const DiffStatus tRc = expandFrontier(tList, tCount, tMatched, curLevel, nextT, nextTCount);
            if (tRc != DiffStatus::Ok) {
                outResult.status = tRc;
                return tRc;
            }
            for (size_t i = 0U; i < nextTCount; ++i) {
                tList[i] = nextT[i];
            }
            tCount = nextTCount;
        }
        --curLevel;
    }
    outResult.status = mergeCollectedLeaves(baseLeaves, targetLeaves, outResult);
    return outResult.status;
}

} // namespace ironduke::workspace
