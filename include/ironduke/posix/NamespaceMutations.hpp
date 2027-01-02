#pragma once

#include "ironduke/posix/DirectoryBTree.hpp"
#include "ironduke/posix/InodeRecord.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief POSIX.1-2024 inodes, B+tree directories, sparse files, streams, paths, portals, and reflinks.
namespace ironduke::posix {

/// @brief Maximum live inodes and directory tables tracked in one mutable namespace.
inline constexpr size_t kMaxMutableNodes = 64U;

/// @brief Status codes emitted by atomic namespace link, unlink, rename, and reclaim calls.
/// @satisfies REQ-ID-004-06
enum class MutationStatus : uint8_t {
    /// @brief Atomic namespace transition completed cleanly.
    Ok = 0U,
    /// @brief Caller supplied invalid name, inode, or node kind arguments.
    InvalidArgs = 1U,
    /// @brief Target inode or directory entry did not exist.
    NotFound = 2U,
    /// @brief Destination directory entry already existed.
    AlreadyExists = 3U,
    /// @brief Parent or directory target was not a directory node.
    NotDirectory = 4U,
    /// @brief Target directory still contained active child entries.
    NotEmpty = 5U,
    /// @brief Rename attempted to move a directory into itself or a descendant.
    CycleDetected = 6U,
    /// @brief Namespace table reached `kMaxMutableNodes`.
    TableFull = 7U,
    /// @brief Descriptor remained open while caller requested immediate reclaim.
    StillOpen = 8U,
};

/// @brief Live inode record paired with parent link, open descriptor count, and orphan flag.
/// @satisfies REQ-ID-004-06
struct LiveInodeSlot {
    /// @brief Backing `POSIX` inode metadata.
    InodeRecord inode { };
    /// @brief Parent directory inode for acyclic rename validation.
    InodeId parentDir { };
    /// @brief Count of currently open file descriptors referencing this inode.
    uint32_t openDescriptors { 0U };
    /// @brief True once `linkCount == 0` while `openDescriptors > 0`.
    bool orphanPending { false };
    /// @brief True while this slot holds an active or orphan-pending inode.
    bool active { false };
};

/// @brief Bounded in-memory mutable namespace enforcing acyclic renames and deferred reclaim.
/// @satisfies REQ-ID-004-06
struct MutableNamespace {
    /// @brief Owning subvolume identifier.
    uint64_t subvolumeId { 1ULL };
    /// @brief Monotonic allocator issuing unique inode identifiers.
    uint64_t nextInodeNumber { 2ULL };
    /// @brief Fixed array of live and orphan-pending inodes.
    LiveInodeSlot inodes[kMaxMutableNodes] { };
    /// @brief Parallel directory index table matched by `dirInode`.
    DirectoryBTree dirs[kMaxMutableNodes] { };
};

/// @brief Locate the active inode slot index matching `id`, or `kMaxMutableNodes`.
/// @satisfies REQ-ID-004-06
/// @param ns Mutable namespace to inspect.
/// @param id Target inode identifier.
/// @return Matching slot index or `kMaxMutableNodes`.
[[nodiscard]] constexpr size_t findInodeSlot(const MutableNamespace& ns, InodeId id) noexcept
{
    for (size_t i = 0U; i < kMaxMutableNodes; ++i) {
        if (ns.inodes[i].active && (ns.inodes[i].inode.id.value == id.value)) {
            return i;
        }
    }
    return kMaxMutableNodes;
}

/// @brief Return true when `ancestor` equals `candidate` or lies on its parent chain.
/// @satisfies REQ-ID-004-06
/// @param ns Mutable namespace containing directory parent links.
/// @param ancestor Proposed ancestor directory inode.
/// @param candidate Target directory inode tested for descent.
/// @return True when moving `ancestor` under `candidate` creates a cycle.
[[nodiscard]] constexpr bool isDirectoryAncestor(
    const MutableNamespace& ns, InodeId ancestor, InodeId candidate) noexcept
{
    InodeId cur = candidate;
    for (size_t step = 0U; step < kMaxMutableNodes; ++step) {
        if (cur.value == ancestor.value) {
            return true;
        }
        const size_t slot = findInodeSlot(ns, cur);
        if (slot == kMaxMutableNodes) {
            return false;
        }
        const InodeId parent = ns.inodes[slot].parentDir;
        if ((parent.value == 0ULL) || (parent.value == cur.value)) {
            return false;
        }
        cur = parent;
    }
    return true;
}

/// @brief Create a regular, directory, symlink, or `FIFO` node inside `parentDir`.
/// @satisfies REQ-ID-004-06
/// @param ns Mutable namespace updated atomically.
/// @param parentDir Existing parent directory inode.
/// @param name Valid child entry name.
/// @param nameLen Length of `name` (`1..255`).
/// @param kind Node kind to allocate.
/// @param outCreated Output inode identifier assigned to the new node.
/// @return `MutationStatus::Ok` or fail-closed error status.
// clean-allow: CC-001, CC-002, CC-004
[[nodiscard]] constexpr MutationStatus createNode(MutableNamespace& ns, InodeId parentDir, const char* name,
    size_t nameLen, PosixNodeKind kind, InodeId& outCreated) noexcept
{
    const uint8_t kindVal = static_cast<uint8_t>(kind);
    if ((kindVal < 1U) || (kindVal > 5U)) {
        return MutationStatus::InvalidArgs;
    }
    const size_t pSlot = findInodeSlot(ns, parentDir);
    if (pSlot == kMaxMutableNodes) {
        return MutationStatus::NotFound;
    }
    if (ns.inodes[pSlot].inode.kind != PosixNodeKind::Directory) {
        return MutationStatus::NotDirectory;
    }
    if (ns.inodes[pSlot].orphanPending || (ns.nextInodeNumber == UINT64_MAX)) {
        return MutationStatus::NotFound;
    }
    size_t freeSlot = kMaxMutableNodes;
    for (size_t i = 0U; i < kMaxMutableNodes; ++i) {
        if (!ns.inodes[i].active) {
            freeSlot = i;
            break;
        }
    }
    if (freeSlot == kMaxMutableNodes) {
        return MutationStatus::TableFull;
    }
    const InodeId newId { ns.nextInodeNumber };
    const DirStatus drc = insertDirEntry(ns.dirs[pSlot], name, nameLen, newId, kind);
    if (drc == DirStatus::AlreadyExists) {
        return MutationStatus::AlreadyExists;
    }
    if (drc != DirStatus::Ok) {
        return MutationStatus::InvalidArgs;
    }
    ++ns.nextInodeNumber;
    ns.inodes[freeSlot]                   = LiveInodeSlot { };
    ns.inodes[freeSlot].active            = true;
    ns.inodes[freeSlot].parentDir         = parentDir;
    ns.inodes[freeSlot].inode.id          = newId;
    ns.inodes[freeSlot].inode.subvolumeId = ns.subvolumeId;
    ns.inodes[freeSlot].inode.kind        = kind;
    ns.inodes[freeSlot].inode.linkCount   = (kind == PosixNodeKind::Directory) ? 2ULL : 1ULL;
    ns.inodes[freeSlot].inode.generation  = 1ULL;
    if (kind == PosixNodeKind::Directory) {
        ns.dirs[freeSlot]             = DirectoryBTree { };
        ns.dirs[freeSlot].dirInode    = newId;
        ns.dirs[freeSlot].subvolumeId = ns.subvolumeId;
        ns.inodes[pSlot].inode.linkCount += 1ULL;
    }
    outCreated = newId;
    return MutationStatus::Ok;
}

/// @brief Create a hard link to an existing non-directory inode inside the same subvolume.
/// @satisfies REQ-ID-004-06
/// @param ns Mutable namespace updated in place.
/// @param parentDir Existing target parent directory inode.
/// @param name Valid new directory entry name.
/// @param nameLen Byte length of `name`.
/// @param target Existing non-directory inode identifier.
/// @return `MutationStatus::Ok` or fail-closed error status.
[[nodiscard]] constexpr MutationStatus linkNode(
    MutableNamespace& ns, InodeId parentDir, const char* name, size_t nameLen, InodeId target) noexcept
{
    const size_t pSlot = findInodeSlot(ns, parentDir);
    const size_t tSlot = findInodeSlot(ns, target);
    if ((pSlot == kMaxMutableNodes) || (tSlot == kMaxMutableNodes)) {
        return MutationStatus::NotFound;
    }
    if (ns.inodes[pSlot].inode.kind != PosixNodeKind::Directory) {
        return MutationStatus::NotDirectory;
    }
    if (ns.inodes[pSlot].orphanPending || (ns.nextInodeNumber == UINT64_MAX)) {
        return MutationStatus::NotFound;
    }
    if (ns.inodes[tSlot].inode.kind == PosixNodeKind::Directory) {
        return MutationStatus::InvalidArgs;
    }
    if (ns.inodes[tSlot].inode.linkCount == UINT64_MAX) {
        return MutationStatus::TableFull;
    }
    const DirStatus drc = insertDirEntry(ns.dirs[pSlot], name, nameLen, target, ns.inodes[tSlot].inode.kind);
    if (drc == DirStatus::AlreadyExists) {
        return MutationStatus::AlreadyExists;
    }
    if (drc != DirStatus::Ok) {
        return MutationStatus::InvalidArgs;
    }
    ns.inodes[tSlot].inode.linkCount += 1ULL;
    ns.inodes[tSlot].orphanPending = false;
    return MutationStatus::Ok;
}

/// @brief Unlink an entry and defer orphan reclamation while descriptors stay open.
/// @satisfies REQ-ID-004-06
/// @param ns Mutable namespace updated atomically.
/// @param parentDir Directory inode containing the target entry.
/// @param name Entry name to unlink.
/// @param nameLen Byte length of `name`.
/// @return `MutationStatus::Ok`, `NotFound`, `NotDirectory`, or `NotEmpty`.
// clean-allow: CC-004
[[nodiscard]] constexpr MutationStatus unlinkEntry(
    MutableNamespace& ns, InodeId parentDir, const char* name, size_t nameLen) noexcept
{
    const size_t pSlot = findInodeSlot(ns, parentDir);
    if (pSlot == kMaxMutableNodes) {
        return MutationStatus::NotFound;
    }
    if (ns.inodes[pSlot].inode.kind != PosixNodeKind::Directory) {
        return MutationStatus::NotDirectory;
    }
    DirEntry existing { };
    if (lookupDirEntry(ns.dirs[pSlot], name, nameLen, existing) != DirStatus::Ok) {
        return MutationStatus::NotFound;
    }
    const size_t tSlot = findInodeSlot(ns, existing.targetInode);
    if (tSlot == kMaxMutableNodes) {
        return MutationStatus::NotFound;
    }
    if ((ns.inodes[tSlot].inode.kind == PosixNodeKind::Directory) && (ns.dirs[tSlot].count > 0U)) {
        return MutationStatus::NotEmpty;
    }
    const DirStatus rrc = removeDirEntry(ns.dirs[pSlot], name, nameLen, nullptr);
    if (rrc != DirStatus::Ok) {
        if (rrc == DirStatus::NotFound) {
            return MutationStatus::NotFound;
        }
        if (rrc == DirStatus::DirectoryFull) {
            return MutationStatus::TableFull;
        }
        return MutationStatus::InvalidArgs;
    }
    if (ns.inodes[tSlot].inode.kind == PosixNodeKind::Directory) {
        ns.inodes[tSlot].inode.linkCount = 0ULL;
        ns.inodes[pSlot].inode.linkCount -= (ns.inodes[pSlot].inode.linkCount > 0ULL) ? 1ULL : 0ULL;
    } else if (ns.inodes[tSlot].inode.linkCount > 0ULL) {
        ns.inodes[tSlot].inode.linkCount -= 1ULL;
    } else {
        // Keep zero count unchanged.
    }
    if (ns.inodes[tSlot].inode.linkCount == 0ULL) {
        if (ns.inodes[tSlot].openDescriptors > 0U) {
            ns.inodes[tSlot].orphanPending = true;
        } else {
            ns.inodes[tSlot].active        = false;
            ns.inodes[tSlot].orphanPending = false;
        }
    }
    return MutationStatus::Ok;
}

/// @brief Rename a child entry atomically, replacing compatible targets and checking cycles.
/// @satisfies REQ-ID-004-06
/// @param ns Mutable namespace updated atomically.
/// @param srcDir Source parent directory inode.
/// @param srcName Source entry name bytes.
/// @param dstDir Destination parent directory inode.
/// @param dstName Destination entry name bytes.
/// @return `MutationStatus::Ok`, `CycleDetected`, `NotEmpty`, `InvalidArgs`, `NotFound`, or `NotDirectory`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr MutationStatus renameEntry(
    MutableNamespace& ns, InodeId srcDir, const char* srcName, InodeId dstDir, const char* dstName) noexcept
{
    auto strLen = [](const char* s) constexpr noexcept -> size_t {
        size_t n = 0U;
        if (s == nullptr) {
            return 0U;
        }
        while ((n <= kMaxNameBytes) && (s[n] != '\0')) {
            ++n;
        }
        return n;
    };
    const size_t sLen  = strLen(srcName);
    const size_t dLen  = strLen(dstName);
    const size_t sSlot = findInodeSlot(ns, srcDir);
    const size_t dSlot = findInodeSlot(ns, dstDir);
    if ((sSlot == kMaxMutableNodes) || (dSlot == kMaxMutableNodes)) {
        return MutationStatus::NotFound;
    }
    if ((ns.inodes[sSlot].inode.kind != PosixNodeKind::Directory)
        || (ns.inodes[dSlot].inode.kind != PosixNodeKind::Directory)) {
        return MutationStatus::NotDirectory;
    }
    if (ns.inodes[sSlot].orphanPending || ns.inodes[dSlot].orphanPending) {
        return MutationStatus::NotFound;
    }
    DirEntry moved { };
    if (lookupDirEntry(ns.dirs[sSlot], srcName, sLen, moved) != DirStatus::Ok) {
        return MutationStatus::NotFound;
    }
    if (!isValidEntryName(dstName, dLen)) {
        return MutationStatus::InvalidArgs;
    }
    if ((moved.kind == PosixNodeKind::Directory) && isDirectoryAncestor(ns, moved.targetInode, dstDir)) {
        return MutationStatus::CycleDetected;
    }
    DirEntry collide { };
    const bool hasDst = (lookupDirEntry(ns.dirs[dSlot], dstName, dLen, collide) == DirStatus::Ok);
    size_t cSlot      = kMaxMutableNodes;
    if (hasDst) {
        if (collide.targetInode.value == moved.targetInode.value) {
            return MutationStatus::Ok;
        }
        if ((collide.kind == PosixNodeKind::Directory) != (moved.kind == PosixNodeKind::Directory)) {
            return MutationStatus::InvalidArgs;
        }
        cSlot = findInodeSlot(ns, collide.targetInode);
        if ((cSlot != kMaxMutableNodes) && (collide.kind == PosixNodeKind::Directory) && (ns.dirs[cSlot].count > 0U)) {
            return MutationStatus::NotEmpty;
        }
    }
    auto mapDirErr = [](DirStatus drc) constexpr noexcept -> MutationStatus {
        if (drc == DirStatus::NotFound) {
            return MutationStatus::NotFound;
        }
        if (drc == DirStatus::DirectoryFull) {
            return MutationStatus::TableFull;
        }
        if (drc == DirStatus::AlreadyExists) {
            return MutationStatus::AlreadyExists;
        }
        return MutationStatus::InvalidArgs;
    };
    const bool sameDir   = (sSlot == dSlot);
    const bool sShadow   = (ns.dirs[sSlot].shadowCtx != nullptr);
    const bool dShadow   = (ns.dirs[dSlot].shadowCtx != nullptr);
    const bool anyShadow = sShadow || dShadow;
    if (!dShadow && !hasDst && (!sameDir || sShadow) && (ns.dirs[dSlot].count >= kMaxDirectoryEntries)) {
        return MutationStatus::TableFull;
    }
    cow::ShadowMutationContext* const origDCtx = ns.dirs[dSlot].shadowCtx;
    cow::ShadowMutationContext* const origSCtx = ns.dirs[sSlot].shadowCtx;
    cow::ShadowTreeRoot stagedDRoot            = ns.dirs[dSlot].btreeRoot;
    size_t stagedDCount                        = ns.dirs[dSlot].count;
    cow::ShadowTreeRoot stagedSRoot            = ns.dirs[sSlot].btreeRoot;
    size_t stagedSCount                        = ns.dirs[sSlot].count;
    cow::ShadowMutationContext stagedDCtx { };
    cow::ShadowMutationContext stagedSCtx { };
    cow::TransactionBatch batchD { };
    cow::TransactionBatch batchS { };
    bool ownsBatchD = false;
    bool ownsBatchS = false;
    bool prevOccD[cow::kMaxShadowStoreBlocks] { };
    bool prevOccS[cow::kMaxShadowStoreBlocks] { };
    bool snapD = false;
    bool snapS = false;
    if (dShadow) {
        if ((origDCtx->store == nullptr) || (origDCtx->allocator == nullptr)) {
            return MutationStatus::InvalidArgs;
        }
        stagedDCtx = *origDCtx;
        if (origDCtx->batch == nullptr) {
            if ((origDCtx->nextGeneration == 0ULL)
                || (cow::beginBatch(batchD, origDCtx->nextGeneration - 1ULL, stagedDRoot.blockIdx)
                    != cow::BatchStatus::Ok)) {
                return MutationStatus::InvalidArgs;
            }
            stagedDCtx.batch = &batchD;
            ownsBatchD       = true;
            if (origDCtx->store->deviceWrite == nullptr) {
                for (size_t i = 0U; i < cow::kMaxShadowStoreBlocks; ++i) {
                    prevOccD[i] = origDCtx->store->occupied[i];
                }
                snapD = true;
            }
        }
    }
    if (sShadow && !sameDir) {
        if ((origSCtx->store == nullptr) || (origSCtx->allocator == nullptr)) {
            if (ownsBatchD && (cow::abortBatch(batchD, *origDCtx->allocator) != cow::BatchStatus::Ok)) {
                return MutationStatus::InvalidArgs;
            }
            return MutationStatus::InvalidArgs;
        }
        stagedSCtx = *origSCtx;
        if (dShadow && ownsBatchD && (origSCtx->allocator == origDCtx->allocator)) {
            stagedSCtx.batch = &batchD;
        } else if (origSCtx->batch == nullptr) {
            if ((origSCtx->nextGeneration == 0ULL)
                || (cow::beginBatch(batchS, origSCtx->nextGeneration - 1ULL, stagedSRoot.blockIdx)
                    != cow::BatchStatus::Ok)) {
                if (ownsBatchD && (cow::abortBatch(batchD, *origDCtx->allocator) != cow::BatchStatus::Ok)) {
                    return MutationStatus::InvalidArgs;
                }
                return MutationStatus::InvalidArgs;
            }
            stagedSCtx.batch = &batchS;
            ownsBatchS       = true;
        } else {
            // Reuse caller-supplied batch on source directory.
        }
        if ((origSCtx->store->deviceWrite == nullptr) && (!snapD || (origSCtx->store != origDCtx->store))) {
            for (size_t i = 0U; i < cow::kMaxShadowStoreBlocks; ++i) {
                prevOccS[i] = origSCtx->store->occupied[i];
            }
            snapS = true;
        }
    }
    auto makeNameKey = [](const char* name, size_t len, cow::BTreeKey& outKey, security::Digest256& outDig) noexcept {
        uint8_t buf[kMaxNameBytes] { };
        for (size_t i = 0U; i < len; ++i) {
            buf[i] = static_cast<uint8_t>(name[i]);
        }
        outDig      = security::hashBytes(buf, len);
        uint64_t lo = 0ULL;
        uint64_t hi = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            lo = lo | (static_cast<uint64_t>(outDig.bytes[b]) << (b * 8U));
            hi = hi | (static_cast<uint64_t>(outDig.bytes[8U + b]) << (b * 8U));
        }
        outKey = cow::BTreeKey { hi, lo };
    };
    auto mapTreeErr = [](cow::TreeStatus trc) constexpr noexcept -> DirStatus {
        if (trc == cow::TreeStatus::NotFound) {
            return DirStatus::NotFound;
        }
        if (trc == cow::TreeStatus::OutOfSpace) {
            return DirStatus::DirectoryFull;
        }
        return DirStatus::CorruptWire;
    };
    auto shadowRemove = [&](cow::ShadowMutationContext& sctx, cow::ShadowTreeRoot& root, size_t& cnt, const char* name,
                            size_t len) noexcept -> DirStatus {
        cow::BTreeKey bKey { };
        security::Digest256 dig { };
        makeNameKey(name, len, bKey, dig);
        cow::ShadowTreeRoot nextRoot { };
        const cow::TreeStatus trc = cow::removeShadow(sctx, root, bKey, nextRoot);
        if (trc != cow::TreeStatus::Ok) {
            return mapTreeErr(trc);
        }
        root = nextRoot;
        --cnt;
        return DirStatus::Ok;
    };
    auto shadowInsert = [&](cow::ShadowMutationContext& sctx, cow::ShadowTreeRoot& root, size_t& cnt, const char* name,
                            size_t len) noexcept -> DirStatus {
        cow::BTreeKey bKey { };
        security::Digest256 dig { };
        makeNameKey(name, len, bKey, dig);
        cow::BTreeChildPtr existing { };
        if (cow::lookup(*sctx.store, root, bKey, existing) == cow::TreeStatus::Ok) {
            return DirStatus::AlreadyExists;
        }
        const uint64_t meta = (static_cast<uint64_t>(moved.kind) << 8U) | static_cast<uint64_t>(len);
        cow::ShadowTreeRoot nextRoot { };
        const cow::TreeStatus trc
            = cow::insertShadow(sctx, root, { bKey, { meta, moved.targetInode.value, dig } }, nextRoot);
        if (trc != cow::TreeStatus::Ok) {
            return (trc == cow::TreeStatus::CorruptNode) ? DirStatus::CorruptWire : DirStatus::DirectoryFull;
        }
        root = nextRoot;
        ++cnt;
        return DirStatus::Ok;
    };
    auto restoreRam = [](cow::ShadowBlockStore* store, const bool (&prevOcc)[cow::kMaxShadowStoreBlocks]) noexcept {
        for (size_t i = 0U; i < cow::kMaxShadowStoreBlocks; ++i) {
            if (!prevOcc[i] && store->occupied[i]) {
                store->occupied[i]     = false;
                store->blockIndices[i] = 0ULL;
                --store->count;
            }
        }
    };
    auto abortAll = [&]() noexcept {
        if (snapS) {
            restoreRam(origSCtx->store, prevOccS);
        }
        if (snapD) {
            restoreRam(origDCtx->store, prevOccD);
        }
        if (ownsBatchS && (cow::abortBatch(batchS, *origSCtx->allocator) != cow::BatchStatus::Ok)) {
            // Best-effort abort during error unwinding.
        }
        if (ownsBatchD && (cow::abortBatch(batchD, *origDCtx->allocator) != cow::BatchStatus::Ok)) {
            // Best-effort abort during error unwinding.
        }
    };
    auto reclaimTemp
        = [](cow::ExtentAllocator& alloc, cow::ShadowBlockStore* store, const cow::ExtentRange& r) noexcept {
              if (cow::reclaimUncommittedExtent(alloc, r) != cow::AllocStatus::Ok) {
                  // Extent already reclaimed or absent during rename rollback.
              }
              if (store->deviceWrite != nullptr) {
                  return;
              }
              for (size_t s = 0U; s < cow::kMaxShadowStoreBlocks; ++s) {
                  if (store->occupied[s] && (store->blockIndices[s] == r.startBlock)) {
                      store->occupied[s]     = false;
                      store->blockIndices[s] = 0ULL;
                      --store->count;
                      break;
                  }
              }
          };
    auto finaliseBatch = [&](cow::TransactionBatch& batch, cow::ShadowMutationContext* origCtx) noexcept {
        for (size_t i = 0U; i < batch.retireCount; ++i) {
            const cow::ExtentRange r = batch.stagedRetires[i];
            bool isTemp              = false;
            for (size_t k = 0U; k < batch.allocCount; ++k) {
                if ((batch.stagedAllocs[k].range.startBlock == r.startBlock)
                    && (batch.stagedAllocs[k].range.blockCount == r.blockCount)) {
                    isTemp = true;
                    break;
                }
            }
            if (isTemp) {
                reclaimTemp(*origCtx->allocator, origCtx->store, r);
            } else if (origCtx->retireReplacedNodes) {
                if (cow::releaseExtent(*origCtx->allocator, r, batch.targetGeneration) != cow::AllocStatus::Ok) {
                    // Best-effort retirement after staged tree swap.
                }
            } else {
                // Retain replaced nodes when automatic retirement is disabled.
            }
        }
        batch.state = cow::BatchState::Committed;
    };
    if (!anyShadow && sameDir && !hasDst) {
        const DirStatus rmSrc = removeDirEntry(ns.dirs[sSlot], srcName, sLen, nullptr);
        if (rmSrc != DirStatus::Ok) {
            return mapDirErr(rmSrc);
        }
        const DirStatus insDst = insertDirEntry(ns.dirs[dSlot], dstName, dLen, moved.targetInode, moved.kind);
        if (insDst != DirStatus::Ok) {
            if (insertDirEntry(ns.dirs[sSlot], srcName, sLen, moved.targetInode, moved.kind) != DirStatus::Ok) {
                return mapDirErr(insDst);
            }
            return mapDirErr(insDst);
        }
    } else {
        if (hasDst) {
            const DirStatus rmDst = dShadow ? shadowRemove(stagedDCtx, stagedDRoot, stagedDCount, dstName, dLen)
                                            : removeDirEntry(ns.dirs[dSlot], dstName, dLen, nullptr);
            if (rmDst != DirStatus::Ok) {
                abortAll();
                return mapDirErr(rmDst);
            }
        }
        const DirStatus insDst = dShadow ? shadowInsert(stagedDCtx, stagedDRoot, stagedDCount, dstName, dLen)
                                         : insertDirEntry(ns.dirs[dSlot], dstName, dLen, moved.targetInode, moved.kind);
        if (insDst != DirStatus::Ok) {
            if (!dShadow && hasDst
                && (insertDirEntry(ns.dirs[dSlot], dstName, dLen, collide.targetInode, collide.kind)
                    != DirStatus::Ok)) {
                abortAll();
                return mapDirErr(insDst);
            }
            abortAll();
            return mapDirErr(insDst);
        }
        const DirStatus rmSrc = !sShadow
            ? removeDirEntry(ns.dirs[sSlot], srcName, sLen, nullptr)
            : (sameDir ? shadowRemove(stagedDCtx, stagedDRoot, stagedDCount, srcName, sLen)
                       : shadowRemove(stagedSCtx, stagedSRoot, stagedSCount, srcName, sLen));
        if (rmSrc != DirStatus::Ok) {
            if (!dShadow) {
                if (removeDirEntry(ns.dirs[dSlot], dstName, dLen, nullptr) != DirStatus::Ok) {
                    abortAll();
                    return mapDirErr(rmSrc);
                }
                if (hasDst
                    && (insertDirEntry(ns.dirs[dSlot], dstName, dLen, collide.targetInode, collide.kind)
                        != DirStatus::Ok)) {
                    abortAll();
                    return mapDirErr(rmSrc);
                }
            }
            abortAll();
            return mapDirErr(rmSrc);
        }
    }
    if (ownsBatchS) {
        finaliseBatch(batchS, origSCtx);
    }
    if (ownsBatchD) {
        finaliseBatch(batchD, origDCtx);
    }
    if (dShadow) {
        if (hasDst) {
            clearMirroredDirEntry(ns.dirs[dSlot], dstName, dLen, hashEntryName(dstName, dLen));
        }
        ns.dirs[dSlot].btreeRoot = stagedDRoot;
        ns.dirs[dSlot].count     = stagedDCount;
        for (size_t i = 0U; i < kMaxDirectoryEntries; ++i) {
            if (!ns.dirs[dSlot].entries[i].active) {
                ns.dirs[dSlot].entries[i].nameHash    = hashEntryName(dstName, dLen);
                ns.dirs[dSlot].entries[i].targetInode = moved.targetInode;
                ns.dirs[dSlot].entries[i].kind        = moved.kind;
                ns.dirs[dSlot].entries[i].nameLength  = static_cast<uint8_t>(dLen);
                ns.dirs[dSlot].entries[i].active      = true;
                for (size_t c = 0U; c < kMaxNameBytes + 1U; ++c) {
                    ns.dirs[dSlot].entries[i].name[c] = (c < dLen) ? dstName[c] : '\0';
                }
                break;
            }
        }
    }
    if (sShadow) {
        clearMirroredDirEntry(ns.dirs[sSlot], srcName, sLen, hashEntryName(srcName, sLen));
        if (!sameDir) {
            ns.dirs[sSlot].btreeRoot = stagedSRoot;
            ns.dirs[sSlot].count     = stagedSCount;
        }
    }
    if (hasDst && (cSlot != kMaxMutableNodes)) {
        if (collide.kind == PosixNodeKind::Directory) {
            ns.inodes[cSlot].inode.linkCount = 0ULL;
            ns.inodes[dSlot].inode.linkCount -= (ns.inodes[dSlot].inode.linkCount > 0ULL) ? 1ULL : 0ULL;
        } else if (ns.inodes[cSlot].inode.linkCount > 0ULL) {
            ns.inodes[cSlot].inode.linkCount -= 1ULL;
        } else {
            // Keep zero link count unchanged.
        }
        if (ns.inodes[cSlot].inode.linkCount == 0ULL) {
            ns.inodes[cSlot].orphanPending = (ns.inodes[cSlot].openDescriptors > 0U);
            ns.inodes[cSlot].active        = ns.inodes[cSlot].orphanPending;
        }
    }
    const size_t mSlot = findInodeSlot(ns, moved.targetInode);
    if (mSlot != kMaxMutableNodes) {
        ns.inodes[mSlot].parentDir = dstDir;
    }
    if ((moved.kind == PosixNodeKind::Directory) && !sameDir) {
        ns.inodes[sSlot].inode.linkCount -= (ns.inodes[sSlot].inode.linkCount > 0ULL) ? 1ULL : 0ULL;
        ns.inodes[dSlot].inode.linkCount += (ns.inodes[dSlot].inode.linkCount < UINT64_MAX) ? 1ULL : 0ULL;
    }
    return MutationStatus::Ok;
}

/// @brief Close one open descriptor and reclaim the inode once links and handles reach zero.
/// @satisfies REQ-ID-004-06
/// @param ns Mutable namespace updated in place.
/// @param id Target inode identifier whose descriptor closes.
/// @param outReclaimed Output flag set true when this close reclaimed an orphan inode.
/// @return `MutationStatus::Ok`, `NotFound`, or `StillOpen`.
[[nodiscard]] constexpr MutationStatus closeDescriptorAndReclaim(
    MutableNamespace& ns, InodeId id, bool& outReclaimed) noexcept
{
    outReclaimed      = false;
    const size_t slot = findInodeSlot(ns, id);
    if (slot == kMaxMutableNodes) {
        return MutationStatus::NotFound;
    }
    if (ns.inodes[slot].openDescriptors > 0U) {
        ns.inodes[slot].openDescriptors -= 1U;
    }
    if ((ns.inodes[slot].inode.linkCount == 0ULL) && (ns.inodes[slot].openDescriptors == 0U)) {
        ns.inodes[slot].active        = false;
        ns.inodes[slot].orphanPending = false;
        outReclaimed                  = true;
        return MutationStatus::Ok;
    }
    return (ns.inodes[slot].openDescriptors > 0U) ? MutationStatus::StillOpen : MutationStatus::Ok;
}

} // namespace ironduke::posix
