#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/posix/DirectoryBTree.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/FileStreamIo.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/posix/NamespaceMutations.hpp"
#include "ironduke/posix/ReflinkCloner.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

namespace {

constexpr size_t kRefCapacity    = 16384U;
constexpr size_t kMaxOpPayload   = 512U;
constexpr uint64_t kPoolCapacity = 32ULL;

void verifyAccountingInvariant(const ironduke::cow::ExtentAllocator& alloc, uint64_t usableBlocks)
{
    uint64_t activeBlocks      = 0ULL;
    uint64_t quarantinedBlocks = 0ULL;
    for (size_t i = 0U; i < alloc.entryCount; ++i) {
        const ironduke::cow::ExtentRefEntry& e = alloc.entries[i];
        if (e.active) {
            assert(!e.quarantined);
            assert(e.refCount >= 1ULL);
            activeBlocks += e.range.blockCount;
        } else if (e.quarantined) {
            assert(e.refCount == 0ULL);
            quarantinedBlocks += e.range.blockCount;
        } else {
            // Released reusable gap entry.
        }
    }
    const uint64_t freeBlocks = ironduke::cow::freeBlockCount(alloc);
    assert((freeBlocks + activeBlocks + quarantinedBlocks) == usableBlocks);
}

void verifyReadback(ironduke::posix::StreamDataPool& pool, ironduke::posix::InodeRecord& inode,
    const ironduke::posix::FileExtentMap& map, const uint8_t* refBuf, size_t refLen)
{
    assert(inode.byteLength == static_cast<uint64_t>(refLen));
    if (refLen == 0U) {
        return;
    }
    uint8_t got[kRefCapacity] { };
    const ironduke::posix::IoResult rr
        = ironduke::posix::preadStream(pool, inode, map, 0ULL, got, refLen, { 10LL, 0U, 0U });
    assert(rr.status == ironduke::posix::StreamStatus::Ok);
    assert(rr.bytesTransferred == refLen);
    for (size_t i = 0U; i < refLen; ++i) {
        assert(got[i] == refBuf[i]);
    }
}

bool predictTruncateOk(const ironduke::posix::StreamDataPool& pool, const ironduke::cow::ExtentAllocator& alloc,
    const ironduke::posix::FileExtentMap& map, uint64_t oldLen, uint64_t targetLen)
{
    if (map.isInline) {
        if ((targetLen <= ironduke::posix::kMaxInlineBytes) || (oldLen == 0ULL)) {
            return true;
        }
        const uint64_t freePool  = static_cast<uint64_t>(ironduke::posix::kMaxStreamDataBlocks - pool.count);
        const uint64_t freeAlloc = ironduke::cow::freeBlockCount(alloc);
        return (freePool >= 1ULL) && (freeAlloc >= 1ULL) && (alloc.entryCount < ironduke::cow::kMaxTrackedExtents);
    }
    if (targetLen >= oldLen) {
        return true;
    }
    const uint64_t blkSz   = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    const uint64_t tailOff = targetLen % blkSz;
    bool needsTailCow      = false;
    if (tailOff != 0ULL) {
        const ironduke::posix::BlockLookupResult hit = ironduke::posix::lookupLogicalBlock(map, targetLen / blkSz);
        needsTailCow                                 = !hit.isHole && !hit.isInline;
    }
    const uint64_t neededBlocks = needsTailCow ? 1ULL : 0ULL;
    const uint64_t freePool     = static_cast<uint64_t>(ironduke::posix::kMaxStreamDataBlocks - pool.count);
    const uint64_t freeAlloc    = ironduke::cow::freeBlockCount(alloc);
    if ((neededBlocks > freePool) || (neededBlocks > freeAlloc)) {
        return false;
    }
    // Account for potential metadata split entry growth during tail allocation and dropped-extent release.
    const size_t maxExtraEntries = needsTailCow ? 3U : 2U;
    return (alloc.entryCount + maxExtraEntries) <= ironduke::cow::kMaxTrackedExtents;
}

void applyWriteOp(ironduke::posix::FileStreamContext& ctx, ironduke::posix::InodeRecord& inode,
    ironduke::posix::FileExtentMap& map, uint8_t* refBuf, size_t& refLen, uint64_t offset, const uint8_t* payload,
    size_t len, uint64_t usableBlocks)
{
    const uint64_t savedLen = inode.byteLength;
    const uint64_t savedGen = inode.generation;
    const uint64_t blkSz    = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    const uint64_t endPos   = offset + static_cast<uint64_t>(len);
    const uint64_t newLen   = (endPos > savedLen) ? endPos : savedLen;

    bool expectsOkByResources = true;
    if ((len > 0U) && !(map.isInline && (newLen <= ironduke::posix::kMaxInlineBytes))) {
        const uint64_t firstBlk    = offset / blkSz;
        const uint64_t lastBlk     = (endPos - 1ULL) / blkSz;
        const uint64_t blkSpan     = (lastBlk - firstBlk) + 1ULL;
        const uint64_t promoSlots  = (map.isInline && (map.byteLength > 0ULL) && (firstBlk > 0ULL)) ? 1ULL : 0ULL;
        const uint64_t neededSlots = blkSpan + promoSlots;
        const uint64_t freePool    = static_cast<uint64_t>(ironduke::posix::kMaxStreamDataBlocks - ctx.pool->count);
        const uint64_t freeAlloc   = ironduke::cow::freeBlockCount(*ctx.allocator);
        const bool poolHasSpace    = neededSlots <= freePool;
        const bool allocHasSpace   = neededSlots <= freeAlloc;
        const bool entriesHaveSpace
            = (ctx.allocator->entryCount + static_cast<size_t>(neededSlots)) <= ironduke::cow::kMaxTrackedExtents;
        expectsOkByResources = poolHasSpace && allocHasSpace && entriesHaveSpace;
    }

    const ironduke::posix::IoResult wr
        = ironduke::posix::pwriteStream(ctx, inode, map, offset, payload, len, { 20LL, 0U, 0U });
    if (wr.status != ironduke::posix::StreamStatus::Ok) {
        assert(wr.status == ironduke::posix::StreamStatus::OutOfSpace);
        assert(!expectsOkByResources);
        assert(inode.byteLength == savedLen);
        assert(inode.generation == savedGen);
        verifyAccountingInvariant(*ctx.allocator, usableBlocks);
        verifyReadback(*ctx.pool, inode, map, refBuf, refLen);
        return;
    }
    assert(wr.bytesTransferred == len);
    if (len > 0U) {
        const size_t start = static_cast<size_t>(offset);
        if (start > refLen) {
            for (size_t i = refLen; i < start; ++i) {
                refBuf[i] = 0U;
            }
        }
        for (size_t i = 0U; i < len; ++i) {
            refBuf[start + i] = payload[i];
        }
        if ((start + len) > refLen) {
            refLen = start + len;
        }
        ++ctx.nextGeneration;
    } else {
        assert(inode.byteLength == savedLen);
        assert(inode.generation == savedGen);
    }
    verifyAccountingInvariant(*ctx.allocator, usableBlocks);
    verifyReadback(*ctx.pool, inode, map, refBuf, refLen);
}

void applyTruncateOp(ironduke::posix::FileStreamContext& ctx, ironduke::posix::InodeRecord& inode,
    ironduke::posix::FileExtentMap& map, uint8_t* refBuf, size_t& refLen, uint64_t targetLen, uint64_t usableBlocks)
{
    const uint64_t savedLen            = inode.byteLength;
    const uint64_t savedGen            = inode.generation;
    const bool expectsOk               = predictTruncateOk(*ctx.pool, *ctx.allocator, map, savedLen, targetLen);
    const ironduke::posix::IoResult tr = ironduke::posix::truncateStream(ctx, inode, map, targetLen, { 30LL, 0U, 0U });
    if (tr.status != ironduke::posix::StreamStatus::Ok) {
        assert(tr.status == ironduke::posix::StreamStatus::OutOfSpace);
        assert(!expectsOk);
        assert(inode.byteLength == savedLen);
        assert(inode.generation == savedGen);
        verifyAccountingInvariant(*ctx.allocator, usableBlocks);
        verifyReadback(*ctx.pool, inode, map, refBuf, refLen);
        return;
    }
    const size_t nextLen = static_cast<size_t>(targetLen);
    if (nextLen > refLen) {
        for (size_t i = refLen; i < nextLen; ++i) {
            refBuf[i] = 0U;
        }
    }
    refLen = nextLen;
    ++ctx.nextGeneration;
    verifyAccountingInvariant(*ctx.allocator, usableBlocks);
    verifyReadback(*ctx.pool, inode, map, refBuf, refLen);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < 4U)) {
        return 0;
    }

    ironduke::posix::StreamDataPool pool { };
    ironduke::cow::ExtentAllocator alloc { };
    const ironduke::cow::AllocStatus initSt = ironduke::cow::initExtentAllocator(alloc, kPoolCapacity, 1ULL);
    assert(initSt == ironduke::cow::AllocStatus::Ok);
    const uint64_t baselineFree = ironduke::cow::freeBlockCount(alloc);
    verifyAccountingInvariant(alloc, baselineFree);

    ironduke::posix::FileStreamContext ctx { &pool, &alloc, 2ULL };
    ironduke::posix::InodeRecord inode { };
    inode.id            = ironduke::posix::InodeId { 1ULL };
    inode.subvolumeId   = 1ULL;
    inode.kind          = ironduke::posix::PosixNodeKind::Regular;
    inode.mode          = 0644U;
    inode.generation    = 1ULL;
    inode.hasInlineData = true;

    ironduke::posix::FileExtentMap map { };
    map.isInline = true;

    ironduke::posix::InodeRecord cloneInode { };
    cloneInode.id            = ironduke::posix::InodeId { 2ULL };
    cloneInode.subvolumeId   = 1ULL;
    cloneInode.kind          = ironduke::posix::PosixNodeKind::Regular;
    cloneInode.mode          = 0644U;
    cloneInode.generation    = 1ULL;
    cloneInode.hasInlineData = true;
    ironduke::posix::FileExtentMap cloneMap { };
    cloneMap.isInline = true;
    bool hasClone     = false;

    uint8_t refBuf[kRefCapacity] { };
    size_t refLen = 0U;

    size_t cursor = 0U;
    uint8_t steps = 0U;
    while ((cursor + 4U <= size) && (steps < 32U)) {
        const uint8_t op = data[cursor] % 5U;
        const uint16_t rawOff
            = static_cast<uint16_t>(data[cursor + 1U]) | (static_cast<uint16_t>(data[cursor + 2U]) << 8U);
        const uint8_t rawLen = data[cursor + 3U];
        cursor += 4U;
        ++steps;

        switch (op) {
        case 0U: {
            const uint64_t offset = static_cast<uint64_t>(rawOff % (kRefCapacity - kMaxOpPayload));
            const size_t len      = static_cast<size_t>(rawLen);
            uint8_t payload[kMaxOpPayload] { };
            for (size_t i = 0U; i < len; ++i) {
                payload[i] = (cursor < size) ? data[cursor++] : static_cast<uint8_t>((i & 0xFFU) | 1U);
            }
            applyWriteOp(ctx, inode, map, refBuf, refLen, offset, payload, len, baselineFree);
            break;
        }
        case 1U: {
            const uint64_t targetLen = static_cast<uint64_t>(rawOff % (kRefCapacity + 1U));
            applyTruncateOp(ctx, inode, map, refBuf, refLen, targetLen, baselineFree);
            break;
        }
        case 2U: {
            uint64_t drained                     = 0ULL;
            const ironduke::cow::AllocStatus dst = ironduke::cow::drainQuarantine(alloc, ctx.nextGeneration, drained);
            assert(dst == ironduke::cow::AllocStatus::Ok);
            ++ctx.nextGeneration;
            verifyAccountingInvariant(alloc, baselineFree);
            verifyReadback(pool, inode, map, refBuf, refLen);
            break;
        }
        case 3U: {
            if (!hasClone && !map.isInline && (map.extentCount > 0U)) {
                const ironduke::posix::ReflinkResult cr
                    = ironduke::posix::cloneFileExtents(alloc, inode, map, cloneInode, cloneMap);
                if (cr.status == ironduke::posix::ReflinkStatus::Ok) {
                    hasClone = true;
                }
            }
            verifyAccountingInvariant(alloc, baselineFree);
            break;
        }
        default: {
            const uint64_t offset = static_cast<uint64_t>(rawOff % kRefCapacity);
            applyWriteOp(ctx, inode, map, refBuf, refLen, offset, nullptr, 0U, baselineFree);
            break;
        }
        }
    }

    if (hasClone) {
        const ironduke::posix::IoResult crTr
            = ironduke::posix::truncateStream(ctx, cloneInode, cloneMap, 0ULL, { 98LL, 0U, 0U });
        assert(crTr.status == ironduke::posix::StreamStatus::Ok);
        ++ctx.nextGeneration;
    }
    const ironduke::posix::IoResult endTr = ironduke::posix::truncateStream(ctx, inode, map, 0ULL, { 99LL, 0U, 0U });
    assert(endTr.status == ironduke::posix::StreamStatus::Ok);
    assert(inode.byteLength == 0ULL);
    uint64_t finalDrained = 0ULL;
    const ironduke::cow::AllocStatus finalDrain
        = ironduke::cow::drainQuarantine(alloc, ctx.nextGeneration + 1ULL, finalDrained);
    assert(finalDrain == ironduke::cow::AllocStatus::Ok);
    assert(ironduke::cow::freeBlockCount(alloc) == baselineFree);
    assert(pool.count == 0U);
    assert(map.extentCount == 0U);
    verifyAccountingInvariant(alloc, baselineFree);

    // Exercise DirectoryBTree shadow-mode lookup/remove consistency and orphanPending rename guard.
    ironduke::cow::ShadowBlockStore dirStore { };
    ironduke::cow::ExtentAllocator dirAlloc { };
    assert(ironduke::cow::initExtentAllocator(dirAlloc, 64ULL, 1ULL) == ironduke::cow::AllocStatus::Ok);
    ironduke::cow::ShadowMutationContext dirCtx { &dirStore, &dirAlloc, 1ULL, 2ULL, nullptr, false };
    ironduke::posix::DirectoryBTree dir { };
    dir.shadowCtx = &dirCtx;
    assert(ironduke::posix::insertDirEntry(dir, "audit", 5U, { 2ULL }, ironduke::posix::PosixNodeKind::Regular)
        == ironduke::posix::DirStatus::Ok);
    ironduke::posix::DirEntry foundDir { };
    assert(ironduke::posix::lookupDirEntry(dir, "audit", 5U, foundDir) == ironduke::posix::DirStatus::Ok);
    assert(ironduke::posix::removeDirEntry(dir, "audit", 5U) == ironduke::posix::DirStatus::Ok);
    assert(ironduke::posix::lookupDirEntry(dir, "audit", 5U, foundDir) == ironduke::posix::DirStatus::NotFound);

    ironduke::posix::MutableNamespace ns { };
    ns.inodes[0].active            = true;
    ns.inodes[0].parentDir         = { 1ULL };
    ns.inodes[0].inode.id          = { 1ULL };
    ns.inodes[0].inode.subvolumeId = 1ULL;
    ns.inodes[0].inode.kind        = ironduke::posix::PosixNodeKind::Directory;
    ns.inodes[0].inode.linkCount   = 2ULL;
    ns.inodes[0].inode.generation  = 1ULL;
    ns.dirs[0].dirInode            = { 1ULL };
    ns.dirs[0].subvolumeId         = 1ULL;
    ironduke::posix::InodeId srcId { };
    ironduke::posix::InodeId dstDirId { };
    assert(ironduke::posix::createNode(ns, { 1ULL }, "src", 3U, ironduke::posix::PosixNodeKind::Regular, srcId)
        == ironduke::posix::MutationStatus::Ok);
    assert(ironduke::posix::createNode(ns, { 1ULL }, "dst", 3U, ironduke::posix::PosixNodeKind::Directory, dstDirId)
        == ironduke::posix::MutationStatus::Ok);
    const size_t dstSlot = ironduke::posix::findInodeSlot(ns, dstDirId);
    assert(dstSlot < ironduke::posix::kMaxMutableNodes);
    ns.inodes[dstSlot].orphanPending = true;
    assert(ironduke::posix::renameEntry(ns, { 1ULL }, "src", dstDirId, "moved")
        == ironduke::posix::MutationStatus::NotFound);
    return 0;
}
