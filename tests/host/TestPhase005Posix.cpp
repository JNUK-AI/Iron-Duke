#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"
#include "ironduke/disk/CheckpointCommitter.hpp"
#include "ironduke/disk/MountRecovery.hpp"
#include "ironduke/posix/DirectoryBTree.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/FileStreamIo.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/posix/NamespaceMutations.hpp"
#include "ironduke/posix/PathResolver.hpp"
#include "ironduke/posix/ReflinkCloner.hpp"
#include "ironduke/posix/SubvolumePortal.hpp"

#include <gtest/gtest.h>

#include <cstring>
#include <memory>
#include <stdint.h>
#include <vector>

namespace {

using ironduke::cow::AllocStatus;
using ironduke::cow::ExtentAllocator;
using ironduke::cow::ExtentRange;
using ironduke::cow::initExtentAllocator;
using ironduke::cow::SubvolumeId;
using ironduke::disk::BlockBuffer;
using ironduke::posix::appendStream;
using ironduke::posix::bindBlockExtent;
using ironduke::posix::BlockLookupResult;
using ironduke::posix::checkHardLinkBoundary;
using ironduke::posix::cloneFileExtents;
using ironduke::posix::closeDescriptorAndReclaim;
using ironduke::posix::createNode;
using ironduke::posix::decodeDirEntry;
using ironduke::posix::decodeInode;
using ironduke::posix::deviceIdForSubvolume;
using ironduke::posix::DirectoryBTree;
using ironduke::posix::DirEntry;
using ironduke::posix::DirStatus;
using ironduke::posix::encodeDirEntry;
using ironduke::posix::encodeInode;
using ironduke::posix::ExtentMapStatus;
using ironduke::posix::FileExtentMap;
using ironduke::posix::FileStreamContext;
using ironduke::posix::findInodeSlot;
using ironduke::posix::hashEntryName;
using ironduke::posix::InodeId;
using ironduke::posix::InodeRecord;
using ironduke::posix::InodeStatus;
using ironduke::posix::InodeWire;
using ironduke::posix::insertDirEntry;
using ironduke::posix::IoResult;
using ironduke::posix::isDirectoryAncestor;
using ironduke::posix::isPortalAttachment;
using ironduke::posix::isValidEntryName;
using ironduke::posix::isValidInodeRecord;
using ironduke::posix::isValidNanoTimestamp;
using ironduke::posix::kDirEntryDigestOffset;
using ironduke::posix::kDirEntryWireBytes;
using ironduke::posix::kInodeDigestOffset;
using ironduke::posix::kInodeMagic;
using ironduke::posix::kMaxDirectoryEntries;
using ironduke::posix::kMaxFileExtents;
using ironduke::posix::kMaxInlineBytes;
using ironduke::posix::kMaxNameBytes;
using ironduke::posix::kMaxPathBytes;
using ironduke::posix::kMaxSubvolumePortals;
using ironduke::posix::kMaxSymlinkHops;
using ironduke::posix::linkNode;
using ironduke::posix::lookupDirEntry;
using ironduke::posix::lookupLogicalBlock;
using ironduke::posix::MutableNamespace;
using ironduke::posix::MutationStatus;
using ironduke::posix::NanoTimestamp;
using ironduke::posix::normalisePath;
using ironduke::posix::PathNamespaceView;
using ironduke::posix::PathStatus;
using ironduke::posix::PortalStatus;
using ironduke::posix::PortalTarget;
using ironduke::posix::PosixNodeKind;
using ironduke::posix::preadStream;
using ironduke::posix::pwriteStream;
using ironduke::posix::readInlineOrExtent;
using ironduke::posix::ReflinkResult;
using ironduke::posix::ReflinkStatus;
using ironduke::posix::registerPortal;
using ironduke::posix::removeDirEntry;
using ironduke::posix::removePortal;
using ironduke::posix::renameEntry;
using ironduke::posix::ResolvedPath;
using ironduke::posix::resolvePath;
using ironduke::posix::storeInlinePayload;
using ironduke::posix::StreamDataPool;
using ironduke::posix::StreamStatus;
using ironduke::posix::SubvolumePortalTable;
using ironduke::posix::traversePortal;
using ironduke::posix::truncateStream;
using ironduke::posix::unlinkEntry;

InodeRecord makeRegularInode(uint64_t id, uint64_t subvol)
{
    InodeRecord rec { };
    rec.id          = InodeId { id };
    rec.subvolumeId = subvol;
    rec.linkCount   = 1ULL;
    rec.generation  = 1ULL;
    rec.mode        = 0644U;
    rec.kind        = PosixNodeKind::Regular;
    rec.birthTime   = { 1000LL, 50U, 0U };
    return rec;
}

void initRootNamespace(MutableNamespace& ns, uint64_t subvol)
{
    ns.subvolumeId                 = subvol;
    ns.nextInodeNumber             = 2ULL;
    ns.inodes[0].active            = true;
    ns.inodes[0].parentDir         = InodeId { 1ULL };
    ns.inodes[0].inode.id          = InodeId { 1ULL };
    ns.inodes[0].inode.subvolumeId = subvol;
    ns.inodes[0].inode.kind        = PosixNodeKind::Directory;
    ns.inodes[0].inode.linkCount   = 2ULL;
    ns.inodes[0].inode.mode        = 0755U;
    ns.inodes[0].inode.generation  = 1ULL;
    ns.dirs[0].dirInode            = InodeId { 1ULL };
    ns.dirs[0].subvolumeId         = subvol;
    ns.dirs[0].count               = 0U;
}

TEST(Phase005Unit, InodeRecordWireRoundTripAndBounds)
{
    EXPECT_TRUE(isValidNanoTimestamp({ 10LL, 999999999U, 0U }));
    EXPECT_FALSE(isValidNanoTimestamp({ 10LL, 1000000000U, 0U }));
    EXPECT_FALSE(isValidNanoTimestamp({ 10LL, 0U, 1U }));

    InodeRecord rec   = makeRegularInode(42ULL, 7ULL);
    rec.ownerUid      = 1000U;
    rec.ownerGid      = 1000U;
    rec.hasInlineData = true;
    rec.inlineLength  = 5U;
    rec.byteLength    = 5ULL;
    rec.accessTime    = { 1001LL, 10U, 0U };
    rec.modifyTime    = { 1002LL, 20U, 0U };
    rec.changeTime    = { 1003LL, 30U, 0U };
    std::memcpy(rec.inlineBytes, "hello", 5U);
    ASSERT_TRUE(isValidInodeRecord(rec));

    InodeWire wire { };
    ASSERT_EQ(encodeInode(rec, wire), InodeStatus::Ok);
    InodeRecord decoded { };
    ASSERT_EQ(decodeInode(wire, decoded), InodeStatus::Ok);
    EXPECT_EQ(decoded.id.value, 42ULL);
    EXPECT_EQ(decoded.subvolumeId, 7ULL);
    EXPECT_EQ(decoded.ownerUid, 1000U);
    EXPECT_EQ(decoded.inlineLength, 5U);
    EXPECT_EQ(decoded.accessTime.nanoseconds, 10U);
    EXPECT_EQ(decoded.modifyTime.seconds, 1002LL);
    EXPECT_EQ(decoded.changeTime.nanoseconds, 30U);
    EXPECT_EQ(decoded.birthTime.nanoseconds, 50U);
    EXPECT_EQ(std::memcmp(decoded.inlineBytes, "hello", 5U), 0);

    // Reject corrupt digest, bad magic, illegal mode, and oversized inline length.
    InodeWire badDigest = wire;
    badDigest.bytes[kInodeDigestOffset] ^= 0xA5U;
    EXPECT_EQ(decodeInode(badDigest, decoded), InodeStatus::CorruptWire);

    InodeWire badMagic = wire;
    badMagic.bytes[0]  = 0x00U;
    const auto forged  = ironduke::security::hashBytes(badMagic.bytes, kInodeDigestOffset);
    std::memcpy(badMagic.bytes + kInodeDigestOffset, forged.bytes, 32U);
    EXPECT_EQ(decodeInode(badMagic, decoded), InodeStatus::CorruptWire);

    InodeRecord badRec = rec;
    badRec.mode        = 0x1000U;
    EXPECT_EQ(encodeInode(badRec, wire), InodeStatus::InvalidArgs);
    EXPECT_EQ(kInodeMagic, 0x4944494EU);

    badRec              = rec;
    badRec.inlineLength = static_cast<uint16_t>(kMaxInlineBytes + 1U);
    EXPECT_FALSE(isValidInodeRecord(badRec));
}

TEST(Phase005Unit, DirectoryBTreeHashLookupCollisionAndInvalidNames)
{
    EXPECT_FALSE(isValidEntryName(nullptr, 1U));
    EXPECT_FALSE(isValidEntryName("", 0U));
    EXPECT_FALSE(isValidEntryName(".", 1U));
    EXPECT_FALSE(isValidEntryName("..", 2U));
    EXPECT_FALSE(isValidEntryName("a/b", 3U));
    const char withNull[3] = { 'a', '\0', 'b' };
    EXPECT_FALSE(isValidEntryName(withNull, 3U));
    char longName[kMaxNameBytes + 2U];
    std::memset(longName, 'x', sizeof(longName));
    EXPECT_FALSE(isValidEntryName(longName, kMaxNameBytes + 1U));
    EXPECT_TRUE(isValidEntryName(longName, kMaxNameBytes));
    EXPECT_EQ(hashEntryName("a/b", 3U), 0ULL);

    DirectoryBTree dir { InodeId { 1ULL }, 1ULL, 0U, { } };
    EXPECT_EQ(insertDirEntry(dir, "bad/name", 8U, InodeId { 2ULL }, PosixNodeKind::Regular), DirStatus::InvalidName);
    ASSERT_EQ(insertDirEntry(dir, "alpha.txt", 9U, InodeId { 10ULL }, PosixNodeKind::Regular), DirStatus::Ok);
    EXPECT_EQ(
        insertDirEntry(dir, "alpha.txt", 9U, InodeId { 11ULL }, PosixNodeKind::Regular), DirStatus::AlreadyExists);
    ASSERT_EQ(insertDirEntry(dir, "alpha.bin", 9U, InodeId { 12ULL }, PosixNodeKind::Regular), DirStatus::Ok);

    // Force a simulated hash collision on slot 0 to verify exact raw-name disambiguation.
    dir.entries[0].nameHash = hashEntryName("alpha.bin", 9U);
    DirEntry hit { };
    ASSERT_EQ(lookupDirEntry(dir, "alpha.bin", 9U, hit), DirStatus::Ok);
    EXPECT_EQ(hit.targetInode.value, 12ULL);
    EXPECT_EQ(lookupDirEntry(dir, "missing", 7U, hit), DirStatus::NotFound);
    EXPECT_EQ(lookupDirEntry(dir, "/", 1U, hit), DirStatus::InvalidName);

    // Restore true hash and test wire encode/decode round-trip.
    dir.entries[0].nameHash = hashEntryName("alpha.txt", 9U);
    uint8_t wire[kDirEntryWireBytes] { };
    ASSERT_EQ(encodeDirEntry(dir.entries[0], wire), DirStatus::Ok);
    DirEntry wireOut { };
    ASSERT_EQ(decodeDirEntry(wire, wireOut), DirStatus::Ok);
    EXPECT_EQ(wireOut.targetInode.value, 10ULL);
    EXPECT_EQ(std::strcmp(wireOut.name, "alpha.txt"), 0);

    uint8_t badWire[kDirEntryWireBytes] { };
    std::memcpy(badWire, wire, kDirEntryWireBytes);
    badWire[kDirEntryDigestOffset] ^= 0xFFU;
    EXPECT_EQ(decodeDirEntry(badWire, wireOut), DirStatus::CorruptWire);

    DirEntry badEntry { };
    EXPECT_EQ(encodeDirEntry(badEntry, wire), DirStatus::InvalidName);

    DirEntry removed { };
    EXPECT_EQ(removeDirEntry(dir, "alpha.txt", 9U, &removed), DirStatus::Ok);
    EXPECT_EQ(removed.targetInode.value, 10ULL);
    EXPECT_EQ(removeDirEntry(dir, "alpha.txt", 9U, nullptr), DirStatus::NotFound);
    EXPECT_EQ(removeDirEntry(dir, "a/b", 3U, nullptr), DirStatus::InvalidName);

    // Fill directory to verify DirectoryFull.
    DirectoryBTree full { InodeId { 1ULL }, 1ULL, 0U, { } };
    for (size_t i = 0U; i < kMaxDirectoryEntries; ++i) {
        char nm[8];
        nm[0] = 'f';
        nm[1] = static_cast<char>('a' + (i / 26U));
        nm[2] = static_cast<char>('a' + (i % 26U));
        nm[3] = '\0';
        ASSERT_EQ(insertDirEntry(full, nm, 3U, InodeId { i + 2ULL }, PosixNodeKind::Regular), DirStatus::Ok);
    }
    EXPECT_EQ(
        insertDirEntry(full, "overflow", 8U, InodeId { 999ULL }, PosixNodeKind::Regular), DirStatus::DirectoryFull);
}

TEST(Phase005Unit, FileExtentMapInlineSparseHolesAndStreamIo)
{
    InodeRecord inode = makeRegularInode(5ULL, 1ULL);
    FileExtentMap map { };
    const uint8_t msg[] = "IronDuke";
    EXPECT_EQ(storeInlinePayload(inode, map, nullptr, 4U), ExtentMapStatus::InvalidArgs);
    ASSERT_EQ(storeInlinePayload(inode, map, msg, 8U), ExtentMapStatus::Ok);
    EXPECT_TRUE(map.isInline);
    EXPECT_TRUE(lookupLogicalBlock(map, 0ULL).isInline);
    EXPECT_TRUE(lookupLogicalBlock(map, 1ULL).isHole);

    uint8_t out[16] { };
    ASSERT_EQ(readInlineOrExtent(map, 0ULL, out, 8U), ExtentMapStatus::Ok);
    EXPECT_EQ(std::memcmp(out, "IronDuke", 8U), 0);
    EXPECT_EQ(readInlineOrExtent(map, 4ULL, out, 8U), ExtentMapStatus::OutOfBounds);
    EXPECT_EQ(readInlineOrExtent(map, 0ULL, nullptr, 1U), ExtentMapStatus::InvalidArgs);

    // Promote past 256 B via positional write across a sparse hole at block 2.
    auto pool = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 1ULL), AllocStatus::Ok);
    FileStreamContext ctx { pool.get(), &alloc, 2ULL };

    const uint8_t tail[] = "SPARSE";
    const NanoTimestamp t1 { 2000LL, 100U, 0U };
    const IoResult wr = pwriteStream(ctx, inode, map, 8192ULL, tail, 6U, t1);
    ASSERT_EQ(wr.status, StreamStatus::Ok);
    EXPECT_EQ(wr.newByteLength, 8198ULL);
    EXPECT_FALSE(map.isInline);
    EXPECT_EQ(inode.modifyTime.seconds, 2000LL);

    // Inline bytes 0..7 must survive promotion when writing past block 0.
    uint8_t headOut[8] { };
    ASSERT_EQ(preadStream(*pool, inode, map, 0ULL, headOut, 8U, t1).status, StreamStatus::Ok);
    EXPECT_EQ(std::memcmp(headOut, "IronDuke", 8U), 0);

    // External blocks must report ExternalBlockRequired and zero outBuf via readInlineOrExtent.
    uint8_t extScratch[8];
    std::memset(extScratch, 0xEE, sizeof(extScratch));
    EXPECT_EQ(readInlineOrExtent(map, 0ULL, extScratch, 8U), ExtentMapStatus::ExternalBlockRequired);
    EXPECT_EQ(extScratch[0], 0U);
    EXPECT_EQ(extScratch[7], 0U);

    // Block 1 is an unmapped sparse hole -> reads must return zero bytes.
    uint8_t holeBuf[8];
    std::memset(holeBuf, 0xCC, sizeof(holeBuf));
    const NanoTimestamp t2 { 2001LL, 200U, 0U };
    const IoResult rdHole = preadStream(*pool, inode, map, 4096ULL, holeBuf, 8U, t2);
    ASSERT_EQ(rdHole.status, StreamStatus::Ok);
    EXPECT_EQ(rdHole.bytesTransferred, 8U);
    for (uint8_t b : holeBuf) {
        EXPECT_EQ(b, 0U);
    }
    EXPECT_EQ(inode.accessTime.seconds, 2001LL);

    // Append and verify bytes at EOF.
    const uint8_t extra[] = "!";
    const IoResult ap     = appendStream(ctx, inode, map, extra, 1U, t2);
    ASSERT_EQ(ap.status, StreamStatus::Ok);
    EXPECT_EQ(ap.newByteLength, 8199ULL);

    uint8_t tailOut[7] { };
    ASSERT_EQ(preadStream(*pool, inode, map, 8192ULL, tailOut, 7U, t2).status, StreamStatus::Ok);
    EXPECT_EQ(std::memcmp(tailOut, "SPARSE!", 7U), 0);

    // Inline write within 256 B stays inline; truncate shrinks cleanly.
    InodeRecord small = makeRegularInode(6ULL, 1ULL);
    FileExtentMap smap { };
    ASSERT_EQ(pwriteStream(ctx, small, smap, 0ULL, msg, 8U, t1).status, StreamStatus::Ok);
    EXPECT_TRUE(smap.isInline);
    ASSERT_EQ(truncateStream(ctx, small, smap, 4ULL, t2).status, StreamStatus::Ok);
    EXPECT_EQ(small.byteLength, 4ULL);
    ctx.nextGeneration = 3ULL;
    ASSERT_EQ(truncateStream(ctx, inode, map, 100ULL, t2).status, StreamStatus::Ok);
    EXPECT_EQ(map.extentCount, 1U);
    ctx.nextGeneration = 4ULL;
    ASSERT_EQ(truncateStream(ctx, inode, map, 0ULL, t2).status, StreamStatus::Ok);
    EXPECT_EQ(map.extentCount, 0U);

    // Growing an empty inline file past 256 B switches cleanly out of inline mode.
    InodeRecord emptyFile = makeRegularInode(7ULL, 1ULL);
    FileExtentMap emap { };
    ASSERT_EQ(truncateStream(ctx, emptyFile, emap, 1024ULL, t2).status, StreamStatus::Ok);
    EXPECT_FALSE(emap.isInline);
    EXPECT_FALSE(emptyFile.hasInlineData);

    // Multi-block CoW overwrite splits middle, prefix, and suffix cleanly; truncate trims straddling extent.
    FileExtentMap splitMap { };
    ASSERT_EQ(bindBlockExtent(splitMap, 10ULL, { 50ULL, 4ULL }, true), ExtentMapStatus::Ok);
    ASSERT_EQ(bindBlockExtent(splitMap, 11ULL, { 80ULL, 1ULL }, false), ExtentMapStatus::Ok);
    EXPECT_EQ(splitMap.extentCount, 3U);
    EXPECT_EQ(lookupLogicalBlock(splitMap, 10ULL).physicalBlock, 50ULL);
    EXPECT_EQ(lookupLogicalBlock(splitMap, 11ULL).physicalBlock, 80ULL);
    EXPECT_EQ(lookupLogicalBlock(splitMap, 12ULL).physicalBlock, 52ULL);
    EXPECT_EQ(lookupLogicalBlock(splitMap, 13ULL).physicalBlock, 53ULL);
    EXPECT_EQ(bindBlockExtent(splitMap, 12ULL, { 90ULL, 1ULL }, false), ExtentMapStatus::Ok);
    EXPECT_EQ(lookupLogicalBlock(splitMap, 13ULL).physicalBlock, 53ULL);
    EXPECT_EQ(bindBlockExtent(splitMap, 13ULL, { 91ULL, 1ULL }, false), ExtentMapStatus::Ok);
    EXPECT_EQ(lookupLogicalBlock(splitMap, 13ULL).physicalBlock, 91ULL);
    ASSERT_EQ(bindBlockExtent(splitMap, 20ULL, { 100ULL, 4ULL }, false), ExtentMapStatus::Ok);
    truncateExtentMap(splitMap, 22ULL * 4096ULL);
    EXPECT_FALSE(lookupLogicalBlock(splitMap, 21ULL).isHole);
    EXPECT_TRUE(lookupLogicalBlock(splitMap, 22ULL).isHole);

    // Repeated unshared overwrites reclaim StreamDataPool slots without exhausting 128-slot pool.
    auto recyclePool = std::make_unique<StreamDataPool>();
    ExtentAllocator recycleAlloc { };
    ASSERT_EQ(initExtentAllocator(recycleAlloc, 512ULL, 1ULL), AllocStatus::Ok);
    FileStreamContext rctx { recyclePool.get(), &recycleAlloc, 2ULL };
    InodeRecord rwInode = makeRegularInode(8ULL, 1ULL);
    FileExtentMap rwMap { };
    uint8_t big[300] { };
    std::memset(big, 0x11, sizeof(big));
    ASSERT_EQ(pwriteStream(rctx, rwInode, rwMap, 0ULL, big, sizeof(big), t1).status, StreamStatus::Ok);
    for (uint64_t iter = 0ULL; iter < 200ULL; ++iter) {
        rctx.nextGeneration = 3ULL + iter;
        const uint8_t b     = static_cast<uint8_t>(iter & 0xFFU);
        ASSERT_EQ(pwriteStream(rctx, rwInode, rwMap, 0ULL, &b, 1U, t1).status, StreamStatus::Ok);
    }
    EXPECT_EQ(recyclePool->count, 1U);

    // Reject non-regular inodes and invalid extent binds.
    InodeRecord dirNode = makeRegularInode(9ULL, 1ULL);
    dirNode.kind        = PosixNodeKind::Directory;
    EXPECT_EQ(truncateStream(ctx, dirNode, map, 0ULL, t1).status, StreamStatus::NotRegularFile);
    EXPECT_EQ(preadStream(*pool, dirNode, map, 0ULL, out, 1U, t1).status, StreamStatus::NotRegularFile);
    EXPECT_EQ(pwriteStream(ctx, dirNode, map, 0ULL, msg, 1U, t1).status, StreamStatus::NotRegularFile);
    EXPECT_EQ(bindBlockExtent(map, 0ULL, { 18ULL, 0ULL }, false), ExtentMapStatus::InvalidArgs);
    EXPECT_EQ(bindBlockExtent(map, UINT64_MAX, { 18ULL, 2ULL }, false), ExtentMapStatus::InvalidArgs);
    FileExtentMap fullMap { };
    for (size_t i = 0U; i < kMaxFileExtents; ++i) {
        ASSERT_EQ(bindBlockExtent(fullMap, i, { 18ULL + i, 1ULL }, false), ExtentMapStatus::Ok);
    }
    EXPECT_EQ(bindBlockExtent(fullMap, 999ULL, { 200ULL, 1ULL }, false), ExtentMapStatus::MapFull);
}

TEST(Phase005Unit, PathResolverNormalisationChrootAndEloop)
{
    char norm[kMaxPathBytes] { };
    size_t normLen = 0U;
    ASSERT_EQ(normalisePath("///a//./b/../c/../../d", 22U, norm, normLen), PathStatus::Ok);
    EXPECT_STREQ(norm, "/d");
    EXPECT_EQ(normLen, 2U);
    EXPECT_EQ(normalisePath("", 0U, norm, normLen), PathStatus::InvalidPath);
    const char embNull[3] = { '/', '\0', 'a' };
    EXPECT_EQ(normalisePath(embNull, 3U, norm, normLen), PathStatus::InvalidPath);

    auto view                     = std::make_unique<PathNamespaceView>();
    view->chrootInode             = InodeId { 1ULL };
    view->rootSubvolumeId         = 1ULL;
    view->dirCount                = 2U;
    view->directories[0].dirInode = InodeId { 1ULL };
    view->directories[1].dirInode = InodeId { 2ULL };
    ASSERT_EQ(
        insertDirEntry(view->directories[0], "etc", 3U, InodeId { 2ULL }, PosixNodeKind::Directory), DirStatus::Ok);
    ASSERT_EQ(
        insertDirEntry(view->directories[1], "conf", 4U, InodeId { 3ULL }, PosixNodeKind::Regular), DirStatus::Ok);
    ASSERT_EQ(
        insertDirEntry(view->directories[0], "loopA", 5U, InodeId { 4ULL }, PosixNodeKind::Symlink), DirStatus::Ok);
    ASSERT_EQ(
        insertDirEntry(view->directories[0], "loopB", 5U, InodeId { 5ULL }, PosixNodeKind::Symlink), DirStatus::Ok);
    ASSERT_EQ(insertDirEntry(view->directories[0], "ok", 2U, InodeId { 6ULL }, PosixNodeKind::Symlink), DirStatus::Ok);
    view->symlinkCount = 3U;
    view->symlinks[0]  = { InodeId { 4ULL }, 1ULL, "/loopB", 6U, true };
    view->symlinks[1]  = { InodeId { 5ULL }, 1ULL, "/loopA", 6U, true };
    view->symlinks[2]  = { InodeId { 6ULL }, 1ULL, "/etc/conf", 9U, true };

    ResolvedPath out { };
    ASSERT_EQ(resolvePath(*view, "/etc/../ok", 10U, out), PathStatus::Ok);
    EXPECT_STREQ(out.canonical, "/etc/conf");
    EXPECT_EQ(out.targetInode.value, 3ULL);
    EXPECT_EQ(out.symlinkHops, 1U);

    EXPECT_EQ(resolvePath(*view, "/loopA", 6U, out), PathStatus::SymlinkLoop);
    EXPECT_EQ(resolvePath(*view, "/missing", 8U, out), PathStatus::NotFound);
    EXPECT_EQ(resolvePath(*view, "/etc/conf/sub", 13U, out), PathStatus::NotDirectory);
    EXPECT_EQ(kMaxSymlinkHops, 40U);

    // POSIX symlink/.. semantics: expand symlink target before collapsing "..".
    auto posixView                     = std::make_unique<PathNamespaceView>();
    posixView->chrootInode             = InodeId { 1ULL };
    posixView->rootSubvolumeId         = 1ULL;
    posixView->dirCount                = 4U;
    posixView->directories[0].dirInode = InodeId { 1ULL };
    posixView->directories[1].dirInode = InodeId { 10ULL };
    posixView->directories[2].dirInode = InodeId { 11ULL };
    posixView->directories[3].dirInode = InodeId { 12ULL };
    ASSERT_EQ(
        insertDirEntry(posixView->directories[0], "a", 1U, InodeId { 10ULL }, PosixNodeKind::Directory), DirStatus::Ok);
    ASSERT_EQ(
        insertDirEntry(posixView->directories[1], "b", 1U, InodeId { 11ULL }, PosixNodeKind::Directory), DirStatus::Ok);
    ASSERT_EQ(insertDirEntry(posixView->directories[0], "link", 4U, InodeId { 20ULL }, PosixNodeKind::Symlink),
        DirStatus::Ok);
    ASSERT_EQ(
        insertDirEntry(posixView->directories[1], "sib", 3U, InodeId { 12ULL }, PosixNodeKind::Regular), DirStatus::Ok);
    // 255 B component must resolve cleanly now that kMaxPathBytes == 512.
    char longName[256] { };
    std::memset(longName, 'n', 255U);
    ASSERT_EQ(insertDirEntry(posixView->directories[0], longName, 255U, InodeId { 30ULL }, PosixNodeKind::Regular),
        DirStatus::Ok);
    posixView->symlinkCount = 2U;
    posixView->symlinks[0]  = { InodeId { 20ULL }, 1ULL, "/a/b", 4U, true };
    // Relative symlink chain pushing canonical output beyond kMaxPathBytes returns PathTooLong safely.
    ASSERT_EQ(insertDirEntry(posixView->directories[1], "deep", 4U, InodeId { 21ULL }, PosixNodeKind::Symlink),
        DirStatus::Ok);
    char longRelTarget[256] { };
    std::memset(longRelTarget, 'x', 200U);
    longRelTarget[200] = '/';
    std::memset(longRelTarget + 201U, 'y', 54U);
    posixView->symlinks[1] = { InodeId { 21ULL }, 1ULL, { }, 255U, true };
    std::memcpy(posixView->symlinks[1].target, longRelTarget, 255U);

    ASSERT_EQ(resolvePath(*posixView, "/link/../sib", 12U, out), PathStatus::Ok);
    EXPECT_STREQ(out.canonical, "/a/sib");
    EXPECT_EQ(out.targetInode.value, 12ULL);

    char longPath[257] { };
    longPath[0] = '/';
    std::memset(longPath + 1U, 'n', 255U);
    ASSERT_EQ(resolvePath(*posixView, longPath, 256U, out), PathStatus::Ok);
    EXPECT_EQ(out.targetInode.value, 30ULL);

    // Oversized input path reports PathTooLong cleanly.
    char hugePath[kMaxPathBytes + 8U] { };
    hugePath[0] = '/';
    std::memset(hugePath + 1U, 'z', kMaxPathBytes + 6U);
    EXPECT_EQ(resolvePath(*posixView, hugePath, kMaxPathBytes + 4U, out), PathStatus::PathTooLong);

    // Relative symlink splicing past kMaxPathBytes reports PathTooLong without OOB write.
    char suffixPath[400] { };
    suffixPath[0] = '/';
    suffixPath[1] = 'a';
    suffixPath[2] = '/';
    suffixPath[3] = 'd';
    suffixPath[4] = 'e';
    suffixPath[5] = 'e';
    suffixPath[6] = 'p';
    suffixPath[7] = '/';
    std::memset(suffixPath + 8U, 's', 300U);
    EXPECT_EQ(resolvePath(*posixView, suffixPath, 308U, out), PathStatus::PathTooLong);
}

TEST(Phase005Integration, CrossSubvolumePortalAndReflinkCowIsolation)
{
    SubvolumePortalTable portals { 0x0000123400000000ULL, { }, 0U };
    const PortalTarget p1 { 1ULL, InodeId { 10ULL }, SubvolumeId { 2ULL }, InodeId { 1ULL }, true };
    const PortalTarget p2 { 2ULL, InodeId { 20ULL }, SubvolumeId { 3ULL }, InodeId { 1ULL }, true };
    ASSERT_EQ(registerPortal(portals, p1), PortalStatus::Ok);
    ASSERT_EQ(registerPortal(portals, p2), PortalStatus::Ok);
    EXPECT_TRUE(isPortalAttachment(portals, 1ULL, InodeId { 10ULL }));

    SubvolumeId dstSub { };
    InodeId dstRoot { };
    ASSERT_EQ(traversePortal(portals, 1ULL, InodeId { 10ULL }, dstSub, dstRoot), PortalStatus::Ok);
    EXPECT_EQ(dstSub.value, 2ULL);
    EXPECT_EQ(dstRoot.value, 1ULL);
    EXPECT_NE(deviceIdForSubvolume(portals.poolSeed, SubvolumeId { 1ULL }),
        deviceIdForSubvolume(portals.poolSeed, SubvolumeId { 2ULL }));
    EXPECT_EQ(removePortal(portals, 2ULL, InodeId { 20ULL }), PortalStatus::Ok);
    EXPECT_EQ(removePortal(portals, 2ULL, InodeId { 20ULL }), PortalStatus::NotFound);

    // Clone a block-backed file across subvolumes and mutate source via CoW without altering clone.
    auto pool = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 128ULL, 1ULL), AllocStatus::Ok);
    FileStreamContext ctx { pool.get(), &alloc, 2ULL };

    InodeRecord src = makeRegularInode(10ULL, 1ULL);
    InodeRecord dst = makeRegularInode(20ULL, 2ULL);
    FileExtentMap srcMap { };
    FileExtentMap dstMap { };
    uint8_t buf[300];
    std::memset(buf, 0x41, sizeof(buf));
    const NanoTimestamp now { 5000LL, 0U, 0U };
    ASSERT_EQ(pwriteStream(ctx, src, srcMap, 0ULL, buf, sizeof(buf), now).status, StreamStatus::Ok);

    const ReflinkResult cloneRes = cloneFileExtents(alloc, src, srcMap, dst, dstMap);
    ASSERT_EQ(cloneRes.status, ReflinkStatus::Ok);
    EXPECT_EQ(cloneRes.blocksCopied, 0ULL);
    EXPECT_EQ(cloneRes.sharedExtentsLinked, 1ULL);
    EXPECT_TRUE(srcMap.extents[0].shared);
    EXPECT_TRUE(dstMap.extents[0].shared);

    // Overwrite byte 0 in source via CoW shadow write; clone keeps original byte 0x41.
    const uint8_t patch = 0x5A;
    ctx.nextGeneration  = 3ULL;
    ASSERT_EQ(pwriteStream(ctx, src, srcMap, 0ULL, &patch, 1U, now).status, StreamStatus::Ok);
    uint8_t srcRead = 0U;
    uint8_t dstRead = 0U;
    ASSERT_EQ(preadStream(*pool, src, srcMap, 0ULL, &srcRead, 1U, now).status, StreamStatus::Ok);
    ASSERT_EQ(preadStream(*pool, dst, dstMap, 0ULL, &dstRead, 1U, now).status, StreamStatus::Ok);
    EXPECT_EQ(srcRead, 0x5A);
    EXPECT_EQ(dstRead, 0x41);
}

TEST(Phase005System, OpenUnlinkedLifecycleAndDeferredOrphanReclaim)
{
    auto ns = std::make_unique<MutableNamespace>();
    initRootNamespace(*ns, 1ULL);

    InodeId fileId { };
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "data.bin", 8U, PosixNodeKind::Regular, fileId), MutationStatus::Ok);
    const size_t fSlot                = findInodeSlot(*ns, fileId);
    ns->inodes[fSlot].openDescriptors = 2U;

    // Hard link raises linkCount to 2; unlinking one keeps it non-orphan.
    ASSERT_EQ(linkNode(*ns, InodeId { 1ULL }, "alias.bin", 9U, fileId), MutationStatus::Ok);
    ASSERT_EQ(unlinkEntry(*ns, InodeId { 1ULL }, "data.bin", 8U), MutationStatus::Ok);
    EXPECT_EQ(ns->inodes[fSlot].inode.linkCount, 1ULL);
    EXPECT_FALSE(ns->inodes[fSlot].orphanPending);

    // Unlinking final name while 2 descriptors stay open marks orphanPending.
    ASSERT_EQ(unlinkEntry(*ns, InodeId { 1ULL }, "alias.bin", 9U), MutationStatus::Ok);
    EXPECT_TRUE(ns->inodes[fSlot].active);
    EXPECT_TRUE(ns->inodes[fSlot].orphanPending);

    bool reclaimed = false;
    EXPECT_EQ(closeDescriptorAndReclaim(*ns, fileId, reclaimed), MutationStatus::StillOpen);
    EXPECT_FALSE(reclaimed);
    EXPECT_TRUE(ns->inodes[fSlot].active);

    EXPECT_EQ(closeDescriptorAndReclaim(*ns, fileId, reclaimed), MutationStatus::Ok);
    EXPECT_TRUE(reclaimed);
    EXPECT_EQ(findInodeSlot(*ns, fileId), 64U);
}

TEST(Phase005Perf, DirectoryLookupAndZeroCopyReflinkScale)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 1ULL), AllocStatus::Ok);
    InodeRecord src = makeRegularInode(100ULL, 1ULL);
    InodeRecord dst = makeRegularInode(200ULL, 2ULL);
    FileExtentMap srcMap { };
    FileExtentMap dstMap { };
    srcMap.isInline = false;
    for (size_t i = 0U; i < 16U; ++i) {
        ExtentRange r { };
        ASSERT_EQ(allocateExtent(alloc, 4ULL, r), AllocStatus::Ok);
        ASSERT_EQ(bindBlockExtent(srcMap, i * 4ULL, r, false), ExtentMapStatus::Ok);
    }
    const ReflinkResult rr = cloneFileExtents(alloc, src, srcMap, dst, dstMap);
    ASSERT_EQ(rr.status, ReflinkStatus::Ok);
    EXPECT_EQ(rr.sharedExtentsLinked, 16ULL);
    EXPECT_EQ(rr.blocksCopied, 0ULL);
}

TEST(Phase005Security, ChrootSymlinkEscapeBlockedAndCrossSubvolumeExdev)
{
    auto view                     = std::make_unique<PathNamespaceView>();
    view->chrootInode             = InodeId { 1ULL };
    view->rootSubvolumeId         = 1ULL;
    view->dirCount                = 1U;
    view->directories[0].dirInode = InodeId { 1ULL };
    ASSERT_EQ(
        insertDirEntry(view->directories[0], "escape", 6U, InodeId { 9ULL }, PosixNodeKind::Symlink), DirStatus::Ok);
    ASSERT_EQ(
        insertDirEntry(view->directories[0], "safe", 4U, InodeId { 10ULL }, PosixNodeKind::Regular), DirStatus::Ok);
    view->symlinkCount = 1U;
    view->symlinks[0]  = { InodeId { 9ULL }, 1ULL, "../../../../safe", 16U, true };

    ResolvedPath out { };
    ASSERT_EQ(resolvePath(*view, "/escape", 7U, out), PathStatus::Ok);
    EXPECT_STREQ(out.canonical, "/safe");
    EXPECT_EQ(out.targetInode.value, 10ULL);

    EXPECT_EQ(checkHardLinkBoundary(SubvolumeId { 1ULL }, SubvolumeId { 1ULL }), PortalStatus::Ok);
    EXPECT_EQ(checkHardLinkBoundary(SubvolumeId { 1ULL }, SubvolumeId { 2ULL }), PortalStatus::CrossDeviceLink);
    EXPECT_EQ(checkHardLinkBoundary(SubvolumeId { 0ULL }, SubvolumeId { 1ULL }), PortalStatus::InvalidArgs);
    EXPECT_EQ(kMaxSubvolumePortals, 32U);
}

TEST(Phase005Fault, RenameCycleRejectedWithTreeIntactAndRollback)
{
    auto ns = std::make_unique<MutableNamespace>();
    initRootNamespace(*ns, 1ULL);

    InodeId dirA { };
    InodeId dirB { };
    InodeId fifo { };
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "dirA", 4U, PosixNodeKind::Directory, dirA), MutationStatus::Ok);
    ASSERT_EQ(createNode(*ns, dirA, "dirB", 4U, PosixNodeKind::Directory, dirB), MutationStatus::Ok);
    ASSERT_EQ(createNode(*ns, dirB, "pipe", 4U, PosixNodeKind::Fifo, fifo), MutationStatus::Ok);

    EXPECT_TRUE(isDirectoryAncestor(*ns, dirA, dirB));
    EXPECT_EQ(renameEntry(*ns, InodeId { 1ULL }, "dirA", dirB, "dirA"), MutationStatus::CycleDetected);
    EXPECT_EQ(unlinkEntry(*ns, dirA, "dirB", 4U), MutationStatus::NotEmpty);
    ASSERT_EQ(renameEntry(*ns, dirB, "pipe", InodeId { 1ULL }, "pipeMoved"), MutationStatus::Ok);
    ASSERT_EQ(unlinkEntry(*ns, dirA, "dirB", 4U), MutationStatus::Ok);

    // Portal cycle detection.
    SubvolumePortalTable portals { 0ULL, { }, 0U };
    ASSERT_EQ(registerPortal(portals, { 1ULL, InodeId { 2ULL }, SubvolumeId { 2ULL }, InodeId { 2ULL }, true }),
        PortalStatus::Ok);
    ASSERT_EQ(registerPortal(portals, { 2ULL, InodeId { 2ULL }, SubvolumeId { 1ULL }, InodeId { 2ULL }, true }),
        PortalStatus::Ok);
    SubvolumeId outS { };
    InodeId outR { };
    EXPECT_EQ(traversePortal(portals, 1ULL, InodeId { 2ULL }, outS, outR), PortalStatus::PortalCycle);

    // Reflink rejects directory node kind and zero inode ID.
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
    InodeRecord dirRec = makeRegularInode(1ULL, 1ULL);
    dirRec.kind        = PosixNodeKind::Directory;
    FileExtentMap m { };
    EXPECT_EQ(cloneFileExtents(alloc, dirRec, m, dirRec, m).status, ReflinkStatus::NotRegularFile);

    InodeRecord zeroRec = makeRegularInode(0ULL, 1ULL);
    EXPECT_EQ(cloneFileExtents(alloc, zeroRec, m, zeroRec, m).status, ReflinkStatus::InvalidArgs);

    // Inline reflink copies inline payload with zero copied blocks.
    InodeRecord inSrc = makeRegularInode(30ULL, 1ULL);
    InodeRecord inDst = makeRegularInode(31ULL, 2ULL);
    FileExtentMap inSrcMap { };
    FileExtentMap inDstMap { };
    const uint8_t tiny[4] = { 'D', 'U', 'K', 'E' };
    ASSERT_EQ(storeInlinePayload(inSrc, inSrcMap, tiny, 4U), ExtentMapStatus::Ok);
    const ReflinkResult inRes = cloneFileExtents(alloc, inSrc, inSrcMap, inDst, inDstMap);
    ASSERT_EQ(inRes.status, ReflinkStatus::Ok);
    EXPECT_EQ(inRes.blocksCopied, 0ULL);
    EXPECT_EQ(std::memcmp(inDstMap.inlineData, tiny, 4U), 0);

    // Reflink rolls back earlier refcount increments when a later extent hits UINT64_MAX.
    ExtentRange e0 { };
    ExtentRange e1 { };
    ASSERT_EQ(allocateExtent(alloc, 1ULL, e0), AllocStatus::Ok);
    ASSERT_EQ(allocateExtent(alloc, 1ULL, e1), AllocStatus::Ok);
    FileExtentMap rbSrcMap { };
    FileExtentMap rbDstMap { };
    rbSrcMap.isInline = false;
    ASSERT_EQ(bindBlockExtent(rbSrcMap, 0ULL, e0, false), ExtentMapStatus::Ok);
    ASSERT_EQ(bindBlockExtent(rbSrcMap, 1ULL, e1, false), ExtentMapStatus::Ok);
    alloc.entries[1].refCount = UINT64_MAX;
    InodeRecord rbSrc         = makeRegularInode(40ULL, 1ULL);
    InodeRecord rbDst         = makeRegularInode(41ULL, 2ULL);
    EXPECT_EQ(cloneFileExtents(alloc, rbSrc, rbSrcMap, rbDst, rbDstMap).status, ReflinkStatus::ExtentError);
    EXPECT_EQ(alloc.entries[0].refCount, 1ULL);
}

TEST(Phase005Integration, ShadowBTreeDirectory64BitPortalAndAtomicRename)
{
    // 1. DirectoryBTree backed by cow::ShadowBTree handles > 64 entries.
    struct RamDisk {
        std::vector<BlockBuffer> blocks;
        bool readBlock(uint64_t idx, BlockBuffer& dst) const noexcept
        {
            if (idx >= blocks.size()) {
                return false;
            }
            dst = blocks[idx];
            return true;
        }
        bool writeBlock(uint64_t idx, const BlockBuffer& src) noexcept
        {
            if (idx >= blocks.size()) {
                return false;
            }
            blocks[idx] = src;
            return true;
        }
    };
    auto ram = std::make_unique<RamDisk>();
    ram->blocks.resize(4096U);
    auto store        = std::make_unique<ironduke::cow::ShadowBlockStore>();
    store->deviceCtx  = ram.get();
    store->deviceRead = [](void* c, uint64_t idx, BlockBuffer& dst) noexcept -> bool {
        return static_cast<RamDisk*>(c)->readBlock(idx, dst);
    };
    store->deviceWrite = [](void* c, uint64_t idx, const BlockBuffer& src) noexcept -> bool {
        return static_cast<RamDisk*>(c)->writeBlock(idx, src);
    };
    ExtentAllocator dAlloc { };
    ASSERT_EQ(initExtentAllocator(dAlloc, 4096ULL, 0ULL), AllocStatus::Ok);
    ironduke::cow::ShadowMutationContext dCtx { store.get(), &dAlloc, 0ULL, 1ULL, nullptr, false };
    DirectoryBTree bigDir { };
    bigDir.shadowCtx = &dCtx;
    for (uint32_t i = 0U; i < 100U; ++i) {
        char nm[16] { };
        nm[0] = 'f';
        nm[1] = static_cast<char>('0' + (i / 10U));
        nm[2] = static_cast<char>('0' + (i % 10U));
        ASSERT_EQ(insertDirEntry(bigDir, nm, 3U, InodeId { 10ULL + i }, PosixNodeKind::Regular), DirStatus::Ok);
    }
    EXPECT_EQ(bigDir.count, 100U);
    DirEntry hit { };
    ASSERT_EQ(lookupDirEntry(bigDir, "f73", 3U, hit), DirStatus::Ok);
    EXPECT_EQ(hit.targetInode.value, 83ULL);
    ASSERT_EQ(removeDirEntry(bigDir, "f73", 3U, &hit), DirStatus::Ok);
    EXPECT_EQ(lookupDirEntry(bigDir, "f73", 3U, hit), DirStatus::NotFound);
    EXPECT_EQ(bigDir.count, 99U);

    // 2. deviceIdForSubvolume preserves uniqueness across upper 32 bits of SubvolumeId.
    const uint64_t devLo = deviceIdForSubvolume(0x1234ULL, SubvolumeId { 1ULL });
    const uint64_t devHi = deviceIdForSubvolume(0x1234ULL, SubvolumeId { (1ULL << 32U) + 1ULL });
    EXPECT_NE(devLo, devHi);
    EXPECT_EQ(devLo & ironduke::posix::kDeviceIdPrefix, ironduke::posix::kDeviceIdPrefix);
    EXPECT_EQ(devHi & ironduke::posix::kDeviceIdPrefix, ironduke::posix::kDeviceIdPrefix);

    // 3. Reclaimed inode slots are zeroed and atomic rename replaces targets + updates parent linkCount.
    auto ns = std::make_unique<MutableNamespace>();
    initRootNamespace(*ns, 1ULL);
    InodeId f1 { };
    InodeId f2 { };
    InodeId d1 { };
    InodeId d2 { };
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "f1", 2U, PosixNodeKind::Regular, f1), MutationStatus::Ok);
    const size_t s1                     = findInodeSlot(*ns, f1);
    ns->inodes[s1].inode.mode           = 0x01EDULL;
    ns->inodes[s1].inode.inlineBytes[0] = 0xAAU;
    ASSERT_EQ(unlinkEntry(*ns, InodeId { 1ULL }, "f1", 2U), MutationStatus::Ok);
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "f1new", 5U, PosixNodeKind::Regular, f1), MutationStatus::Ok);
    const size_t s1New = findInodeSlot(*ns, f1);
    EXPECT_EQ(ns->inodes[s1New].inode.mode, 0x01A4U);
    EXPECT_EQ(ns->inodes[s1New].inode.inlineBytes[0], 0U);

    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "f2", 2U, PosixNodeKind::Regular, f2), MutationStatus::Ok);
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "d1", 2U, PosixNodeKind::Directory, d1), MutationStatus::Ok);
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "d2", 2U, PosixNodeKind::Directory, d2), MutationStatus::Ok);
    // Atomic file-over-file rename replacement.
    ASSERT_EQ(renameEntry(*ns, InodeId { 1ULL }, "f1new", InodeId { 1ULL }, "f2"), MutationStatus::Ok);
    EXPECT_EQ(findInodeSlot(*ns, f2), ironduke::posix::kMaxMutableNodes);
    // Kind mismatch rejected; cross-directory move updates parent link counts.
    EXPECT_EQ(renameEntry(*ns, InodeId { 1ULL }, "f2", InodeId { 1ULL }, "d1"), MutationStatus::InvalidArgs);
    const uint64_t rootLinksBefore = ns->inodes[findInodeSlot(*ns, InodeId { 1ULL })].inode.linkCount;
    const uint64_t d2LinksBefore   = ns->inodes[findInodeSlot(*ns, d2)].inode.linkCount;
    ASSERT_EQ(renameEntry(*ns, InodeId { 1ULL }, "d1", d2, "d1Moved"), MutationStatus::Ok);
    EXPECT_EQ(ns->inodes[findInodeSlot(*ns, InodeId { 1ULL })].inode.linkCount, rootLinksBefore - 1ULL);
    EXPECT_EQ(ns->inodes[findInodeSlot(*ns, d2)].inode.linkCount, d2LinksBefore + 1ULL);
    // Replacing a non-empty directory fails with NotEmpty.
    InodeId d3 { };
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "d3", 2U, PosixNodeKind::Directory, d3), MutationStatus::Ok);
    EXPECT_EQ(renameEntry(*ns, InodeId { 1ULL }, "d3", InodeId { 1ULL }, "d2"), MutationStatus::NotEmpty);
}

struct FaultingRamDisk {
    std::vector<BlockBuffer> blocks;
    size_t writeCalls { 0U };
    size_t failOnWriteCall { 0U };
    size_t faultsFired { 0U };

    bool readBlock(uint64_t idx, BlockBuffer& dst) const noexcept
    {
        if (idx >= blocks.size()) {
            return false;
        }
        dst = blocks[idx];
        return true;
    }

    bool writeBlock(uint64_t idx, const BlockBuffer& src) noexcept
    {
        if (idx >= blocks.size()) {
            return false;
        }
        ++writeCalls;
        if ((failOnWriteCall != 0U) && (writeCalls == failOnWriteCall)) {
            ++faultsFired;
            return false;
        }
        blocks[idx] = src;
        return true;
    }

    void resetCounters() noexcept
    {
        writeCalls      = 0U;
        failOnWriteCall = 0U;
        faultsFired     = 0U;
    }
};

struct ShadowDirFixture {
    std::unique_ptr<FaultingRamDisk> ram;
    std::unique_ptr<ironduke::cow::ShadowBlockStore> store;
    ExtentAllocator alloc { };
    ironduke::cow::ShadowMutationContext ctx { };
    std::unique_ptr<MutableNamespace> ns;

    ShadowDirFixture()
        : ram(std::make_unique<FaultingRamDisk>())
        , store(std::make_unique<ironduke::cow::ShadowBlockStore>())
        , ns(std::make_unique<MutableNamespace>())
    {
        ram->blocks.resize(4096U);
        store->deviceCtx  = ram.get();
        store->deviceRead = [](void* c, uint64_t idx, BlockBuffer& dst) noexcept -> bool {
            return static_cast<FaultingRamDisk*>(c)->readBlock(idx, dst);
        };
        store->deviceWrite = [](void* c, uint64_t idx, const BlockBuffer& src) noexcept -> bool {
            return static_cast<FaultingRamDisk*>(c)->writeBlock(idx, src);
        };
        EXPECT_EQ(initExtentAllocator(alloc, 4096ULL, 0ULL), AllocStatus::Ok);
        ctx.store               = store.get();
        ctx.allocator           = &alloc;
        ctx.committedGeneration = 0ULL;
        ctx.nextGeneration      = 1ULL;
        ctx.batch               = nullptr;
        ctx.retireReplacedNodes = true;
        initRootNamespace(*ns, 1ULL);
        ns->dirs[0].shadowCtx = &ctx;
    }
};

TEST(Phase005Fault, FailedUnlinkPreservesInodeAndCounts)
{
    enum class CaseKind : uint8_t { LastLink, SecondHardLink, OpenDescriptor, EmptyDirectory };
    const CaseKind cases[4] = {
        CaseKind::LastLink,
        CaseKind::SecondHardLink,
        CaseKind::OpenDescriptor,
        CaseKind::EmptyDirectory,
    };

    for (CaseKind kind : cases) {
        auto setup = [&](ShadowDirFixture& fx, InodeId& outTarget, const char*& outName, size_t& outLen) {
            InodeId anchor { };
            ASSERT_EQ(
                createNode(*fx.ns, InodeId { 1ULL }, "anchor", 6U, PosixNodeKind::Regular, anchor), MutationStatus::Ok);
            if (kind == CaseKind::EmptyDirectory) {
                outName = "emptyDir";
                outLen  = 8U;
                ASSERT_EQ(createNode(*fx.ns, InodeId { 1ULL }, outName, outLen, PosixNodeKind::Directory, outTarget),
                    MutationStatus::Ok);
                return;
            }
            outName = "target";
            outLen  = 6U;
            ASSERT_EQ(createNode(*fx.ns, InodeId { 1ULL }, outName, outLen, PosixNodeKind::Regular, outTarget),
                MutationStatus::Ok);
            const size_t tSlot = findInodeSlot(*fx.ns, outTarget);
            ASSERT_LT(tSlot, ironduke::posix::kMaxMutableNodes);
            if (kind == CaseKind::SecondHardLink) {
                ASSERT_EQ(linkNode(*fx.ns, InodeId { 1ULL }, "alias", 5U, outTarget), MutationStatus::Ok);
            } else if (kind == CaseKind::OpenDescriptor) {
                fx.ns->inodes[tSlot].openDescriptors = 1U;
            }
        };

        // Pass 0: count write calls on a clean unlink.
        size_t totalWrites = 0U;
        {
            ShadowDirFixture fx;
            InodeId target { };
            const char* name = nullptr;
            size_t len       = 0U;
            setup(fx, target, name, len);
            fx.ram->resetCounters();
            ASSERT_EQ(unlinkEntry(*fx.ns, InodeId { 1ULL }, name, len), MutationStatus::Ok);
            totalWrites = fx.ram->writeCalls;
            ASSERT_GT(totalWrites, 0U);
        }

        // Fail at each write call N in 1..totalWrites from a fresh fixture.
        for (size_t failAt = 1U; failAt <= totalWrites; ++failAt) {
            ShadowDirFixture fx;
            InodeId target { };
            const char* name = nullptr;
            size_t len       = 0U;
            setup(fx, target, name, len);
            const size_t tSlot          = findInodeSlot(*fx.ns, target);
            const uint64_t tLinksBefore = fx.ns->inodes[tSlot].inode.linkCount;
            const bool tActiveBefore    = fx.ns->inodes[tSlot].active;
            const bool tOrphanBefore    = fx.ns->inodes[tSlot].orphanPending;
            const uint64_t pLinksBefore = fx.ns->inodes[0].inode.linkCount;
            const size_t dirCountBefore = fx.ns->dirs[0].count;

            fx.ram->resetCounters();
            fx.ram->failOnWriteCall = failAt;
            const MutationStatus rc = unlinkEntry(*fx.ns, InodeId { 1ULL }, name, len);
            EXPECT_EQ(fx.ram->faultsFired, 1U);
            EXPECT_NE(rc, MutationStatus::Ok);

            // Name must still resolve to the same live inode with unchanged counts.
            DirEntry resolved { };
            ASSERT_EQ(lookupDirEntry(fx.ns->dirs[0], name, len, resolved), DirStatus::Ok);
            EXPECT_EQ(resolved.targetInode.value, target.value);
            EXPECT_EQ(findInodeSlot(*fx.ns, target), tSlot);
            EXPECT_EQ(fx.ns->inodes[tSlot].active, tActiveBefore);
            EXPECT_EQ(fx.ns->inodes[tSlot].orphanPending, tOrphanBefore);
            EXPECT_EQ(fx.ns->inodes[tSlot].inode.linkCount, tLinksBefore);
            EXPECT_EQ(fx.ns->inodes[0].inode.linkCount, pLinksBefore);
            EXPECT_EQ(fx.ns->dirs[0].count, dirCountBefore);

            // Retry cleanly and verify exactly one decrement or deferred orphan reclamation.
            fx.ram->resetCounters();
            ASSERT_EQ(unlinkEntry(*fx.ns, InodeId { 1ULL }, name, len), MutationStatus::Ok);
            EXPECT_EQ(lookupDirEntry(fx.ns->dirs[0], name, len, resolved), DirStatus::NotFound);
            EXPECT_EQ(fx.ns->dirs[0].count, dirCountBefore - 1U);
            if (kind == CaseKind::LastLink) {
                EXPECT_EQ(findInodeSlot(*fx.ns, target), ironduke::posix::kMaxMutableNodes);
                EXPECT_EQ(fx.ns->inodes[0].inode.linkCount, pLinksBefore);
            } else if (kind == CaseKind::SecondHardLink) {
                EXPECT_EQ(findInodeSlot(*fx.ns, target), tSlot);
                EXPECT_EQ(fx.ns->inodes[tSlot].inode.linkCount, 1ULL);
                EXPECT_FALSE(fx.ns->inodes[tSlot].orphanPending);
            } else if (kind == CaseKind::OpenDescriptor) {
                EXPECT_TRUE(fx.ns->inodes[tSlot].active);
                EXPECT_TRUE(fx.ns->inodes[tSlot].orphanPending);
                EXPECT_EQ(fx.ns->inodes[tSlot].inode.linkCount, 0ULL);
            } else {
                EXPECT_EQ(findInodeSlot(*fx.ns, target), ironduke::posix::kMaxMutableNodes);
                EXPECT_EQ(fx.ns->inodes[0].inode.linkCount, pLinksBefore - 1ULL);
            }
        }
    }
}

TEST(Phase005Fault, RenameAtomicStagingAndFaultRollback)
{
    enum class RenameCase : uint8_t {
        SameParentMove,
        CrossParentMove,
        ReplaceOpenFile,
        ReplaceEmptyDir,
    };
    const RenameCase cases[4] = {
        RenameCase::SameParentMove,
        RenameCase::CrossParentMove,
        RenameCase::ReplaceOpenFile,
        RenameCase::ReplaceEmptyDir,
    };

    auto setupCase = [](ShadowDirFixture& fx, RenameCase kind, InodeId& sDir, const char*& sName, InodeId& dDir,
                         const char*& dName, InodeId& movedId, InodeId& collideId) {
        sDir      = InodeId { 1ULL };
        dDir      = InodeId { 1ULL };
        sName     = "src";
        dName     = "dst";
        movedId   = InodeId { 0ULL };
        collideId = InodeId { 0ULL };
        InodeId anchor { };
        ASSERT_EQ(
            createNode(*fx.ns, InodeId { 1ULL }, "anchor", 6U, PosixNodeKind::Regular, anchor), MutationStatus::Ok);
        if (kind == RenameCase::SameParentMove) {
            ASSERT_EQ(createNode(*fx.ns, sDir, sName, 3U, PosixNodeKind::Regular, movedId), MutationStatus::Ok);
        } else if (kind == RenameCase::CrossParentMove) {
            ASSERT_EQ(
                createNode(*fx.ns, InodeId { 1ULL }, "sub", 3U, PosixNodeKind::Directory, dDir), MutationStatus::Ok);
            const size_t dSlot           = findInodeSlot(*fx.ns, dDir);
            fx.ns->dirs[dSlot].shadowCtx = &fx.ctx;
            InodeId subAnchor { };
            ASSERT_EQ(createNode(*fx.ns, dDir, "subAnchor", 9U, PosixNodeKind::Regular, subAnchor), MutationStatus::Ok);
            ASSERT_EQ(createNode(*fx.ns, sDir, sName, 3U, PosixNodeKind::Regular, movedId), MutationStatus::Ok);
        } else if (kind == RenameCase::ReplaceOpenFile) {
            ASSERT_EQ(createNode(*fx.ns, sDir, sName, 3U, PosixNodeKind::Regular, movedId), MutationStatus::Ok);
            ASSERT_EQ(createNode(*fx.ns, dDir, dName, 3U, PosixNodeKind::Regular, collideId), MutationStatus::Ok);
            const size_t cSlot                   = findInodeSlot(*fx.ns, collideId);
            fx.ns->inodes[cSlot].openDescriptors = 1U;
        } else {
            ASSERT_EQ(
                createNode(*fx.ns, InodeId { 1ULL }, "sub", 3U, PosixNodeKind::Directory, dDir), MutationStatus::Ok);
            const size_t dSlot           = findInodeSlot(*fx.ns, dDir);
            fx.ns->dirs[dSlot].shadowCtx = &fx.ctx;
            ASSERT_EQ(createNode(*fx.ns, sDir, sName, 3U, PosixNodeKind::Directory, movedId), MutationStatus::Ok);
            ASSERT_EQ(createNode(*fx.ns, dDir, dName, 3U, PosixNodeKind::Directory, collideId), MutationStatus::Ok);
        }
    };

    for (RenameCase kind : cases) {
        size_t totalWrites = 0U;
        {
            ShadowDirFixture fx;
            InodeId sDir { };
            InodeId dDir { };
            InodeId movedId { };
            InodeId collideId { };
            const char* sName = nullptr;
            const char* dName = nullptr;
            setupCase(fx, kind, sDir, sName, dDir, dName, movedId, collideId);
            fx.ram->resetCounters();
            ASSERT_EQ(renameEntry(*fx.ns, sDir, sName, dDir, dName), MutationStatus::Ok);
            totalWrites = fx.ram->writeCalls;
            ASSERT_GT(totalWrites, 0U);
        }

        for (size_t failAt = 1U; failAt <= totalWrites; ++failAt) {
            ShadowDirFixture fx;
            InodeId sDir { };
            InodeId dDir { };
            InodeId movedId { };
            InodeId collideId { };
            const char* sName = nullptr;
            const char* dName = nullptr;
            setupCase(fx, kind, sDir, sName, dDir, dName, movedId, collideId);

            const size_t sSlot          = findInodeSlot(*fx.ns, sDir);
            const size_t dSlot          = findInodeSlot(*fx.ns, dDir);
            const size_t mSlot          = findInodeSlot(*fx.ns, movedId);
            const size_t cSlot          = (collideId.value != 0ULL) ? findInodeSlot(*fx.ns, collideId) : 64U;
            const size_t sCountBefore   = fx.ns->dirs[sSlot].count;
            const size_t dCountBefore   = fx.ns->dirs[dSlot].count;
            const uint64_t sLinksBefore = fx.ns->inodes[sSlot].inode.linkCount;
            const uint64_t dLinksBefore = fx.ns->inodes[dSlot].inode.linkCount;
            const InodeId mParentBefore = fx.ns->inodes[mSlot].parentDir;
            const uint64_t mLinksBefore = fx.ns->inodes[mSlot].inode.linkCount;
            const uint64_t freeBefore   = ironduke::cow::freeBlockCount(fx.alloc);
            const uint64_t cLinksBefore = (cSlot < 64U) ? fx.ns->inodes[cSlot].inode.linkCount : 0ULL;
            const bool cActiveBefore    = (cSlot < 64U) ? fx.ns->inodes[cSlot].active : false;
            const bool cOrphanBefore    = (cSlot < 64U) ? fx.ns->inodes[cSlot].orphanPending : false;
            const InodeId cParentBefore = (cSlot < 64U) ? fx.ns->inodes[cSlot].parentDir : InodeId { 0ULL };

            fx.ram->resetCounters();
            fx.ram->failOnWriteCall = failAt;
            const MutationStatus rc = renameEntry(*fx.ns, sDir, sName, dDir, dName);
            EXPECT_EQ(fx.ram->faultsFired, 1U);
            EXPECT_NE(rc, MutationStatus::Ok);

            DirEntry srcHit { };
            ASSERT_EQ(lookupDirEntry(fx.ns->dirs[sSlot], sName, 3U, srcHit), DirStatus::Ok);
            EXPECT_EQ(srcHit.targetInode.value, movedId.value);
            DirEntry dstHit { };
            if (collideId.value != 0ULL) {
                ASSERT_EQ(lookupDirEntry(fx.ns->dirs[dSlot], dName, 3U, dstHit), DirStatus::Ok);
                EXPECT_EQ(dstHit.targetInode.value, collideId.value);
                EXPECT_EQ(fx.ns->inodes[cSlot].active, cActiveBefore);
                EXPECT_EQ(fx.ns->inodes[cSlot].orphanPending, cOrphanBefore);
                EXPECT_EQ(fx.ns->inodes[cSlot].inode.linkCount, cLinksBefore);
                EXPECT_EQ(fx.ns->inodes[cSlot].parentDir.value, cParentBefore.value);
            } else {
                EXPECT_EQ(lookupDirEntry(fx.ns->dirs[dSlot], dName, 3U, dstHit), DirStatus::NotFound);
            }
            EXPECT_EQ(fx.ns->dirs[sSlot].count, sCountBefore);
            EXPECT_EQ(fx.ns->dirs[dSlot].count, dCountBefore);
            EXPECT_EQ(fx.ns->inodes[sSlot].inode.linkCount, sLinksBefore);
            EXPECT_EQ(fx.ns->inodes[dSlot].inode.linkCount, dLinksBefore);
            EXPECT_EQ(fx.ns->inodes[mSlot].parentDir.value, mParentBefore.value);
            EXPECT_EQ(fx.ns->inodes[mSlot].inode.linkCount, mLinksBefore);
            EXPECT_EQ(ironduke::cow::freeBlockCount(fx.alloc), freeBefore);

            // Clean retry must succeed with exact intended state.
            fx.ram->resetCounters();
            ASSERT_EQ(renameEntry(*fx.ns, sDir, sName, dDir, dName), MutationStatus::Ok);
            EXPECT_EQ(lookupDirEntry(fx.ns->dirs[sSlot], sName, 3U, srcHit), DirStatus::NotFound);
            ASSERT_EQ(lookupDirEntry(fx.ns->dirs[dSlot], dName, 3U, dstHit), DirStatus::Ok);
            EXPECT_EQ(dstHit.targetInode.value, movedId.value);
            EXPECT_EQ(fx.ns->inodes[mSlot].parentDir.value, dDir.value);
            if (kind == RenameCase::ReplaceOpenFile) {
                EXPECT_TRUE(fx.ns->inodes[cSlot].active);
                EXPECT_TRUE(fx.ns->inodes[cSlot].orphanPending);
                EXPECT_EQ(fx.ns->inodes[cSlot].inode.linkCount, 0ULL);
            } else if (kind == RenameCase::ReplaceEmptyDir) {
                EXPECT_FALSE(fx.ns->inodes[cSlot].active);
                EXPECT_EQ(fx.ns->inodes[sSlot].inode.linkCount, sLinksBefore - 1ULL);
                EXPECT_EQ(fx.ns->inodes[dSlot].inode.linkCount, dLinksBefore);
            }
        }
    }

    // Two names for one inode: same-inode no-op performs zero writes and leaves both intact.
    {
        ShadowDirFixture fx;
        InodeId fId { };
        ASSERT_EQ(createNode(*fx.ns, InodeId { 1ULL }, "orig", 4U, PosixNodeKind::Regular, fId), MutationStatus::Ok);
        ASSERT_EQ(linkNode(*fx.ns, InodeId { 1ULL }, "alias", 5U, fId), MutationStatus::Ok);
        const size_t fSlot = findInodeSlot(*fx.ns, fId);
        fx.ram->resetCounters();
        ASSERT_EQ(renameEntry(*fx.ns, InodeId { 1ULL }, "orig", InodeId { 1ULL }, "alias"), MutationStatus::Ok);
        EXPECT_EQ(fx.ram->writeCalls, 0U);
        EXPECT_EQ(fx.ns->inodes[fSlot].inode.linkCount, 2ULL);
        DirEntry hit { };
        EXPECT_EQ(lookupDirEntry(fx.ns->dirs[0], "orig", 4U, hit), DirStatus::Ok);
        EXPECT_EQ(lookupDirEntry(fx.ns->dirs[0], "alias", 5U, hit), DirStatus::Ok);
    }

    // Cycle rejection performs zero writes and preserves links.
    {
        ShadowDirFixture fx;
        InodeId dirA { };
        InodeId dirB { };
        ASSERT_EQ(createNode(*fx.ns, InodeId { 1ULL }, "dirA", 4U, PosixNodeKind::Directory, dirA), MutationStatus::Ok);
        const size_t aSlot           = findInodeSlot(*fx.ns, dirA);
        fx.ns->dirs[aSlot].shadowCtx = &fx.ctx;
        ASSERT_EQ(createNode(*fx.ns, dirA, "dirB", 4U, PosixNodeKind::Directory, dirB), MutationStatus::Ok);
        fx.ram->resetCounters();
        EXPECT_EQ(renameEntry(*fx.ns, InodeId { 1ULL }, "dirA", dirB, "dirA"), MutationStatus::CycleDetected);
        EXPECT_EQ(fx.ram->writeCalls, 0U);
        DirEntry hit { };
        EXPECT_EQ(lookupDirEntry(fx.ns->dirs[0], "dirA", 4U, hit), DirStatus::Ok);
        EXPECT_EQ(hit.targetInode.value, dirA.value);
    }
}

TEST(Phase005Fault, RenameFullBoundedDirectorySameParentNoNetGrowth)
{
    auto ns = std::make_unique<MutableNamespace>();
    initRootNamespace(*ns, 1ULL);
    InodeId fileId { };
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "f00", 3U, PosixNodeKind::Regular, fileId), MutationStatus::Ok);
    for (size_t i = 1U; i < kMaxDirectoryEntries; ++i) {
        char nm[8] { };
        nm[0] = 'f';
        nm[1] = static_cast<char>('0' + (i / 10U));
        nm[2] = static_cast<char>('0' + (i % 10U));
        ASSERT_EQ(linkNode(*ns, InodeId { 1ULL }, nm, 3U, fileId), MutationStatus::Ok);
    }
    EXPECT_EQ(ns->dirs[0].count, kMaxDirectoryEntries);
    ASSERT_EQ(renameEntry(*ns, InodeId { 1ULL }, "f00", InodeId { 1ULL }, "unusedName"), MutationStatus::Ok);
    DirEntry hit { };
    EXPECT_EQ(lookupDirEntry(ns->dirs[0], "f00", 3U, hit), DirStatus::NotFound);
    ASSERT_EQ(lookupDirEntry(ns->dirs[0], "unusedName", 10U, hit), DirStatus::Ok);
    EXPECT_EQ(hit.targetInode.value, fileId.value);
    EXPECT_EQ(ns->dirs[0].count, kMaxDirectoryEntries);
    EXPECT_EQ(ns->inodes[findInodeSlot(*ns, fileId)].inode.linkCount, static_cast<uint64_t>(kMaxDirectoryEntries));
}

TEST(Phase005Unit, ZeroLengthWriteLeavesStateUnchanged)
{
    auto pool = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 128ULL, 1ULL), AllocStatus::Ok);
    FileStreamContext ctx { pool.get(), &alloc, 2ULL };
    const NanoTimestamp t1 { 1000LL, 10U, 0U };
    const NanoTimestamp t2 { 2000LL, 20U, 0U };

    // 3-byte inline file: zero-length write at 0, EOF (3), 8, and inline boundary (256).
    const uint64_t offsets[4] = { 0ULL, 3ULL, 8ULL, static_cast<uint64_t>(kMaxInlineBytes) };
    for (uint64_t off : offsets) {
        InodeRecord inode = makeRegularInode(10ULL, 1ULL);
        FileExtentMap map { };
        const uint8_t abc[3] = { 'A', 'B', 'C' };
        ASSERT_EQ(storeInlinePayload(inode, map, abc, 3U), ExtentMapStatus::Ok);
        inode.generation          = 7ULL;
        inode.modifyTime          = t1;
        inode.changeTime          = t1;
        const size_t poolBefore   = pool->count;
        const uint64_t freeBefore = ironduke::cow::freeBlockCount(alloc);
        const uint8_t dummy       = 0xFFU;
        ctx.nextGeneration        = 9ULL;
        const IoResult res        = pwriteStream(ctx, inode, map, off, &dummy, 0U, t2);
        EXPECT_EQ(res.status, StreamStatus::Ok);
        EXPECT_EQ(res.bytesTransferred, 0U);
        EXPECT_EQ(res.newByteLength, 3ULL);
        EXPECT_TRUE(map.isInline);
        EXPECT_EQ(map.byteLength, 3ULL);
        EXPECT_EQ(inode.byteLength, 3ULL);
        EXPECT_EQ(inode.inlineLength, 3U);
        EXPECT_EQ(inode.generation, 7ULL);
        EXPECT_EQ(inode.modifyTime.seconds, t1.seconds);
        EXPECT_EQ(inode.modifyTime.nanoseconds, t1.nanoseconds);
        EXPECT_EQ(inode.changeTime.seconds, t1.seconds);
        EXPECT_EQ(inode.changeTime.nanoseconds, t1.nanoseconds);
        EXPECT_EQ(std::memcmp(map.inlineData, abc, 3U), 0);
        EXPECT_EQ(std::memcmp(inode.inlineBytes, abc, 3U), 0);
        EXPECT_EQ(pool->count, poolBefore);
        EXPECT_EQ(ironduke::cow::freeBlockCount(alloc), freeBefore);
    }

    // Extent-backed file: zero-length write leaves state unchanged.
    InodeRecord extInode = makeRegularInode(11ULL, 1ULL);
    FileExtentMap extMap { };
    uint8_t payload[512] { };
    std::memset(payload, 0x55, sizeof(payload));
    ASSERT_EQ(pwriteStream(ctx, extInode, extMap, 0ULL, payload, sizeof(payload), t1).status, StreamStatus::Ok);
    extInode.generation       = 12ULL;
    const size_t poolBefore   = pool->count;
    const uint64_t freeBefore = ironduke::cow::freeBlockCount(alloc);
    ctx.nextGeneration        = 15ULL;
    const IoResult extRes     = pwriteStream(ctx, extInode, extMap, 8192ULL, nullptr, 0U, t2);
    EXPECT_EQ(extRes.status, StreamStatus::Ok);
    EXPECT_EQ(extRes.bytesTransferred, 0U);
    EXPECT_EQ(extRes.newByteLength, 512ULL);
    EXPECT_EQ(extInode.generation, 12ULL);
    EXPECT_EQ(extInode.modifyTime.seconds, t1.seconds);
    EXPECT_EQ(extInode.changeTime.seconds, t1.seconds);
    EXPECT_EQ(pool->count, poolBefore);
    EXPECT_EQ(ironduke::cow::freeBlockCount(alloc), freeBefore);

    // Invalid timestamp and non-regular inode still fail even when len == 0.
    const NanoTimestamp badTs { 10LL, 1000000000U, 0U };
    EXPECT_EQ(pwriteStream(ctx, extInode, extMap, 0ULL, nullptr, 0U, badTs).status, StreamStatus::InvalidArgs);
    extInode.kind = PosixNodeKind::Directory;
    EXPECT_EQ(pwriteStream(ctx, extInode, extMap, 0ULL, nullptr, 0U, t2).status, StreamStatus::NotRegularFile);
}

TEST(Phase005Fault, FailedMultiBlockWritePreservesOriginalState)
{
    const NanoTimestamp t1 { 1000LL, 0U, 0U };
    const NanoTimestamp t2 { 2000LL, 50U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    auto fillPoolExcept  = [](StreamDataPool& pool, size_t leaveFree) {
        size_t idx = 0U;
        while ((pool.count + leaveFree) < ironduke::posix::kMaxStreamDataBlocks) {
            if (!pool.occupied[idx]) {
                pool.occupied[idx]     = true;
                pool.blockIndices[idx] = 50000ULL + idx;
                ++pool.count;
            }
            ++idx;
        }
    };
    auto releaseFiller = [](StreamDataPool& pool) {
        for (size_t i = 0U; i < ironduke::posix::kMaxStreamDataBlocks; ++i) {
            if (pool.occupied[i] && (pool.blockIndices[i] >= 50000ULL)) {
                pool.occupied[i]     = false;
                pool.blockIndices[i] = 0ULL;
                --pool.count;
            }
        }
    };
    auto exhaustAllocExcept = [](ExtentAllocator& alloc, uint64_t leaveFree, std::vector<ExtentRange>& held) {
        while (ironduke::cow::freeBlockCount(alloc) > leaveFree) {
            ExtentRange r { };
            const uint64_t take = ironduke::cow::freeBlockCount(alloc) - leaveFree;
            if (allocateExtent(alloc, take, r) != AllocStatus::Ok) {
                break;
            }
            held.push_back(r);
        }
    };
    auto releaseHeld = [](ExtentAllocator& alloc, std::vector<ExtentRange>& held, uint64_t gen) {
        for (const ExtentRange& r : held) {
            EXPECT_EQ(ironduke::cow::releaseExtent(alloc, r, gen), AllocStatus::Ok);
        }
        held.clear();
        uint64_t freed = 0ULL;
        EXPECT_EQ(ironduke::cow::drainQuarantine(alloc, gen, freed), AllocStatus::Ok);
    };

    // 1. Overwrite 2 existing blocks with distinct patterns, failing 2nd allocation (allocator & pool).
    for (int mode = 0; mode < 2; ++mode) {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(1ULL, 1ULL);
        FileExtentMap map { };
        std::vector<uint8_t> initData(static_cast<size_t>(blkSz * 2ULL), 0U);
        std::memset(initData.data(), 0x11, static_cast<size_t>(blkSz));
        std::memset(initData.data() + blkSz, 0x22, static_cast<size_t>(blkSz));
        ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, initData.data(), initData.size(), t1).status, StreamStatus::Ok);
        inode.generation = 2ULL;

        std::vector<ExtentRange> held;
        if (mode == 0) {
            exhaustAllocExcept(alloc, 1ULL, held);
        } else {
            fillPoolExcept(*pool, 1U);
        }
        const size_t poolBefore   = pool->count;
        const uint64_t freeBefore = ironduke::cow::freeBlockCount(alloc);
        const uint64_t blk0Before = lookupLogicalBlock(map, 0ULL).physicalBlock;
        const uint64_t blk1Before = lookupLogicalBlock(map, 1ULL).physicalBlock;

        std::vector<uint8_t> newData(static_cast<size_t>(blkSz * 2ULL), 0U);
        std::memset(newData.data(), 0xAA, static_cast<size_t>(blkSz));
        std::memset(newData.data() + blkSz, 0xBB, static_cast<size_t>(blkSz));
        ctx.nextGeneration  = 3ULL;
        const IoResult fail = pwriteStream(ctx, inode, map, 0ULL, newData.data(), newData.size(), t2);
        EXPECT_EQ(fail.status, StreamStatus::OutOfSpace);
        EXPECT_EQ(fail.bytesTransferred, 0U);
        EXPECT_EQ(fail.newByteLength, blkSz * 2ULL);
        EXPECT_EQ(pool->count, poolBefore);
        EXPECT_EQ(ironduke::cow::freeBlockCount(alloc), freeBefore);
        EXPECT_EQ(lookupLogicalBlock(map, 0ULL).physicalBlock, blk0Before);
        EXPECT_EQ(lookupLogicalBlock(map, 1ULL).physicalBlock, blk1Before);
        EXPECT_EQ(inode.generation, 2ULL);
        EXPECT_EQ(inode.modifyTime.seconds, t1.seconds);

        std::vector<uint8_t> readBack(static_cast<size_t>(blkSz * 2ULL), 0U);
        ASSERT_EQ(preadStream(*pool, inode, map, 0ULL, readBack.data(), readBack.size(), t1).status, StreamStatus::Ok);
        EXPECT_EQ(std::memcmp(readBack.data(), initData.data(), initData.size()), 0);

        if (mode == 0) {
            releaseHeld(alloc, held, 3ULL);
        } else {
            releaseFiller(*pool);
        }
        ctx.nextGeneration = 4ULL;
        const IoResult ok  = pwriteStream(ctx, inode, map, 0ULL, newData.data(), newData.size(), t2);
        EXPECT_EQ(ok.status, StreamStatus::Ok);
        EXPECT_EQ(ok.bytesTransferred, newData.size());
        ASSERT_EQ(preadStream(*pool, inode, map, 0ULL, readBack.data(), readBack.size(), t2).status, StreamStatus::Ok);
        EXPECT_EQ(std::memcmp(readBack.data(), newData.data(), newData.size()), 0);
    }

    // 2. Append across 2 blocks failing on 2nd allocation.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(2ULL, 1ULL);
        FileExtentMap map { };
        std::vector<uint8_t> initData(static_cast<size_t>(blkSz), 0x33U);
        ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, initData.data(), initData.size(), t1).status, StreamStatus::Ok);
        std::vector<ExtentRange> held;
        exhaustAllocExcept(alloc, 1ULL, held);
        const uint64_t freeBefore = ironduke::cow::freeBlockCount(alloc);
        const size_t poolBefore   = pool->count;
        std::vector<uint8_t> appData(static_cast<size_t>(blkSz + 64ULL), 0x44U);
        ctx.nextGeneration = 3ULL;
        const IoResult res = appendStream(ctx, inode, map, appData.data(), appData.size(), t2);
        EXPECT_EQ(res.status, StreamStatus::OutOfSpace);
        EXPECT_EQ(res.bytesTransferred, 0U);
        EXPECT_EQ(inode.byteLength, blkSz);
        EXPECT_EQ(map.byteLength, blkSz);
        EXPECT_EQ(pool->count, poolBefore);
        EXPECT_EQ(ironduke::cow::freeBlockCount(alloc), freeBefore);
    }

    // 3. Sparse write across 2 blocks failing on 2nd allocation.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(3ULL, 1ULL);
        FileExtentMap map { };
        std::vector<ExtentRange> held;
        exhaustAllocExcept(alloc, 1ULL, held);
        const uint64_t freeBefore = ironduke::cow::freeBlockCount(alloc);
        const size_t poolBefore   = pool->count;
        std::vector<uint8_t> spData(static_cast<size_t>(blkSz + 16ULL), 0x66U);
        const IoResult res = pwriteStream(ctx, inode, map, blkSz * 2ULL, spData.data(), spData.size(), t2);
        EXPECT_EQ(res.status, StreamStatus::OutOfSpace);
        EXPECT_EQ(res.bytesTransferred, 0U);
        EXPECT_EQ(inode.byteLength, 0ULL);
        EXPECT_TRUE(map.isInline);
        EXPECT_EQ(pool->count, poolBefore);
        EXPECT_EQ(ironduke::cow::freeBlockCount(alloc), freeBefore);
    }

    // 4. Inline promotion (firstBlk > 0) failing on 2nd allocation leaves file inline and intact.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(4ULL, 1ULL);
        FileExtentMap map { };
        const uint8_t hi[5] = { 'H', 'e', 'l', 'l', 'o' };
        ASSERT_EQ(storeInlinePayload(inode, map, hi, 5U), ExtentMapStatus::Ok);
        std::vector<ExtentRange> held;
        exhaustAllocExcept(alloc, 1ULL, held);
        const uint64_t freeBefore = ironduke::cow::freeBlockCount(alloc);
        const size_t poolBefore   = pool->count;
        const uint8_t tail[4]     = { 'T', 'A', 'I', 'L' };
        const IoResult res        = pwriteStream(ctx, inode, map, blkSz, tail, 4U, t2);
        EXPECT_EQ(res.status, StreamStatus::OutOfSpace);
        EXPECT_EQ(res.bytesTransferred, 0U);
        EXPECT_TRUE(map.isInline);
        EXPECT_EQ(inode.byteLength, 5ULL);
        EXPECT_EQ(map.byteLength, 5ULL);
        EXPECT_EQ(std::memcmp(map.inlineData, hi, 5U), 0);
        EXPECT_EQ(pool->count, poolBefore);
        EXPECT_EQ(ironduke::cow::freeBlockCount(alloc), freeBefore);
    }

    // 5. Shared extent (reflink clone) overwrite failing on 2nd block keeps both owners intact.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord src = makeRegularInode(5ULL, 1ULL);
        InodeRecord dst = makeRegularInode(6ULL, 2ULL);
        FileExtentMap srcMap { };
        FileExtentMap dstMap { };
        std::vector<uint8_t> initData(static_cast<size_t>(blkSz * 2ULL), 0x77U);
        ASSERT_EQ(pwriteStream(ctx, src, srcMap, 0ULL, initData.data(), initData.size(), t1).status, StreamStatus::Ok);
        ASSERT_EQ(cloneFileExtents(alloc, src, srcMap, dst, dstMap).status, ReflinkStatus::Ok);
        std::vector<ExtentRange> held;
        exhaustAllocExcept(alloc, 1ULL, held);
        const uint64_t freeBefore = ironduke::cow::freeBlockCount(alloc);
        const size_t poolBefore   = pool->count;
        std::vector<uint8_t> patch(static_cast<size_t>(blkSz * 2ULL), 0x99U);
        ctx.nextGeneration = 3ULL;
        const IoResult res = pwriteStream(ctx, src, srcMap, 0ULL, patch.data(), patch.size(), t2);
        EXPECT_EQ(res.status, StreamStatus::OutOfSpace);
        EXPECT_EQ(res.bytesTransferred, 0U);
        EXPECT_EQ(pool->count, poolBefore);
        EXPECT_EQ(ironduke::cow::freeBlockCount(alloc), freeBefore);
        std::vector<uint8_t> srcOut(static_cast<size_t>(blkSz * 2ULL), 0U);
        std::vector<uint8_t> dstOut(static_cast<size_t>(blkSz * 2ULL), 0U);
        ASSERT_EQ(preadStream(*pool, src, srcMap, 0ULL, srcOut.data(), srcOut.size(), t1).status, StreamStatus::Ok);
        ASSERT_EQ(preadStream(*pool, dst, dstMap, 0ULL, dstOut.data(), dstOut.size(), t1).status, StreamStatus::Ok);
        EXPECT_EQ(std::memcmp(srcOut.data(), initData.data(), initData.size()), 0);
        EXPECT_EQ(std::memcmp(dstOut.data(), initData.data(), initData.size()), 0);
    }
}

TEST(Phase005Fault, TruncateShrinkThenGrowReturnsZerosAndPreservesClones)
{
    const NanoTimestamp t1 { 1000LL, 0U, 0U };
    const NanoTimestamp t2 { 2000LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);

    // 1. Single block: fill 4096 B with 0xAA, shrink to 100, grow to 4096 via truncateStream and sparse pwriteStream.
    for (int growViaSparse = 0; growViaSparse < 2; ++growViaSparse) {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(1ULL, 1ULL);
        FileExtentMap map { };
        std::vector<uint8_t> fill(static_cast<size_t>(blkSz), 0xAAU);
        ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, fill.data(), fill.size(), t1).status, StreamStatus::Ok);
        ctx.nextGeneration = 3ULL;
        ASSERT_EQ(truncateStream(ctx, inode, map, 100ULL, t2).status, StreamStatus::Ok);
        ctx.nextGeneration = 4ULL;
        if (growViaSparse == 0) {
            ASSERT_EQ(truncateStream(ctx, inode, map, blkSz, t2).status, StreamStatus::Ok);
        } else {
            const uint8_t one = 0x5AU;
            ASSERT_EQ(pwriteStream(ctx, inode, map, blkSz - 1ULL, &one, 1U, t2).status, StreamStatus::Ok);
        }
        std::vector<uint8_t> got(static_cast<size_t>(blkSz), 0xFFU);
        ASSERT_EQ(preadStream(*pool, inode, map, 0ULL, got.data(), got.size(), t2).status, StreamStatus::Ok);
        for (size_t i = 0U; i < 100U; ++i) {
            EXPECT_EQ(got[i], 0xAAU);
        }
        const size_t zeroEnd = (growViaSparse == 0) ? got.size() : (got.size() - 1U);
        for (size_t i = 100U; i < zeroEnd; ++i) {
            EXPECT_EQ(got[i], 0x00U);
        }
        if (growViaSparse == 1) {
            EXPECT_EQ(got[got.size() - 1U], 0x5AU);
        }
    }

    // 2. Boundary sizes 0, 1, 4095, 4096, 4097 across two blocks plus inline promotion on grow.
    const uint64_t sizes[5] = { 0ULL, 1ULL, 4095ULL, 4096ULL, 4097ULL };
    for (uint64_t sz : sizes) {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(2ULL, 1ULL);
        FileExtentMap map { };
        std::vector<uint8_t> fill(static_cast<size_t>(blkSz * 2ULL), 0xBBU);
        ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, fill.data(), fill.size(), t1).status, StreamStatus::Ok);
        ctx.nextGeneration = 3ULL;
        ASSERT_EQ(truncateStream(ctx, inode, map, sz, t2).status, StreamStatus::Ok);
        ctx.nextGeneration = 4ULL;
        ASSERT_EQ(truncateStream(ctx, inode, map, blkSz * 2ULL, t2).status, StreamStatus::Ok);
        std::vector<uint8_t> got(static_cast<size_t>(blkSz * 2ULL), 0xFFU);
        ASSERT_EQ(preadStream(*pool, inode, map, 0ULL, got.data(), got.size(), t2).status, StreamStatus::Ok);
        for (size_t i = 0U; i < static_cast<size_t>(sz); ++i) {
            EXPECT_EQ(got[i], 0xBBU);
        }
        for (size_t i = static_cast<size_t>(sz); i < got.size(); ++i) {
            EXPECT_EQ(got[i], 0x00U);
        }
    }

    // 3. Reflink clone preserves original bytes when source shrinks and regrows.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord src = makeRegularInode(3ULL, 1ULL);
        InodeRecord dst = makeRegularInode(4ULL, 2ULL);
        FileExtentMap srcMap { };
        FileExtentMap dstMap { };
        std::vector<uint8_t> fill(static_cast<size_t>(blkSz), 0xCCU);
        ASSERT_EQ(pwriteStream(ctx, src, srcMap, 0ULL, fill.data(), fill.size(), t1).status, StreamStatus::Ok);
        ASSERT_EQ(cloneFileExtents(alloc, src, srcMap, dst, dstMap).status, ReflinkStatus::Ok);
        ctx.nextGeneration = 3ULL;
        ASSERT_EQ(truncateStream(ctx, src, srcMap, 100ULL, t2).status, StreamStatus::Ok);
        ctx.nextGeneration = 4ULL;
        ASSERT_EQ(truncateStream(ctx, src, srcMap, blkSz, t2).status, StreamStatus::Ok);
        std::vector<uint8_t> srcOut(static_cast<size_t>(blkSz), 0xFFU);
        std::vector<uint8_t> dstOut(static_cast<size_t>(blkSz), 0xFFU);
        ASSERT_EQ(preadStream(*pool, src, srcMap, 0ULL, srcOut.data(), srcOut.size(), t2).status, StreamStatus::Ok);
        ASSERT_EQ(preadStream(*pool, dst, dstMap, 0ULL, dstOut.data(), dstOut.size(), t2).status, StreamStatus::Ok);
        for (size_t i = 0U; i < 100U; ++i) {
            EXPECT_EQ(srcOut[i], 0xCCU);
        }
        for (size_t i = 100U; i < srcOut.size(); ++i) {
            EXPECT_EQ(srcOut[i], 0x00U);
        }
        for (uint8_t b : dstOut) {
            EXPECT_EQ(b, 0xCCU);
        }
    }

    // 4. OutOfSpace during tail CoW shrink leaves original file completely intact.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(5ULL, 1ULL);
        FileExtentMap map { };
        std::vector<uint8_t> fill(static_cast<size_t>(blkSz), 0xDDU);
        ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, fill.data(), fill.size(), t1).status, StreamStatus::Ok);
        ExtentRange hold { };
        ASSERT_EQ(allocateExtent(alloc, ironduke::cow::freeBlockCount(alloc), hold), AllocStatus::Ok);
        ctx.nextGeneration = 3ULL;
        const IoResult res = truncateStream(ctx, inode, map, 100ULL, t2);
        EXPECT_EQ(res.status, StreamStatus::OutOfSpace);
        EXPECT_EQ(inode.byteLength, blkSz);
        EXPECT_EQ(map.byteLength, blkSz);
        std::vector<uint8_t> got(static_cast<size_t>(blkSz), 0x00U);
        ASSERT_EQ(preadStream(*pool, inode, map, 0ULL, got.data(), got.size(), t1).status, StreamStatus::Ok);
        for (uint8_t b : got) {
            EXPECT_EQ(b, 0xDDU);
        }
    }

    // 5. Inline promotion via truncateStream preserves inline bytes and zero-fills past oldLen.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(6ULL, 1ULL);
        FileExtentMap map { };
        const uint8_t tiny[4] = { 'I', 'R', 'O', 'N' };
        ASSERT_EQ(storeInlinePayload(inode, map, tiny, 4U), ExtentMapStatus::Ok);
        ASSERT_EQ(truncateStream(ctx, inode, map, 1024ULL, t2).status, StreamStatus::Ok);
        EXPECT_FALSE(map.isInline);
        std::vector<uint8_t> got(1024U, 0xFFU);
        ASSERT_EQ(preadStream(*pool, inode, map, 0ULL, got.data(), got.size(), t2).status, StreamStatus::Ok);
        EXPECT_EQ(std::memcmp(got.data(), tiny, 4U), 0);
        for (size_t i = 4U; i < got.size(); ++i) {
            EXPECT_EQ(got[i], 0x00U);
        }
    }
}

TEST(Phase005System, TruncateReclaimsExtentsExactlyOnceAcrossCycles)
{
    const NanoTimestamp t1 { 1000LL, 0U, 0U };
    const uint64_t blkSz = static_cast<uint64_t>(ironduke::disk::kBlockBytes);

    // 1. Repeated write-shrink-truncate-to-zero cycles past pool & allocator capacity.
    auto pool = std::make_unique<StreamDataPool>();
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
    const uint64_t baselineFree = ironduke::cow::freeBlockCount(alloc);
    FileStreamContext ctx { pool.get(), &alloc, 2ULL };
    InodeRecord inode = makeRegularInode(1ULL, 1ULL);
    FileExtentMap map { };
    std::vector<uint8_t> twoBlocks(static_cast<size_t>(blkSz * 2ULL), 0x42U);

    uint64_t gen = 2ULL;
    for (uint64_t cycle = 0ULL; cycle < 160ULL; ++cycle) {
        ctx.nextGeneration = gen++;
        ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, twoBlocks.data(), twoBlocks.size(), t1).status, StreamStatus::Ok);
        ctx.nextGeneration = gen++;
        ASSERT_EQ(truncateStream(ctx, inode, map, 100ULL, t1).status, StreamStatus::Ok);
        ctx.nextGeneration = gen++;
        ASSERT_EQ(truncateStream(ctx, inode, map, 0ULL, t1).status, StreamStatus::Ok);
        uint64_t freed = 0ULL;
        ASSERT_EQ(ironduke::cow::drainQuarantine(alloc, gen - 1ULL, freed), AllocStatus::Ok);
        EXPECT_EQ(pool->count, 0U);
        EXPECT_EQ(ironduke::cow::freeBlockCount(alloc), baselineFree);
    }

    // 2. Split multi-block extent shared via reflink: owner A shrinks and truncates, owner B keeps full data.
    auto sPool = std::make_unique<StreamDataPool>();
    ExtentAllocator sAlloc { };
    ASSERT_EQ(initExtentAllocator(sAlloc, 64ULL, 1ULL), AllocStatus::Ok);
    const uint64_t sBaseFree = ironduke::cow::freeBlockCount(sAlloc);
    FileStreamContext sCtx { sPool.get(), &sAlloc, 2ULL };
    ExtentRange multi { };
    ASSERT_EQ(allocateExtent(sAlloc, 4ULL, multi), AllocStatus::Ok);
    for (uint64_t b = 0ULL; b < 4ULL; ++b) {
        size_t slot               = static_cast<size_t>(b);
        sPool->blockIndices[slot] = multi.startBlock + b;
        sPool->occupied[slot]     = true;
        std::memset(sPool->blocks[slot].bytes, static_cast<int>(0x10U + b), static_cast<size_t>(blkSz));
        ++sPool->count;
    }
    InodeRecord ownerA = makeRegularInode(10ULL, 1ULL);
    InodeRecord ownerB = makeRegularInode(11ULL, 2ULL);
    FileExtentMap mapA { };
    FileExtentMap mapB { };
    mapA.isInline     = false;
    mapA.byteLength   = blkSz * 4ULL;
    ownerA.byteLength = blkSz * 4ULL;
    ASSERT_EQ(bindBlockExtent(mapA, 0ULL, multi, false), ExtentMapStatus::Ok);
    ASSERT_EQ(cloneFileExtents(sAlloc, ownerA, mapA, ownerB, mapB).status, ReflinkStatus::Ok);

    sCtx.nextGeneration = 2ULL;
    ASSERT_EQ(truncateStream(sCtx, ownerA, mapA, blkSz * 2ULL, t1).status, StreamStatus::Ok);
    uint64_t sFreed = 0ULL;
    ASSERT_EQ(ironduke::cow::drainQuarantine(sAlloc, 2ULL, sFreed), AllocStatus::Ok);
    // Owner B still owns all 4 blocks; pool must still hold all 4.
    EXPECT_EQ(sPool->count, 4U);
    for (uint64_t b = 0ULL; b < 4ULL; ++b) {
        uint8_t byte = 0U;
        ASSERT_EQ(preadStream(*sPool, ownerB, mapB, b * blkSz, &byte, 1U, t1).status, StreamStatus::Ok);
        EXPECT_EQ(byte, static_cast<uint8_t>(0x10U + b));
    }
    sCtx.nextGeneration = 3ULL;
    ASSERT_EQ(truncateStream(sCtx, ownerA, mapA, 0ULL, t1).status, StreamStatus::Ok);
    sCtx.nextGeneration = 4ULL;
    ASSERT_EQ(truncateStream(sCtx, ownerB, mapB, 0ULL, t1).status, StreamStatus::Ok);
    ASSERT_EQ(ironduke::cow::drainQuarantine(sAlloc, 4ULL, sFreed), AllocStatus::Ok);
    EXPECT_EQ(sPool->count, 0U);
    EXPECT_EQ(ironduke::cow::freeBlockCount(sAlloc), sBaseFree);
    EXPECT_EQ(sAlloc.entryCount, 0U);
}

TEST(Phase005System, ShadowDirectoryCheckpointCrashRecovery)
{
    struct CrashRamDevice {
        std::vector<uint8_t> bytes;
        uint64_t sectors { 0ULL };
        size_t writeCount { 0U };
        size_t flushCount { 0U };
        size_t failOnWrite { 0U };
        size_t failOnFlush { 0U };

        explicit CrashRamDevice(uint64_t totalBlocks)
            : bytes(static_cast<size_t>(totalBlocks * ironduke::disk::kBlockBytes), 0U)
            , sectors(totalBlocks * ironduke::disk::kSectorsPerBlockU64)
        {
        }

        bool isInitialised() const noexcept
        {
            return true;
        }
        uint64_t sectorCount() const noexcept
        {
            return sectors;
        }
        uint32_t sectorBytes() const noexcept
        {
            return ironduke::disk::kSectorBytes;
        }

        uint32_t readSectors(uint64_t lba, uint32_t count, uint8_t* dst, size_t len) noexcept
        {
            const uint64_t off = lba * ironduke::disk::kSectorBytes;
            const size_t need  = static_cast<size_t>(count) * ironduke::disk::kSectorBytes;
            if ((len < need) || ((off + need) > bytes.size())) {
                return 0U;
            }
            std::memcpy(dst, bytes.data() + off, need);
            return count;
        }

        uint32_t writeSectors(uint64_t lba, uint32_t count, const uint8_t* src, size_t len) noexcept
        {
            ++writeCount;
            if ((failOnWrite != 0U) && (writeCount == failOnWrite)) {
                return 0U;
            }
            const uint64_t off = lba * ironduke::disk::kSectorBytes;
            const size_t need  = static_cast<size_t>(count) * ironduke::disk::kSectorBytes;
            if ((len < need) || ((off + need) > bytes.size())) {
                return 0U;
            }
            std::memcpy(bytes.data() + off, src, need);
            return count;
        }

        bool flush() noexcept
        {
            ++flushCount;
            return (failOnFlush == 0U) || (flushCount != failOnFlush);
        }
    };

    constexpr uint64_t kTotalBlocks = 256ULL;
    auto makeSb                     = [](uint64_t gen, const ironduke::cow::ShadowTreeRoot& root) {
        ironduke::disk::SuperblockHeader sb { };
        sb.generation        = gen;
        sb.totalBlocks       = kTotalBlocks;
        sb.subvolumeTreeRoot = root.blockIdx;
        return sb;
    };
    auto setupGen1
        = [&](CrashRamDevice& dev, ironduke::cow::ShadowBlockStore& store, ExtentAllocator& alloc,
              ironduke::cow::ShadowMutationContext& ctx, DirectoryBTree& dir, ironduke::cow::ShadowTreeRoot& gen1Root) {
              store.deviceCtx  = &dev;
              store.deviceRead = [](void* c, uint64_t idx, BlockBuffer& dst) noexcept -> bool {
                  CrashRamDevice* d = static_cast<CrashRamDevice*>(c);
                  return ironduke::disk::readBlock(*d, { idx }, dst) == ironduke::disk::TransferStatus::Ok;
              };
              store.deviceWrite = [](void* c, uint64_t idx, const BlockBuffer& src) noexcept -> bool {
                  CrashRamDevice* d = static_cast<CrashRamDevice*>(c);
                  return ironduke::disk::writeBlock(*d, { idx }, src) == ironduke::disk::TransferStatus::Ok;
              };
              ASSERT_EQ(initExtentAllocator(alloc, kTotalBlocks, 0ULL), AllocStatus::Ok);
              ctx.store               = &store;
              ctx.allocator           = &alloc;
              ctx.committedGeneration = 0ULL;
              ctx.nextGeneration      = 1ULL;
              dir.shadowCtx           = &ctx;
              ASSERT_EQ(insertDirEntry(dir, "old.txt", 7U, InodeId { 10ULL }, PosixNodeKind::Regular), DirStatus::Ok);
              gen1Root = dir.btreeRoot;
              const ironduke::disk::CommitOutcome c1
                  = ironduke::disk::commitCheckpoint(dev, 0ULL, makeSb(1ULL, gen1Root), nullptr, 0U);
              ASSERT_EQ(c1.status, ironduke::disk::CommitStatus::Ok);
          };

    // Interrupt generation 2 checkpoint at: shadow write, barrier 1, superblock write, and barrier 2.
    for (int faultMode = 0; faultMode < 4; ++faultMode) {
        CrashRamDevice dev(kTotalBlocks);
        auto store = std::make_unique<ironduke::cow::ShadowBlockStore>();
        ExtentAllocator alloc { };
        ironduke::cow::ShadowMutationContext ctx { };
        DirectoryBTree dir { };
        ironduke::cow::ShadowTreeRoot gen1Root { };
        setupGen1(dev, *store, alloc, ctx, dir, gen1Root);

        // Stage gen 2 shadow directory root (replaces old.txt with new.txt via CoW).
        ctx.committedGeneration = 1ULL;
        ctx.nextGeneration      = 2ULL;
        ASSERT_EQ(insertDirEntry(dir, "new.txt", 7U, InodeId { 20ULL }, PosixNodeKind::Regular), DirStatus::Ok);
        const ironduke::cow::ShadowTreeRoot gen2Root = dir.btreeRoot;
        BlockBuffer gen2Block { };
        ASSERT_EQ(ironduke::disk::readBlock(dev, { gen2Root.blockIdx }, gen2Block), ironduke::disk::TransferStatus::Ok);
        const ironduke::disk::ShadowBlockWrite sw { { gen2Root.blockIdx }, &gen2Block };

        dev.writeCount  = 0U;
        dev.flushCount  = 0U;
        dev.failOnWrite = (faultMode == 0) ? 1U : ((faultMode == 2) ? 2U : 0U);
        dev.failOnFlush = (faultMode == 1) ? 1U : ((faultMode == 3) ? 2U : 0U);
        const ironduke::disk::CommitOutcome c2
            = ironduke::disk::commitCheckpoint(dev, 1ULL, makeSb(2ULL, gen2Root), &sw, 1U);
        EXPECT_NE(c2.status, ironduke::disk::CommitStatus::Ok);

        // Reopen with zero cached state and verify recovered root is intact gen 1 or intact gen 2.
        auto freshStore        = std::make_unique<ironduke::cow::ShadowBlockStore>();
        freshStore->deviceCtx  = &dev;
        freshStore->deviceRead = [](void* c, uint64_t idx, BlockBuffer& dst) noexcept -> bool {
            CrashRamDevice* d = static_cast<CrashRamDevice*>(c);
            return ironduke::disk::readBlock(*d, { idx }, dst) == ironduke::disk::TransferStatus::Ok;
        };
        const ironduke::disk::RecoveryChoice rec = ironduke::disk::selectLatestValidSuperblock(dev);
        ASSERT_EQ(rec.status, ironduke::disk::RecoveryStatus::Ok);
        BlockBuffer rawRoot { };
        ASSERT_EQ(ironduke::disk::readBlock(dev, { rec.header.subvolumeTreeRoot }, rawRoot),
            ironduke::disk::TransferStatus::Ok);
        ironduke::cow::BTreeNode decodedRoot { };
        ASSERT_TRUE(ironduke::cow::decodeNode(rawRoot, decodedRoot));
        EXPECT_EQ(decodedRoot.header.nodeBlockIdx, rec.header.subvolumeTreeRoot);
        ironduke::cow::ShadowMutationContext roCtx { freshStore.get(), nullptr, rec.header.generation,
            rec.header.generation + 1ULL };
        DirectoryBTree reopened { };
        reopened.shadowCtx            = &roCtx;
        reopened.btreeRoot.blockIdx   = rec.header.subvolumeTreeRoot;
        reopened.btreeRoot.level      = decodedRoot.header.level;
        reopened.btreeRoot.rootDigest = decodedRoot.nodeDigest;
        reopened.btreeRoot.generation = decodedRoot.header.generation;
        DirEntry hit { };
        if (rec.header.generation == 1ULL) {
            EXPECT_EQ(rec.header.subvolumeTreeRoot, gen1Root.blockIdx);
            EXPECT_EQ(ironduke::security::constantTimeDigestEqual(decodedRoot.nodeDigest, gen1Root.rootDigest), true);
            ASSERT_EQ(lookupDirEntry(reopened, "old.txt", 7U, hit), DirStatus::Ok);
            EXPECT_EQ(hit.targetInode.value, 10ULL);
            EXPECT_EQ(lookupDirEntry(reopened, "new.txt", 7U, hit), DirStatus::NotFound);
        } else {
            EXPECT_EQ(rec.header.generation, 2ULL);
            EXPECT_EQ(rec.header.subvolumeTreeRoot, gen2Root.blockIdx);
            EXPECT_EQ(ironduke::security::constantTimeDigestEqual(decodedRoot.nodeDigest, gen2Root.rootDigest), true);
            ASSERT_EQ(lookupDirEntry(reopened, "old.txt", 7U, hit), DirStatus::Ok);
            ASSERT_EQ(lookupDirEntry(reopened, "new.txt", 7U, hit), DirStatus::Ok);
            EXPECT_EQ(hit.targetInode.value, 20ULL);
        }
    }
}

TEST(Phase005Fault, RenameRamShadowRollbackAndInvalidDst)
{
    // 1. RAM-mode shadow directory rename exercises intermediate node reclaim and abort snapshot restore.
    auto ramStore = std::make_unique<ironduke::cow::ShadowBlockStore>();
    ExtentAllocator rAlloc { };
    ASSERT_EQ(initExtentAllocator(rAlloc, 256ULL, 0ULL), AllocStatus::Ok);
    ironduke::cow::ShadowMutationContext rCtx { ramStore.get(), &rAlloc, 0ULL, 1ULL, nullptr, true };
    auto ns = std::make_unique<MutableNamespace>();
    initRootNamespace(*ns, 1ULL);
    ns->dirs[0].shadowCtx = &rCtx;
    InodeId a { };
    InodeId b { };
    InodeId anchor { };
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "anchor", 6U, PosixNodeKind::Regular, anchor), MutationStatus::Ok);
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "a", 1U, PosixNodeKind::Regular, a), MutationStatus::Ok);
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "b", 1U, PosixNodeKind::Regular, b), MutationStatus::Ok);
    EXPECT_EQ(renameEntry(*ns, InodeId { 1ULL }, "a", InodeId { 1ULL }, "bad/dst"), MutationStatus::InvalidArgs);
    // Replace existing entry in RAM-mode shadow tree (creates intermediate node and reclaims it).
    ASSERT_EQ(renameEntry(*ns, InodeId { 1ULL }, "a", InodeId { 1ULL }, "b"), MutationStatus::Ok);
    // Trigger OutOfSpace during RAM-mode shadow rename and verify RAM store slots and directory restore cleanly.
    const size_t storeBefore = ramStore->count;
    std::vector<ExtentRange> held;
    while (ironduke::cow::freeBlockCount(rAlloc) > 0ULL) {
        ExtentRange tmp { };
        if (allocateExtent(rAlloc, 1ULL, tmp) != AllocStatus::Ok) {
            break;
        }
        held.push_back(tmp);
    }
    EXPECT_NE(renameEntry(*ns, InodeId { 1ULL }, "b", InodeId { 1ULL }, "c"), MutationStatus::Ok);
    EXPECT_EQ(ramStore->count, storeBefore);
    DirEntry hit { };
    EXPECT_EQ(lookupDirEntry(ns->dirs[0], "b", 1U, hit), DirStatus::Ok);
    EXPECT_EQ(lookupDirEntry(ns->dirs[0], "c", 1U, hit), DirStatus::NotFound);

    // 2. Cross-parent rename with two distinct RAM-mode shadow directories and distinct allocators.
    auto ramStore2 = std::make_unique<ironduke::cow::ShadowBlockStore>();
    ExtentAllocator rAlloc2 { };
    ASSERT_EQ(initExtentAllocator(rAlloc2, 256ULL, 0ULL), AllocStatus::Ok);
    ironduke::cow::ShadowMutationContext rCtx2 { ramStore2.get(), &rAlloc2, 0ULL, 1ULL, nullptr, true };
    for (const ExtentRange& r : held) {
        ASSERT_EQ(ironduke::cow::releaseExtent(rAlloc, r, 1ULL), AllocStatus::Ok);
    }
    uint64_t freed = 0ULL;
    ASSERT_EQ(ironduke::cow::drainQuarantine(rAlloc, 1ULL, freed), AllocStatus::Ok);
    rCtx.committedGeneration = 1ULL;
    rCtx.nextGeneration      = 2ULL;
    InodeId sub { };
    ASSERT_EQ(createNode(*ns, InodeId { 1ULL }, "sub", 3U, PosixNodeKind::Directory, sub), MutationStatus::Ok);
    const size_t subSlot        = findInodeSlot(*ns, sub);
    ns->dirs[subSlot].shadowCtx = &rCtx2;
    ASSERT_EQ(renameEntry(*ns, InodeId { 1ULL }, "b", sub, "moved"), MutationStatus::Ok);
    EXPECT_EQ(lookupDirEntry(ns->dirs[subSlot], "moved", 5U, hit), DirStatus::Ok);

    // 3. Standalone cross-parent rename into full destination directory returns TableFull.
    auto fullNs = std::make_unique<MutableNamespace>();
    initRootNamespace(*fullNs, 1ULL);
    InodeId dFull { };
    InodeId srcFile { };
    ASSERT_EQ(createNode(*fullNs, InodeId { 1ULL }, "dFull", 5U, PosixNodeKind::Directory, dFull), MutationStatus::Ok);
    ASSERT_EQ(
        createNode(*fullNs, InodeId { 1ULL }, "srcFile", 7U, PosixNodeKind::Regular, srcFile), MutationStatus::Ok);
    for (size_t i = 0U; i < kMaxDirectoryEntries; ++i) {
        char nm[8] { };
        nm[0] = 'x';
        nm[1] = static_cast<char>('0' + (i / 10U));
        nm[2] = static_cast<char>('0' + (i % 10U));
        ASSERT_EQ(linkNode(*fullNs, dFull, nm, 3U, srcFile), MutationStatus::Ok);
    }
    EXPECT_EQ(renameEntry(*fullNs, InodeId { 1ULL }, "srcFile", dFull, "overflow"), MutationStatus::TableFull);
}

TEST(Phase005Fault, StageR5StreamBoundariesAtomicityAndExactFit)
{
    const NanoTimestamp t1 { 1000LL, 0U, 0U };
    const NanoTimestamp t2 { 2000LL, 0U, 0U };
    const uint64_t blkSz    = static_cast<uint64_t>(ironduke::disk::kBlockBytes);
    const uint64_t maxBytes = ironduke::disk::kMaxVolumeBlocks * blkSz;

    // 1. ID-COR-001: Overflowing and out-of-range pwriteStream calls fail without mutation.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(10ULL, 1ULL);
        FileExtentMap map { };
        const uint8_t oneByte[1] = { 0x5AU };
        EXPECT_EQ(
            pwriteStream(ctx, inode, map, UINT64_MAX - 4095ULL, oneByte, 1U, t1).status, StreamStatus::InvalidArgs);
        EXPECT_EQ(pwriteStream(ctx, inode, map, UINT64_MAX, oneByte, 1U, t1).status, StreamStatus::InvalidArgs);
        EXPECT_EQ(pwriteStream(ctx, inode, map, maxBytes + 1ULL, oneByte, 1U, t1).status, StreamStatus::InvalidArgs);
        EXPECT_EQ(pwriteStream(ctx, inode, map, maxBytes, oneByte, 1U, t1).status, StreamStatus::InvalidArgs);
        EXPECT_EQ(inode.byteLength, 0ULL);
        EXPECT_EQ(pool->count, 0U);
    }

    // 2. ID-COR-002: Overflowing and out-of-range truncateStream calls preserve retained extents.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(11ULL, 1ULL);
        FileExtentMap map { };
        std::vector<uint8_t> fill(static_cast<size_t>(blkSz), 0x33U);
        ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, fill.data(), fill.size(), t1).status, StreamStatus::Ok);
        ctx.nextGeneration = 3ULL;
        EXPECT_EQ(truncateStream(ctx, inode, map, UINT64_MAX - 4095ULL, t2).status, StreamStatus::InvalidArgs);
        EXPECT_EQ(truncateStream(ctx, inode, map, UINT64_MAX, t2).status, StreamStatus::InvalidArgs);
        EXPECT_EQ(truncateStream(ctx, inode, map, maxBytes + 1ULL, t2).status, StreamStatus::InvalidArgs);
        EXPECT_EQ(inode.byteLength, blkSz);
        EXPECT_EQ(map.extentCount, 1U);
    }

    // 3. ID-COR-003: Failed releaseExtent during overwrite or shrink rolls back atomically.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 64ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        InodeRecord inode = makeRegularInode(12ULL, 1ULL);
        FileExtentMap map { };
        std::vector<uint8_t> fill(static_cast<size_t>(blkSz), 0x77U);
        ASSERT_EQ(pwriteStream(ctx, inode, map, 0ULL, fill.data(), fill.size(), t1).status, StreamStatus::Ok);
        ASSERT_EQ(alloc.entryCount, 1U);
        alloc.entries[0].active           = false;
        alloc.entries[0].quarantined      = true;
        alloc.entries[0].retireGeneration = 2ULL;
        alloc.entries[0].refCount         = 0ULL;
        const size_t savedPoolCount       = pool->count;
        const uint64_t savedGen           = inode.generation;
        const uint64_t savedLen           = inode.byteLength;
        std::vector<uint8_t> patch(static_cast<size_t>(blkSz), 0x99U);
        ctx.nextGeneration = 3ULL;
        EXPECT_EQ(
            pwriteStream(ctx, inode, map, 0ULL, patch.data(), patch.size(), t2).status, StreamStatus::CorruptExtent);
        EXPECT_EQ(inode.generation, savedGen);
        EXPECT_EQ(inode.byteLength, savedLen);
        EXPECT_EQ(pool->count, savedPoolCount);
        std::vector<uint8_t> got(static_cast<size_t>(blkSz), 0x00U);
        ASSERT_EQ(preadStream(*pool, inode, map, 0ULL, got.data(), got.size(), t2).status, StreamStatus::Ok);
        EXPECT_EQ(got[0], 0x77U);
        EXPECT_EQ(truncateStream(ctx, inode, map, 0ULL, t2).status, StreamStatus::CorruptExtent);
        EXPECT_EQ(inode.byteLength, savedLen);
        EXPECT_EQ(inode.generation, savedGen);
        EXPECT_EQ(pool->count, savedPoolCount);
    }

    // 4. ID-COR-004: Exact-fit writes succeed and capacity-plus-one or missing promo slot fail.
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 200ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        // Leave exactly 1 free slot in pool.
        for (size_t i = 0U; i < ironduke::posix::kMaxStreamDataBlocks - 1U; ++i) {
            pool->occupied[i]     = true;
            pool->blockIndices[i] = 10000ULL + i;
            ++pool->count;
        }
        InodeRecord inlineInode = makeRegularInode(13ULL, 1ULL);
        FileExtentMap inlineMap { };
        const uint8_t tiny[4] = { 'A', 'B', 'C', 'D' };
        ASSERT_EQ(storeInlinePayload(inlineInode, inlineMap, tiny, 4U), ExtentMapStatus::Ok);
        const uint8_t oneByte[1] = { 'Z' };
        // 1 free slot, 1 block + 1 promo needed -> OutOfSpace.
        EXPECT_EQ(pwriteStream(ctx, inlineInode, inlineMap, blkSz, oneByte, 1U, t1).status, StreamStatus::OutOfSpace);
        // 1 free slot, 1 block, no promo -> Ok (exact fit).
        InodeRecord emptyInode = makeRegularInode(14ULL, 1ULL);
        FileExtentMap emptyMap { };
        std::vector<uint8_t> oneBlk(static_cast<size_t>(blkSz), 0x11U);
        EXPECT_EQ(
            pwriteStream(ctx, emptyInode, emptyMap, 0ULL, oneBlk.data(), oneBlk.size(), t1).status, StreamStatus::Ok);
    }
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 200ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        for (size_t i = 0U; i < ironduke::posix::kMaxStreamDataBlocks - 2U; ++i) {
            pool->occupied[i]     = true;
            pool->blockIndices[i] = 20000ULL + i;
            ++pool->count;
        }
        InodeRecord inlineInode = makeRegularInode(15ULL, 1ULL);
        FileExtentMap inlineMap { };
        const uint8_t tiny[4] = { 'A', 'B', 'C', 'D' };
        ASSERT_EQ(storeInlinePayload(inlineInode, inlineMap, tiny, 4U), ExtentMapStatus::Ok);
        const uint8_t oneByte[1] = { 'Z' };
        // 2 free slots, 1 block + 1 promo needed -> Ok (exact fit).
        EXPECT_EQ(pwriteStream(ctx, inlineInode, inlineMap, blkSz, oneByte, 1U, t1).status, StreamStatus::Ok);
    }
    {
        auto pool = std::make_unique<StreamDataPool>();
        ExtentAllocator alloc { };
        ASSERT_EQ(initExtentAllocator(alloc, 200ULL, 1ULL), AllocStatus::Ok);
        FileStreamContext ctx { pool.get(), &alloc, 2ULL };
        for (size_t i = 0U; i < ironduke::posix::kMaxStreamDataBlocks - 32U; ++i) {
            pool->occupied[i]     = true;
            pool->blockIndices[i] = 30000ULL + i;
            ++pool->count;
        }
        InodeRecord inode = makeRegularInode(16ULL, 1ULL);
        FileExtentMap map { };
        std::vector<uint8_t> tooMany(static_cast<size_t>(blkSz * 33ULL), 0x22U);
        EXPECT_EQ(
            pwriteStream(ctx, inode, map, 0ULL, tooMany.data(), tooMany.size(), t1).status, StreamStatus::OutOfSpace);
        std::vector<uint8_t> exact32(static_cast<size_t>(blkSz * 32ULL), 0x22U);
        EXPECT_EQ(pwriteStream(ctx, inode, map, 0ULL, exact32.data(), exact32.size(), t1).status, StreamStatus::Ok);
    }
}

TEST(Phase005Fault, EscapeRemediationPathDirOrphanTruncateAndReflink)
{
    // 1. truncateExtentMap refuses to leave non-empty inline file with byteLength > 256.
    InodeRecord ino { };
    FileExtentMap map { };
    const uint8_t payload[10] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    ASSERT_EQ(storeInlinePayload(ino, map, payload, sizeof(payload)), ExtentMapStatus::Ok);
    truncateExtentMap(map, 5000ULL);
    EXPECT_TRUE(map.isInline);
    EXPECT_EQ(map.byteLength, 10ULL);

    // 2. PathResolver rejects trailing slash or dot-dot traversal through a regular file.
    auto view                        = std::make_unique<PathNamespaceView>();
    view->chrootInode                = { 1ULL };
    view->rootSubvolumeId            = 1ULL;
    view->dirCount                   = 1U;
    view->directories[0].dirInode    = { 1ULL };
    view->directories[0].subvolumeId = 1ULL;
    ASSERT_EQ(insertDirEntry(view->directories[0], "file", 4U, { 2ULL }, PosixNodeKind::Regular), DirStatus::Ok);
    ResolvedPath rp { };
    EXPECT_EQ(resolvePath(*view, "/file/", 6U, rp), PathStatus::NotDirectory);
    EXPECT_EQ(resolvePath(*view, "/file/../file", 13U, rp), PathStatus::NotDirectory);

    // 3. ShadowBTree directory stores full 64-bit InodeId >= 2^36.
    auto dStore = std::make_unique<ironduke::cow::ShadowBlockStore>();
    auto dAlloc = std::make_unique<ExtentAllocator>();
    ASSERT_EQ(initExtentAllocator(*dAlloc, 256ULL, 1ULL), AllocStatus::Ok);
    ironduke::cow::ShadowMutationContext dCtx { dStore.get(), dAlloc.get(), 1ULL, 2ULL, nullptr, false };
    DirectoryBTree sdir { };
    sdir.dirInode    = { 1ULL };
    sdir.subvolumeId = 1ULL;
    sdir.shadowCtx   = &dCtx;
    const InodeId bigId { 1ULL << 37U };
    ASSERT_EQ(insertDirEntry(sdir, "bigino", 6U, bigId, PosixNodeKind::Regular), DirStatus::Ok);
    DirEntry hit { };
    ASSERT_EQ(lookupDirEntry(sdir, "bigino", 6U, hit), DirStatus::Ok);
    EXPECT_EQ(hit.targetInode.value, bigId.value);

    // 4. Orphan-pending directory refuses createNode and linkNode.
    auto ns                         = std::make_unique<MutableNamespace>();
    ns->inodes[0].active            = true;
    ns->inodes[0].parentDir         = { 1ULL };
    ns->inodes[0].inode.id          = { 1ULL };
    ns->inodes[0].inode.subvolumeId = 1ULL;
    ns->inodes[0].inode.kind        = PosixNodeKind::Directory;
    ns->inodes[0].inode.linkCount   = 2ULL;
    ns->dirs[0].dirInode            = { 1ULL };
    ns->dirs[0].subvolumeId         = 1ULL;
    InodeId orphanDir { };
    InodeId child { };
    ASSERT_EQ(createNode(*ns, { 1ULL }, "dir", 3U, PosixNodeKind::Directory, orphanDir), MutationStatus::Ok);
    ns->inodes[findInodeSlot(*ns, orphanDir)].openDescriptors = 1U;
    ASSERT_EQ(unlinkEntry(*ns, { 1ULL }, "dir", 3U), MutationStatus::Ok);
    EXPECT_EQ(createNode(*ns, orphanDir, "zombie", 6U, PosixNodeKind::Regular, child), MutationStatus::NotFound);

    // 5. Self-reflink keeps refcount at 1; overwriting dst releases prior dst extents.
    auto rAlloc = std::make_unique<ExtentAllocator>();
    ASSERT_EQ(initExtentAllocator(*rAlloc, 256ULL, 1ULL), AllocStatus::Ok);
    ExtentRange eA { };
    ExtentRange eB { };
    ASSERT_EQ(allocateExtent(*rAlloc, 1ULL, eA), AllocStatus::Ok);
    ASSERT_EQ(allocateExtent(*rAlloc, 1ULL, eB), AllocStatus::Ok);
    InodeRecord inoA = makeRegularInode(10ULL, 1ULL);
    InodeRecord inoB = makeRegularInode(11ULL, 1ULL);
    FileExtentMap mapA { };
    FileExtentMap mapB { };
    ASSERT_EQ(bindBlockExtent(mapA, 0ULL, eA, false), ExtentMapStatus::Ok);
    ASSERT_EQ(bindBlockExtent(mapB, 0ULL, eB, false), ExtentMapStatus::Ok);
    ASSERT_EQ(cloneFileExtents(*rAlloc, inoA, mapA, inoA, mapA).status, ReflinkStatus::Ok);
    ASSERT_EQ(cloneFileExtents(*rAlloc, inoA, mapA, inoB, mapB).status, ReflinkStatus::Ok);
    for (size_t i = 0U; i < rAlloc->entryCount; ++i) {
        if (rAlloc->entries[i].range.startBlock == eA.startBlock) {
            EXPECT_EQ(rAlloc->entries[i].refCount, 2ULL);
        }
        if (rAlloc->entries[i].range.startBlock == eB.startBlock) {
            EXPECT_EQ(rAlloc->entries[i].refCount, 0ULL);
            EXPECT_TRUE(rAlloc->entries[i].quarantined);
        }
    }
}

TEST(Phase005Security, TrailingSlashSymlinkPortalAndOrphanRenameRejected)
{
    auto view                     = std::make_unique<PathNamespaceView>();
    view->chrootInode             = { 1ULL };
    view->rootSubvolumeId         = 1ULL;
    view->dirCount                = 1U;
    view->directories[0].dirInode = { 1ULL };
    ASSERT_EQ(insertDirEntry(view->directories[0], "file.txt", 8U, { 2ULL }, PosixNodeKind::Regular), DirStatus::Ok);
    ASSERT_EQ(insertDirEntry(view->directories[0], "sym", 3U, { 3ULL }, PosixNodeKind::Symlink), DirStatus::Ok);
    view->symlinkCount             = 1U;
    view->symlinks[0].active       = true;
    view->symlinks[0].symlinkInode = { 3ULL };
    std::memcpy(view->symlinks[0].target, "file.txt", 8U);
    view->symlinks[0].targetLen = 8U;
    ResolvedPath res { };
    EXPECT_EQ(resolvePath(*view, "/sym/", 5U, res), PathStatus::NotDirectory);

    auto ns = std::make_unique<MutableNamespace>();
    initRootNamespace(*ns, 1ULL);
    InodeId oDir { };
    InodeId live { };
    ASSERT_EQ(createNode(*ns, { 1ULL }, "odir", 4U, PosixNodeKind::Directory, oDir), MutationStatus::Ok);
    ASSERT_EQ(createNode(*ns, { 1ULL }, "live", 4U, PosixNodeKind::Regular, live), MutationStatus::Ok);
    const size_t oSlot                = findInodeSlot(*ns, oDir);
    ns->inodes[oSlot].openDescriptors = 1U;
    ASSERT_EQ(unlinkEntry(*ns, { 1ULL }, "odir", 4U), MutationStatus::Ok);
    EXPECT_EQ(renameEntry(*ns, { 1ULL }, "live", oDir, "stranded"), MutationStatus::NotFound);
    InodeId badKind { };
    EXPECT_EQ(
        createNode(*ns, { 1ULL }, "bad", 3U, static_cast<PosixNodeKind>(99U), badKind), MutationStatus::InvalidArgs);
}

TEST(Phase005Security, PortalParentRestoresSubvolumeAndDepthLimitRejectsCycle)
{
    auto view                     = std::make_unique<PathNamespaceView>();
    view->chrootInode             = { 1ULL };
    view->rootSubvolumeId         = 1ULL;
    view->dirCount                = 2U;
    view->directories[0].dirInode = { 1ULL };
    view->directories[1].dirInode = { 20ULL };
    ASSERT_EQ(insertDirEntry(view->directories[0], "mnt", 3U, { 2ULL }, PosixNodeKind::Directory), DirStatus::Ok);
    ASSERT_EQ(insertDirEntry(view->directories[0], "rootfile", 8U, { 3ULL }, PosixNodeKind::Regular), DirStatus::Ok);
    ASSERT_EQ(insertDirEntry(view->directories[1], "child", 5U, { 21ULL }, PosixNodeKind::Regular), DirStatus::Ok);
    SubvolumePortalTable portals { };
    ASSERT_EQ(registerPortal(portals, { 1ULL, { 2ULL }, { 2ULL }, { 20ULL }, true }), PortalStatus::Ok);
    ResolvedPath res { };
    ASSERT_EQ(resolvePath(*view, "/mnt/../rootfile", 16U, res, &portals), PathStatus::Ok);
    EXPECT_EQ(res.subvolumeId, 1ULL);
    EXPECT_EQ(res.targetInode.value, 3ULL);

    // 17-hop portal chain exceeds kMaxPortalDepth (16) and must return PortalCycle.
    SubvolumePortalTable deepPortals { };
    for (uint64_t s = 1ULL; s <= 17ULL; ++s) {
        ASSERT_EQ(registerPortal(deepPortals, { s, { 100ULL + s }, { s + 1ULL }, { 100ULL + s + 1ULL }, true }),
            PortalStatus::Ok);
    }
    ironduke::cow::SubvolumeId outSub { };
    InodeId outRoot { };
    EXPECT_EQ(traversePortal(deepPortals, 1ULL, { 101ULL }, outSub, outRoot), PortalStatus::PortalCycle);

    // Trailing slash inside symlink target enforces directory resolution.
    view->symlinkCount             = 1U;
    view->symlinks[0].active       = true;
    view->symlinks[0].symlinkInode = { 4ULL };
    std::memcpy(view->symlinks[0].target, "rootfile/", 9U);
    view->symlinks[0].targetLen = 9U;
    ASSERT_EQ(insertDirEntry(view->directories[0], "symdir", 6U, { 4ULL }, PosixNodeKind::Symlink), DirStatus::Ok);
    EXPECT_EQ(resolvePath(*view, "/symdir", 7U, res), PathStatus::NotDirectory);
}

} // namespace
