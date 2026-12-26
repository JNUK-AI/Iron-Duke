#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"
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
    ASSERT_EQ(truncateStream(small, smap, 4ULL, t2).status, StreamStatus::Ok);
    EXPECT_EQ(small.byteLength, 4ULL);
    ASSERT_EQ(truncateStream(inode, map, 100ULL, t2).status, StreamStatus::Ok);
    EXPECT_EQ(map.extentCount, 1U);
    ASSERT_EQ(truncateStream(inode, map, 0ULL, t2).status, StreamStatus::Ok);
    EXPECT_EQ(map.extentCount, 0U);

    // Growing an empty inline file past 256 B switches cleanly out of inline mode.
    InodeRecord emptyFile = makeRegularInode(7ULL, 1ULL);
    FileExtentMap emap { };
    ASSERT_EQ(truncateStream(emptyFile, emap, 1024ULL, t2).status, StreamStatus::Ok);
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
    EXPECT_EQ(truncateStream(dirNode, map, 0ULL, t1).status, StreamStatus::NotRegularFile);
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

} // namespace
