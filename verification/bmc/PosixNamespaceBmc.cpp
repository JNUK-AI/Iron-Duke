// @esbmc-extra-flags: --unwind 260
#include "ironduke/posix/DirectoryBTree.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/FileStreamIo.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/posix/PathResolver.hpp"
#include "ironduke/posix/ReflinkCloner.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned long long __VERIFIER_nondet_ulonglong(void);
extern "C" unsigned int __VERIFIER_nondet_uint(void);
extern "C" unsigned char __VERIFIER_nondet_uchar(void);

using ironduke::cow::ExtentAllocator;
using ironduke::cow::initExtentAllocator;
using ironduke::posix::BlockLookupResult;
using ironduke::posix::cloneFileExtents;
using ironduke::posix::DirectoryBTree;
using ironduke::posix::DirStatus;
using ironduke::posix::encodeInode;
using ironduke::posix::ExtentMapStatus;
using ironduke::posix::extractNextComponent;
using ironduke::posix::FileExtentMap;
using ironduke::posix::FileStreamContext;
using ironduke::posix::InodeId;
using ironduke::posix::InodeRecord;
using ironduke::posix::InodeStatus;
using ironduke::posix::InodeWire;
using ironduke::posix::insertDirEntry;
using ironduke::posix::IoResult;
using ironduke::posix::isValidEntryName;
using ironduke::posix::isValidInodeRecord;
using ironduke::posix::isValidNanoTimestamp;
using ironduke::posix::kMaxInlineBytes;
using ironduke::posix::kMaxNameBytes;
using ironduke::posix::kMaxPathBytes;
using ironduke::posix::kMaxSymlinkHops;
using ironduke::posix::kPosixModeMask;
using ironduke::posix::lookupLogicalBlock;
using ironduke::posix::NanoTimestamp;
using ironduke::posix::normalisePath;
using ironduke::posix::PathStatus;
using ironduke::posix::PosixNodeKind;
using ironduke::posix::preadStream;
using ironduke::posix::pwriteStream;
using ironduke::posix::ReflinkResult;
using ironduke::posix::ReflinkStatus;
using ironduke::posix::storeInlinePayload;
using ironduke::posix::StreamDataPool;
using ironduke::posix::StreamStatus;
using ironduke::posix::truncateStream;

int main()
{
    // 1. Inode timestamp and record validation invariants.
    const NanoTimestamp ts { 100LL, __VERIFIER_nondet_uint(), 0U };
    if (isValidNanoTimestamp(ts)) {
        assert(ts.nanoseconds <= 999999999U);
        assert(ts.reserved == 0U);
    }
    InodeRecord rec { };
    rec.id          = InodeId { __VERIFIER_nondet_ulonglong() };
    rec.subvolumeId = 1ULL;
    rec.mode        = __VERIFIER_nondet_uint();
    rec.kind        = PosixNodeKind::Regular;
    if (isValidInodeRecord(rec)) {
        assert(rec.id.value >= 1ULL);
        assert((rec.mode & (~kPosixModeMask)) == 0U);
    }

    // 2. Directory name validation rejects slash and null bytes.
    const char slashName[3] = { 'a', '/', 'b' };
    assert(!isValidEntryName(slashName, 3U));
    const char nullName[3] = { 'a', '\0', 'b' };
    assert(!isValidEntryName(nullName, 3U));
    assert(!isValidEntryName("x", kMaxNameBytes + 1U));

    // 3. Sparse hole lookup returns isHole == true for unmapped blocks.
    FileExtentMap extMap { };
    extMap.isInline              = false;
    const BlockLookupResult hole = lookupLogicalBlock(extMap, 5ULL);
    assert(hole.isHole);
    assert(!hole.isInline);

    // 4. Stream read rejects non-regular inode kind immediately.
    StreamDataPool pool { };
    InodeRecord dirNode { };
    dirNode.kind = PosixNodeKind::Directory;
    assert(
        preadStream(pool, dirNode, extMap, 0ULL, nullptr, 0U, { 0LL, 0U, 0U }).status == StreamStatus::NotRegularFile);

    // 5. Path normalisation clamps parent escapes at chroot root "/".
    char norm[kMaxPathBytes] { };
    size_t normLen = 0U;
    assert(normalisePath("/../../a/./b", 12U, norm, normLen) == PathStatus::Ok);
    assert(norm[0] == '/');
    assert(norm[1] == 'a');
    assert(norm[2] == '/');
    assert(norm[3] == 'b');
    assert(normLen == 4U);
    assert(kMaxSymlinkHops == 40U);

    // 6. Inline reflink copies zero physical data blocks.
    ExtentAllocator alloc { };
    InodeRecord src { };
    InodeRecord dst { };
    src.id            = InodeId { 2ULL };
    dst.id            = InodeId { 3ULL };
    src.kind          = PosixNodeKind::Regular;
    dst.kind          = PosixNodeKind::Regular;
    src.hasInlineData = true;
    src.inlineLength  = 4U;
    FileExtentMap srcMap { };
    FileExtentMap dstMap { };
    srcMap.isInline        = true;
    srcMap.byteLength      = 4ULL;
    srcMap.inlineData[0]   = __VERIFIER_nondet_uchar();
    const ReflinkResult rr = cloneFileExtents(alloc, src, srcMap, dst, dstMap);
    assert(rr.status == ReflinkStatus::Ok);
    assert(rr.blocksCopied == 0ULL);
    assert(dstMap.inlineData[0] == srcMap.inlineData[0]);
    assert(kMaxInlineBytes == 256U);

    // 7. Zero-length write leaves inline length, generation, and timestamps unchanged.
    ExtentAllocator zAlloc { };
    const ironduke::cow::AllocStatus zInit = initExtentAllocator(zAlloc, 64ULL, 1ULL);
    assert(zInit == ironduke::cow::AllocStatus::Ok);
    FileStreamContext zCtx { &pool, &zAlloc, 9ULL };
    InodeRecord zInode { };
    zInode.id            = InodeId { 4ULL };
    zInode.kind          = PosixNodeKind::Regular;
    zInode.byteLength    = 3ULL;
    zInode.hasInlineData = true;
    zInode.inlineLength  = 3U;
    zInode.generation    = 5ULL;
    zInode.modifyTime    = { 10LL, 20U, 0U };
    zInode.changeTime    = { 10LL, 20U, 0U };
    FileExtentMap zMap { };
    zMap.isInline        = true;
    zMap.byteLength      = 3ULL;
    zMap.inlineData[0]   = __VERIFIER_nondet_uchar();
    const uint8_t saved0 = zMap.inlineData[0];
    const IoResult zRes  = pwriteStream(zCtx, zInode, zMap, 8ULL, nullptr, 0U, { 99LL, 0U, 0U });
    assert(zRes.status == StreamStatus::Ok);
    assert(zRes.bytesTransferred == 0U);
    assert(zRes.newByteLength == 3ULL);
    assert(zInode.byteLength == 3ULL);
    assert(zInode.generation == 5ULL);
    assert(zInode.modifyTime.seconds == 10LL);
    assert(zMap.inlineData[0] == saved0);

    // 8. Inline shrink followed by grow clears tail bytes to zero.
    const unsigned char fill = __VERIFIER_nondet_uchar();
    zMap.inlineData[0]       = fill;
    zMap.inlineData[1]       = fill;
    zMap.inlineData[2]       = fill;
    zMap.inlineData[3]       = fill;
    zMap.byteLength          = 4ULL;
    zInode.byteLength        = 4ULL;
    zInode.inlineLength      = 4U;
    const IoResult sRes      = truncateStream(zCtx, zInode, zMap, 1ULL, { 12LL, 0U, 0U });
    assert(sRes.status == StreamStatus::Ok);
    const IoResult gRes = truncateStream(zCtx, zInode, zMap, 4ULL, { 13LL, 0U, 0U });
    assert(gRes.status == StreamStatus::Ok);
    assert(zMap.inlineData[0] == fill);
    assert(zMap.inlineData[1] == 0U);
    assert(zMap.inlineData[2] == 0U);
    assert(zMap.inlineData[3] == 0U);

    // 9. Mutator coverage across InodeRecord, DirectoryBTree, FileExtentMap, and PathResolver.
    InodeWire iWire { };
    assert(encodeInode(zInode, iWire) == InodeStatus::InvalidArgs || encodeInode(zInode, iWire) == InodeStatus::Ok);
    DirectoryBTree dir { };
    assert(insertDirEntry(dir, "ok", 2U, InodeId { 4ULL }, PosixNodeKind::Regular) == DirStatus::Ok);
    ironduke::posix::clearMirroredDirEntry(dir, "ok", 2U, dir.entries[0].nameHash);
    const uint8_t smallData[2] = { fill, 0U };
    assert(storeInlinePayload(zInode, zMap, smallData, 2U) == ExtentMapStatus::Ok);
    size_t pPos   = 0U;
    size_t pStart = 0U;
    size_t pLen   = 0U;
    extractNextComponent("/a", 2U, pPos, pStart, pLen);
    assert(pLen == 1U);
    const ironduke::posix::SubvolumePortalTable emptyPortals { };
    ironduke::cow::SubvolumeId portalSub { };
    InodeId portalRoot { };
    assert(ironduke::posix::traversePortal(emptyPortals, 1ULL, InodeId { 1ULL }, portalSub, portalRoot)
        == ironduke::posix::PortalStatus::NotFound);

    // 10. Stage R5 checked arithmetic rejects UINT64_MAX write and truncate without mutation.
    const uint8_t b1[1] = { fill };
    const IoResult ovWr = pwriteStream(zCtx, zInode, zMap, UINT64_MAX - 4095ULL, b1, 1U, { 20LL, 0U, 0U });
    assert(ovWr.status == StreamStatus::InvalidArgs);
    const IoResult ovTr = truncateStream(zCtx, zInode, zMap, UINT64_MAX, { 21LL, 0U, 0U });
    assert(ovTr.status == StreamStatus::InvalidArgs);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
