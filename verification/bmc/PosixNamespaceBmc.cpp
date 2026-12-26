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
using ironduke::posix::BlockLookupResult;
using ironduke::posix::cloneFileExtents;
using ironduke::posix::FileExtentMap;
using ironduke::posix::InodeId;
using ironduke::posix::InodeRecord;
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
using ironduke::posix::ReflinkResult;
using ironduke::posix::ReflinkStatus;
using ironduke::posix::StreamDataPool;
using ironduke::posix::StreamStatus;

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
    extMap.isInline = false;
    const BlockLookupResult hole = lookupLogicalBlock(extMap, 5ULL);
    assert(hole.isHole);
    assert(!hole.isInline);

    // 4. Stream read rejects non-regular inode kind immediately.
    StreamDataPool pool { };
    InodeRecord dirNode { };
    dirNode.kind = PosixNodeKind::Directory;
    assert(preadStream(pool, dirNode, extMap, 0ULL, nullptr, 0U, { 0LL, 0U, 0U }).status
        == StreamStatus::NotRegularFile);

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
    srcMap.isInline      = true;
    srcMap.byteLength    = 4ULL;
    srcMap.inlineData[0] = __VERIFIER_nondet_uchar();
    const ReflinkResult rr = cloneFileExtents(alloc, src, srcMap, dst, dstMap);
    assert(rr.status == ReflinkStatus::Ok);
    assert(rr.blocksCopied == 0ULL);
    assert(dstMap.inlineData[0] == srcMap.inlineData[0]);
    assert(kMaxInlineBytes == 256U);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
