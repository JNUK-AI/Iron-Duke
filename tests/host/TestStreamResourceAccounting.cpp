#include "ironduke/boot/GptPartitionLocator.hpp"
#include "ironduke/boot/UefiBlockAdapter.hpp"
#include "ironduke/boot/VerifiedBootLoader.hpp"
#include "ironduke/cas/TensorSharedWindow.hpp"
#include "ironduke/cli/VolumeFormatter.hpp"
#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/disk/CheckedArithmetic.hpp"
#include "ironduke/ipc/SmpServerDispatcher.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/FileStreamIo.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/posix/NamespaceMutations.hpp"
#include "ironduke/raid/RaidZParityEngine.hpp"
#include "ironduke/workspace/SnapshotEngine.hpp"
#include "ironduke/workspace/SubvolumeRollback.hpp"

#include <gtest/gtest.h>
#include <memory>
#include <stdint.h>

namespace {

using ironduke::disk::checkedAdd;
using ironduke::disk::checkedAlignUp;
using ironduke::disk::checkedCeilDiv;
using ironduke::disk::checkedInclusiveSpan;
using ironduke::disk::checkedMultiply;
using ironduke::disk::isValidRange;

struct DummyBootReader {
    uint32_t blockBytes() const noexcept
    {
        return 4096U;
    }
    bool isPresent() const noexcept
    {
        return true;
    }
    bool readFirmwareBlocks(uint64_t, size_t, uint8_t*) const noexcept
    {
        return false;
    }
};

TEST(StreamResourceAccounting, StructFootprintsWithinBudgets)
{
    EXPECT_LE(sizeof(ironduke::cow::ExtentAllocator), 16384U);
    EXPECT_LE(sizeof(ironduke::posix::FileExtentMap), 4096U);
    EXPECT_LE(sizeof(ironduke::posix::InodeRecord), 512U);
}

TEST(StreamResourceAccounting, CheckedArithmeticAllBranches)
{
    uint64_t out = 0ULL;
    EXPECT_TRUE(checkedAdd(10ULL, 20ULL, out));
    EXPECT_EQ(out, 30ULL);
    EXPECT_FALSE(checkedAdd(UINT64_MAX, 1ULL, out));
    EXPECT_EQ(out, 0ULL);

    EXPECT_TRUE(checkedMultiply(0ULL, UINT64_MAX, out));
    EXPECT_EQ(out, 0ULL);
    EXPECT_TRUE(checkedMultiply(6ULL, 7ULL, out));
    EXPECT_EQ(out, 42ULL);
    EXPECT_FALSE(checkedMultiply(UINT64_MAX, 2ULL, out));
    EXPECT_EQ(out, 0ULL);

    EXPECT_TRUE(isValidRange(0ULL, 0ULL, 0ULL));
    EXPECT_TRUE(isValidRange(10ULL, 5ULL, 15ULL));
    EXPECT_FALSE(isValidRange(16ULL, 0ULL, 15ULL));
    EXPECT_FALSE(isValidRange(10ULL, 6ULL, 15ULL));

    EXPECT_FALSE(checkedAlignUp(10ULL, 0ULL, out));
    EXPECT_FALSE(checkedAlignUp(10ULL, 3ULL, out));
    EXPECT_FALSE(checkedAlignUp(UINT64_MAX, 4096ULL, out));
    EXPECT_TRUE(checkedAlignUp(1ULL, 4096ULL, out));
    EXPECT_EQ(out, 4096ULL);

    EXPECT_FALSE(checkedCeilDiv(10ULL, 0ULL, out));
    EXPECT_TRUE(checkedCeilDiv(0ULL, 4096ULL, out));
    EXPECT_EQ(out, 0ULL);
    EXPECT_TRUE(checkedCeilDiv(4096ULL, 4096ULL, out));
    EXPECT_EQ(out, 1ULL);
    EXPECT_TRUE(checkedCeilDiv(4097ULL, 4096ULL, out));
    EXPECT_EQ(out, 2ULL);
    EXPECT_TRUE(checkedCeilDiv(UINT64_MAX, 4096ULL, out));

    EXPECT_FALSE(checkedInclusiveSpan(5ULL, 4ULL, out));
    EXPECT_FALSE(checkedInclusiveSpan(0ULL, UINT64_MAX, out));
    EXPECT_TRUE(checkedInclusiveSpan(10ULL, 10ULL, out));
    EXPECT_EQ(out, 1ULL);
}

TEST(StreamResourceAccounting, CrossModuleOverflowRegressions)
{
    // Boot media spanning [0, UINT64_MAX] must fail closed instead of wrapping to 0.
    ironduke::boot::FirmwareMediaDescriptor fullWrap { 4096U, 0ULL, UINT64_MAX, true };
    EXPECT_EQ(ironduke::boot::validateUefiPartitionMedia(fullWrap), ironduke::boot::UefiReadStatus::InvalidMedia);
    uint64_t lba = 0ULL;
    size_t cnt   = 0U;
    EXPECT_EQ(ironduke::boot::translateFilesystemBlockToLba(fullWrap, 0ULL, lba, cnt),
        ironduke::boot::UefiReadStatus::InvalidMedia);
    DummyBootReader reader { };
    ironduke::disk::SuperblockHeader sb { };
    ironduke::cow::ShadowTreeRoot rt { };
    EXPECT_EQ(ironduke::boot::resolveBootSuperblockAndRoot(reader, fullWrap, sb, rt),
        ironduke::boot::BootLoadStatus::ReadFailed);

    // GPT build refuses usableLast == UINT64_MAX without wrapping backup header LBA.
    ironduke::boot::GptPartitionSpan span { };
    uint8_t hdr[ironduke::boot::kGptSectorBytes] { };
    uint8_t entries[ironduke::boot::kGptEntryBytes] { };
    hdr[0] = 0xABU;
    ironduke::boot::buildGptTableWire(&span, 1U, UINT64_MAX, hdr, entries);
    EXPECT_EQ(hdr[0], 0xABU);

    // RAID-Z write rejects stripeIndex multiplication overflow.
    ironduke::disk::BlockBuffer d0 { };
    ironduke::disk::BlockBuffer d1 { };
    ironduke::disk::BlockBuffer p0 { };
    ironduke::raid::RaidZStripe stripe { };
    stripe.profile                               = ironduke::raid::RaidProfile::RaidZ1;
    stripe.memberCount                           = 3U;
    stripe.stripeIndex                           = UINT64_MAX;
    stripe.memberBuffers[0]                      = &d0;
    stripe.memberBuffers[1]                      = &d1;
    stripe.memberBuffers[2]                      = &p0;
    stripe.memberOnline[0]                       = true;
    stripe.memberOnline[1]                       = true;
    stripe.memberOnline[2]                       = true;
    const ironduke::disk::BlockBuffer* inputs[2] = { &d0, &d1 };
    EXPECT_EQ(ironduke::raid::writeFullStripe(stripe, 1ULL, 1ULL, inputs, 2U),
        ironduke::raid::RaidZStatus::WriteHoleRejected);

    // TAR formatter rejects truncated archive without inflating totalBytes.
    uint8_t tar[512] { };
    tar[0]                          = 'a';
    tar[124]                        = '1';
    tar[125]                        = '0';
    tar[126]                        = '0';
    tar[127]                        = '0'; // 512 B payload missing from 512 B buffer.
    auto ns                         = std::make_unique<ironduke::posix::MutableNamespace>();
    ns->subvolumeId                 = 1ULL;
    ns->nextInodeNumber             = 2ULL;
    ns->inodes[0].active            = true;
    ns->inodes[0].parentDir         = ironduke::posix::InodeId { 1ULL };
    ns->inodes[0].inode.id          = ironduke::posix::InodeId { 1ULL };
    ns->inodes[0].inode.subvolumeId = 1ULL;
    ns->inodes[0].inode.kind        = ironduke::posix::PosixNodeKind::Directory;
    ns->inodes[0].inode.linkCount   = 2ULL;
    ns->inodes[0].inode.mode        = 0755U;
    ns->inodes[0].inode.generation  = 1ULL;
    ns->dirs[0].dirInode            = ironduke::posix::InodeId { 1ULL };
    ironduke::cli::ImportEntrySummary sum { };
    EXPECT_EQ(ironduke::cli::populateFromTar(*ns, tar, sizeof(tar), sum), ironduke::cli::FormatStatus::CorruptArchive);
    EXPECT_EQ(sum.totalBytes, 0ULL);
    EXPECT_EQ(sum.entriesImported, 0U);
}

TEST(StreamResourceAccounting, CommitExclusiveSerialisationAcrossSharedAllocator)
{
    using ironduke::ipc::acquireLockOrdered;
    using ironduke::ipc::DispatchStatus;
    using ironduke::ipc::LockRank;
    using ironduke::ipc::releaseLockOrdered;
    using ironduke::ipc::SmpServerDispatcher;

    SmpServerDispatcher disp { };
    disp.volumeMounted = true;
    ASSERT_EQ(acquireLockOrdered(disp, 0U, LockRank::CommitExclusive), DispatchStatus::Ok);
    EXPECT_EQ(acquireLockOrdered(disp, 1U, LockRank::CommitExclusive), DispatchStatus::Busy);
    EXPECT_EQ(acquireLockOrdered(disp, 1U, LockRank::ReadShared), DispatchStatus::Busy);
    ASSERT_EQ(releaseLockOrdered(disp, 0U, LockRank::CommitExclusive), DispatchStatus::Ok);
    EXPECT_EQ(acquireLockOrdered(disp, 1U, LockRank::CommitExclusive), DispatchStatus::Ok);
    EXPECT_EQ(releaseLockOrdered(disp, 1U, LockRank::CommitExclusive), DispatchStatus::Ok);
    EXPECT_EQ(acquireLockOrdered(disp, 2U, LockRank::ReadShared), DispatchStatus::Ok);
    EXPECT_EQ(acquireLockOrdered(disp, 3U, LockRank::ReadShared), DispatchStatus::Ok);
    EXPECT_EQ(acquireLockOrdered(disp, 0U, LockRank::CommitExclusive), DispatchStatus::Busy);
    EXPECT_EQ(releaseLockOrdered(disp, 2U, LockRank::ReadShared), DispatchStatus::Ok);
    EXPECT_EQ(releaseLockOrdered(disp, 3U, LockRank::ReadShared), DispatchStatus::Ok);
}

} // namespace
