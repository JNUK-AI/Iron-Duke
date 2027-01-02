#include "ironduke/access/AdvisoryLockTable.hpp"
#include "ironduke/access/AuthorityGate.hpp"
#include "ironduke/access/CapabilityBadge.hpp"
#include "ironduke/access/PosixDacEvaluator.hpp"
#include "ironduke/access/SpaceReservationGuard.hpp"
#include "ironduke/access/SubvolumeQuotaTracker.hpp"

#include <gtest/gtest.h>

#include <memory>
#include <stdint.h>

namespace {

using ironduke::access::AdvisoryLockTable;
using ironduke::access::allocateWithReservation;
using ironduke::access::applyLock;
using ironduke::access::authoriseOperation;
using ironduke::access::AuthorityContext;
using ironduke::access::AuthorityDecision;
using ironduke::access::BadgeStatus;
using ironduke::access::ByteRangeLock;
using ironduke::access::CallerCreds;
using ironduke::access::callerMatchesGroup;
using ironduke::access::canAllocateForSubvolume;
using ironduke::access::CapabilityBadge;
using ironduke::access::CapabilityBadgeWire;
using ironduke::access::chargeQuota;
using ironduke::access::clearSpecialBitsOnWrite;
using ironduke::access::configureSubvolumeQuota;
using ironduke::access::DacRequest;
using ironduke::access::DacStatus;
using ironduke::access::decodeBadgeWire;
using ironduke::access::delegateBadge;
using ironduke::access::encodeBadgeWire;
using ironduke::access::evaluatePosixDac;
using ironduke::access::extractEffectiveClassBits;
using ironduke::access::findQuotaSlot;
using ironduke::access::GateVerdict;
using ironduke::access::hasConflictingPeerLock;
using ironduke::access::initReservationGuard;
using ironduke::access::intervalsOverlap;
using ironduke::access::kAccessExec;
using ironduke::access::kAccessRead;
using ironduke::access::kAccessWrite;
using ironduke::access::kAllCapabilityRights;
using ironduke::access::kMaxAdvisoryLocks;
using ironduke::access::kMaxQuotaSubvolumes;
using ironduke::access::kMaxReservationEntries;
using ironduke::access::kMaxSupplementaryGroups;
using ironduke::access::kModeSetGidBit;
using ironduke::access::kModeSetUidBit;
using ironduke::access::kModeStickyBit;
using ironduke::access::kRightExecute;
using ironduke::access::kRightMutateNamespace;
using ironduke::access::kRightRead;
using ironduke::access::kRightWrite;
using ironduke::access::LockKind;
using ironduke::access::LockStatus;
using ironduke::access::minimumBadgeRightsForDac;
using ironduke::access::mintRootBadge;
using ironduke::access::passesStickyBitGuard;
using ironduke::access::QuotaLimits;
using ironduke::access::QuotaStatus;
using ironduke::access::QuotaUsage;
using ironduke::access::releaseProcessLocks;
using ironduke::access::releaseQuota;
using ironduke::access::releaseReservedUsage;
using ironduke::access::ReservationStatus;
using ironduke::access::setReservation;
using ironduke::access::SpaceReservationGuard;
using ironduke::access::SubvolumeQuotaTracker;
using ironduke::access::unmetReservedBlocks;
using ironduke::access::verifyBadge;
using ironduke::cow::SubvolumeId;
using ironduke::posix::InodeId;
using ironduke::posix::InodeRecord;
using ironduke::posix::PosixNodeKind;
using ironduke::security::Digest256;

Digest256 makeServerKey()
{
    Digest256 k { };
    for (size_t i = 0U; i < 32U; ++i) {
        k.bytes[i] = static_cast<uint8_t>(0x30U + i);
    }
    return k;
}

TEST(Phase007Unit, CapabilityBadgeMintVerifyDelegateAndWire)
{
    const Digest256 key = makeServerKey();
    CapabilityBadge root { };
    EXPECT_EQ(mintRootBadge(key, 0ULL, InodeId { 1ULL }, 1ULL, kRightRead, root), BadgeStatus::InvalidScope);
    EXPECT_EQ(mintRootBadge(key, 1ULL, InodeId { 1ULL }, 1ULL, 0U, root), BadgeStatus::InvalidRights);
    EXPECT_EQ(
        mintRootBadge(key, 1ULL, InodeId { 1ULL }, 1ULL, kAllCapabilityRights + 1U, root), BadgeStatus::InvalidRights);

    ASSERT_EQ(mintRootBadge(key, 7ULL, InodeId { 10ULL }, 3ULL, kRightRead | kRightWrite | kRightExecute, root),
        BadgeStatus::Ok);
    EXPECT_EQ(verifyBadge(key, root, 7ULL, 3ULL, kRightRead | kRightWrite), BadgeStatus::Ok);
    EXPECT_EQ(verifyBadge(key, root, 8ULL, 3ULL, kRightRead), BadgeStatus::ScopeMismatch);
    EXPECT_EQ(verifyBadge(key, root, 7ULL, 4ULL, kRightRead), BadgeStatus::ScopeMismatch);
    EXPECT_EQ(verifyBadge(key, root, 7ULL, 3ULL, kRightMutateNamespace), BadgeStatus::ScopeMismatch);

    // Attenuate rights monotonically; widening rights or leaving parent subtree fails closed.
    CapabilityBadge child { };
    ASSERT_EQ(delegateBadge(key, root, InodeId { 12ULL }, true, kRightRead, child), BadgeStatus::Ok);
    EXPECT_EQ(child.delegationDepth, 1U);
    EXPECT_EQ(verifyBadge(key, child, 7ULL, 3ULL, kRightRead), BadgeStatus::Ok);
    EXPECT_EQ(verifyBadge(key, child, 7ULL, 3ULL, kRightWrite), BadgeStatus::ScopeMismatch);
    EXPECT_EQ(delegateBadge(key, child, InodeId { 15ULL }, true, kRightRead | kRightWrite, root),
        BadgeStatus::EscalationRejected);
    EXPECT_EQ(delegateBadge(key, root, InodeId { 99ULL }, false, kRightRead, child), BadgeStatus::EscalationRejected);
    EXPECT_EQ(delegateBadge(key, root, InodeId { 12ULL }, true, 0U, child), BadgeStatus::EscalationRejected);

    // Wire encode/decode round-trip and invalid wire rejection.
    CapabilityBadgeWire wire { };
    encodeBadgeWire(child, wire);
    CapabilityBadge decoded { };
    ASSERT_EQ(decodeBadgeWire(wire, decoded), BadgeStatus::Ok);
    EXPECT_EQ(verifyBadge(key, decoded, 7ULL, 3ULL, kRightRead), BadgeStatus::Ok);
    wire.bytes[0] = 0U;
    wire.bytes[1] = 0U;
    EXPECT_EQ(decodeBadgeWire(wire, decoded), BadgeStatus::CorruptWire);
}

TEST(Phase007Unit, PosixDacOwnerPrecedenceStickyAndSetuidClear)
{
    InodeRecord file { };
    file.kind     = PosixNodeKind::Regular;
    file.ownerUid = 1000U;
    file.ownerGid = 2000U;
    file.mode     = kModeSetUidBit | kModeSetGidBit | 0x01A4U; // 0644 + suid + sgid

    CallerCreds owner { 1000U, 2000U, 0U, { } };
    CallerCreds groupMember { 1001U, 3000U, 1U, { 2000U } };
    CallerCreds other { 1002U, 3000U, 0U, { } };
    CallerCreds superuser { 0U, 0U, 0U, { } };

    EXPECT_TRUE(callerMatchesGroup(groupMember, 2000U));
    EXPECT_FALSE(callerMatchesGroup(other, 2000U));
    EXPECT_EQ(extractEffectiveClassBits(owner, file), 6U);
    EXPECT_EQ(extractEffectiveClassBits(groupMember, file), 4U);
    EXPECT_EQ(extractEffectiveClassBits(other, file), 4U);

    DacRequest readReq { kAccessRead, false, 0U, 0U };
    DacRequest writeReq { kAccessWrite, false, 0U, 0U };
    DacRequest execReq { kAccessExec, false, 0U, 0U };
    EXPECT_EQ(evaluatePosixDac(owner, file, writeReq), DacStatus::Allowed);
    EXPECT_EQ(evaluatePosixDac(groupMember, file, writeReq), DacStatus::Denied);
    EXPECT_EQ(evaluatePosixDac(groupMember, file, readReq), DacStatus::Allowed);
    EXPECT_EQ(evaluatePosixDac(superuser, file, writeReq), DacStatus::Allowed);
    EXPECT_EQ(evaluatePosixDac(superuser, file, execReq), DacStatus::Denied); // no exec bit set anywhere
    EXPECT_EQ(evaluatePosixDac(owner, file, { 0U, false, 0U, 0U }), DacStatus::InvalidRequest);

    CallerCreds tooMany { 1000U, 2000U, kMaxSupplementaryGroups + 1U, { } };
    EXPECT_EQ(evaluatePosixDac(tooMany, file, readReq), DacStatus::InvalidRequest);

    // Sticky-bit delete guard allows root, parent owner, and file owner only.
    DacRequest stickyDel { kAccessWrite, true, kModeStickyBit | 0x01FFU, 500U };
    EXPECT_FALSE(passesStickyBitGuard(other, file, stickyDel));
    EXPECT_EQ(evaluatePosixDac(other, file, stickyDel), DacStatus::StickyDenied);
    EXPECT_TRUE(passesStickyBitGuard(owner, file, stickyDel));
    EXPECT_TRUE(passesStickyBitGuard(superuser, file, stickyDel));
    CallerCreds dirOwner { 500U, 500U, 0U, { } };
    EXPECT_TRUE(passesStickyBitGuard(dirOwner, file, stickyDel));

    // Unprivileged write clears setuid and setgid bits; root write leaves them intact.
    EXPECT_FALSE(clearSpecialBitsOnWrite(superuser, file));
    EXPECT_TRUE(clearSpecialBitsOnWrite(owner, file));
    EXPECT_EQ(file.mode & (kModeSetUidBit | kModeSetGidBit), 0U);
}

TEST(Phase007Unit, AdvisoryLockSplitCoalesceAndProcessRelease)
{
    EXPECT_TRUE(intervalsOverlap(0ULL, 10ULL, 9ULL, 20ULL));
    EXPECT_FALSE(intervalsOverlap(0ULL, 10ULL, 10ULL, 20ULL));

    AdvisoryLockTable table { };
    EXPECT_EQ(applyLock(table, { 0ULL, InodeId { 1ULL }, 1ULL, 0ULL, 10ULL, LockKind::Shared, true }),
        LockStatus::InvalidRange);
    EXPECT_EQ(applyLock(table, { 1ULL, InodeId { 1ULL }, 1ULL, 10ULL, 10ULL, LockKind::Shared, true }),
        LockStatus::InvalidRange);

    // Process 10 locks [0, 100) exclusive, unlocks middle [40, 60) -> splits into 2 intervals.
    ASSERT_EQ(
        applyLock(table, { 1ULL, InodeId { 5ULL }, 10ULL, 0ULL, 100ULL, LockKind::Exclusive, true }), LockStatus::Ok);
    EXPECT_EQ(table.count, 1U);
    ASSERT_EQ(
        applyLock(table, { 1ULL, InodeId { 5ULL }, 10ULL, 40ULL, 60ULL, LockKind::Unlock, true }), LockStatus::Ok);
    EXPECT_EQ(table.count, 2U);

    // Coalesce back by locking [40, 60) exclusive again -> merges into single [0, 100).
    ASSERT_EQ(
        applyLock(table, { 1ULL, InodeId { 5ULL }, 10ULL, 40ULL, 60ULL, LockKind::Exclusive, true }), LockStatus::Ok);
    EXPECT_EQ(table.count, 1U);
    EXPECT_EQ(table.locks[0].startOffset, 0ULL);
    EXPECT_EQ(table.locks[0].endOffset, 100ULL);

    // Fill lock table with disjoint intervals and verify TableFull leaves state unchanged.
    AdvisoryLockTable full { };
    for (size_t i = 0U; i < kMaxAdvisoryLocks; ++i) {
        const uint64_t start = static_cast<uint64_t>(i) * 10ULL;
        ASSERT_EQ(applyLock(full, { 1ULL, InodeId { 1ULL }, 1ULL, start, start + 5ULL, LockKind::Shared, true }),
            LockStatus::Ok);
    }
    EXPECT_EQ(full.count, kMaxAdvisoryLocks);
    EXPECT_EQ(applyLock(full, { 1ULL, InodeId { 1ULL }, 1ULL, 9000ULL, 9010ULL, LockKind::Shared, true }),
        LockStatus::TableFull);
    EXPECT_EQ(full.count, kMaxAdvisoryLocks);
    EXPECT_EQ(releaseProcessLocks(full, 1ULL, InodeId { 1ULL }, 1ULL), kMaxAdvisoryLocks);
    EXPECT_EQ(full.count, 0U);
}

TEST(Phase007Unit, SubvolumeQuotaAndReservationIsolation)
{
    SubvolumeQuotaTracker qt { };
    EXPECT_EQ(configureSubvolumeQuota(qt, SubvolumeId { 0ULL }, { 100ULL, 1ULL, 1ULL }), QuotaStatus::InvalidArgs);
    EXPECT_EQ(chargeQuota(qt, SubvolumeId { 0ULL }, { 1ULL, 0ULL, 0ULL }), QuotaStatus::InvalidArgs);
    EXPECT_EQ(chargeQuota(qt, SubvolumeId { 99ULL }, { 1ULL, 0ULL, 0ULL }), QuotaStatus::NotFound);
    EXPECT_EQ(releaseQuota(qt, SubvolumeId { 0ULL }, { 1ULL, 0ULL, 0ULL }), QuotaStatus::InvalidArgs);
    EXPECT_EQ(releaseQuota(qt, SubvolumeId { 99ULL }, { 1ULL, 0ULL, 0ULL }), QuotaStatus::NotFound);

    ASSERT_EQ(configureSubvolumeQuota(qt, SubvolumeId { 2ULL }, { 8192ULL, 4ULL, 3ULL }), QuotaStatus::Ok);
    ASSERT_EQ(configureSubvolumeQuota(qt, SubvolumeId { 2ULL }, { 16384ULL, 4ULL, 3ULL }), QuotaStatus::Ok);
    EXPECT_NE(findQuotaSlot(qt, SubvolumeId { 2ULL }), kMaxQuotaSubvolumes);
    ASSERT_EQ(chargeQuota(qt, SubvolumeId { 2ULL }, { 4096ULL, 2ULL, 2ULL }), QuotaStatus::Ok);
    EXPECT_EQ(chargeQuota(qt, SubvolumeId { 2ULL }, { 4096ULL, 1ULL, 2ULL }), QuotaStatus::QuotaExceeded);
    EXPECT_EQ(chargeQuota(qt, SubvolumeId { 2ULL }, { UINT64_MAX, 0ULL, 0ULL }), QuotaStatus::QuotaExceeded);
    EXPECT_EQ(releaseQuota(qt, SubvolumeId { 2ULL }, { 5000ULL, 0ULL, 0ULL }), QuotaStatus::Underflow);
    ASSERT_EQ(releaseQuota(qt, SubvolumeId { 2ULL }, { 4096ULL, 2ULL, 2ULL }), QuotaStatus::Ok);

    // Fill quota table to verify TableFull.
    for (size_t i = 0U; i < kMaxQuotaSubvolumes - 1U; ++i) {
        ASSERT_EQ(configureSubvolumeQuota(qt, SubvolumeId { i + 10ULL }, { 1024ULL, 1ULL, 1ULL }), QuotaStatus::Ok);
    }
    EXPECT_EQ(configureSubvolumeQuota(qt, SubvolumeId { 999ULL }, { 1024ULL, 1ULL, 1ULL }), QuotaStatus::TableFull);

    // SpaceReservationGuard basics.
    SpaceReservationGuard guard { };
    EXPECT_EQ(initReservationGuard(guard, 0ULL), ReservationStatus::InvalidArgs);
    ASSERT_EQ(initReservationGuard(guard, 100ULL), ReservationStatus::Ok);
    EXPECT_EQ(setReservation(guard, SubvolumeId { 0ULL }, 10ULL), ReservationStatus::InvalidArgs);
    EXPECT_EQ(setReservation(guard, SubvolumeId { 1ULL }, 120ULL), ReservationStatus::InsufficientPoolSpace);
    ASSERT_EQ(setReservation(guard, SubvolumeId { 1ULL }, 40ULL), ReservationStatus::Ok);
    EXPECT_EQ(unmetReservedBlocks(guard), 40ULL);
    EXPECT_EQ(canAllocateForSubvolume(guard, SubvolumeId { 0ULL }, 1ULL), ReservationStatus::InvalidArgs);
    EXPECT_EQ(canAllocateForSubvolume(guard, SubvolumeId { 2ULL }, 101ULL), ReservationStatus::InsufficientPoolSpace);
    EXPECT_EQ(releaseReservedUsage(guard, SubvolumeId { 0ULL }, 1ULL), ReservationStatus::InvalidArgs);
    EXPECT_EQ(releaseReservedUsage(guard, SubvolumeId { 99ULL }, 1ULL), ReservationStatus::NotFound);
    EXPECT_EQ(releaseReservedUsage(guard, SubvolumeId { 1ULL }, 1ULL), ReservationStatus::Underflow);
    EXPECT_EQ(kMaxReservationEntries, 32U);
}

TEST(Phase007Integration, MultiProcessAdvisoryLocksAndDacWorkflow)
{
    AdvisoryLockTable table { };
    const ByteRangeLock p1Shared { 1ULL, InodeId { 20ULL }, 101ULL, 0ULL, 4096ULL, LockKind::Shared, true };
    const ByteRangeLock p2Shared { 1ULL, InodeId { 20ULL }, 202ULL, 0ULL, 4096ULL, LockKind::Shared, true };
    const ByteRangeLock p3Excl { 1ULL, InodeId { 20ULL }, 303ULL, 2048ULL, 4096ULL, LockKind::Exclusive, true };

    ASSERT_EQ(applyLock(table, p1Shared), LockStatus::Ok);
    ASSERT_EQ(applyLock(table, p2Shared), LockStatus::Ok);
    EXPECT_TRUE(hasConflictingPeerLock(table, p3Excl));
    EXPECT_EQ(applyLock(table, p3Excl), LockStatus::LockConflict);

    // Close p1 and p2 descriptors -> p3 exclusive writer succeeds.
    EXPECT_EQ(releaseProcessLocks(table, 1ULL, InodeId { 20ULL }, 101ULL), 1U);
    EXPECT_EQ(applyLock(table, p3Excl), LockStatus::LockConflict);
    EXPECT_EQ(releaseProcessLocks(table, 1ULL, InodeId { 20ULL }, 202ULL), 1U);
    ASSERT_EQ(applyLock(table, p3Excl), LockStatus::Ok);
}

TEST(Phase007Security, ZeroEscalationDualGateAndForgedBadges)
{
    const Digest256 key = makeServerKey();
    InodeRecord inode { };
    inode.kind     = PosixNodeKind::Regular;
    inode.ownerUid = 1000U;
    inode.ownerGid = 1000U;
    inode.mode     = 0x01A0U; // 0640

    CallerCreds owner { 1000U, 1000U, 0U, { } };
    CallerCreds outsider { 2000U, 2000U, 0U, { } };
    DacRequest readReq { kAccessRead, false, 0U, 0U };
    DacRequest delReq { kAccessWrite, true, 0x01FFU, 1000U };
    EXPECT_EQ(minimumBadgeRightsForDac(delReq), kRightWrite | kRightMutateNamespace);

    CapabilityBadge rwBadge { };
    ASSERT_EQ(mintRootBadge(key, 5ULL, InodeId { 10ULL }, 2ULL, kRightRead | kRightWrite | kRightExecute, rwBadge),
        BadgeStatus::Ok);
    AuthorityContext ctx { key, 2ULL, 5ULL, true, 0U };

    // Both pass -> Authorised.
    const AuthorityDecision ok = authoriseOperation(ctx, rwBadge, owner, inode, readReq);
    EXPECT_TRUE(ok.granted);
    EXPECT_EQ(ok.verdict, GateVerdict::Authorised);

    // Valid badge + DAC denied -> DeniedByDac.
    const AuthorityDecision dacFail = authoriseOperation(ctx, rwBadge, outsider, inode, readReq);
    EXPECT_FALSE(dacFail.granted);
    EXPECT_EQ(dacFail.verdict, GateVerdict::DeniedByDac);

    // Forged badge + DAC allowed -> DeniedByBadge.
    CapabilityBadge forged = rwBadge;
    forged.tag.bytes[0] ^= 0xFFU;
    const AuthorityDecision badgeFail = authoriseOperation(ctx, forged, owner, inode, readReq);
    EXPECT_FALSE(badgeFail.granted);
    EXPECT_EQ(badgeFail.verdict, GateVerdict::DeniedByBadge);
    EXPECT_EQ(badgeFail.badgeOutcome, BadgeStatus::AuthenticationFailed);

    // Outside badge subtree -> DeniedByBadge.
    ctx.targetInsideBadgeSubtree    = false;
    const AuthorityDecision subFail = authoriseOperation(ctx, rwBadge, owner, inode, readReq);
    EXPECT_FALSE(subFail.granted);
    EXPECT_EQ(subFail.verdict, GateVerdict::DeniedByBadge);

    // Zero target subvolume -> InvalidContext.
    ctx.targetSubvolumeId = 0ULL;
    EXPECT_EQ(authoriseOperation(ctx, rwBadge, owner, inode, readReq).verdict, GateVerdict::InvalidContext);
}

TEST(Phase007Fault, RunawayPeerStopsAtReservationPreservingGuaranteedSpace)
{
    SpaceReservationGuard guard { };
    ASSERT_EQ(initReservationGuard(guard, 100ULL), ReservationStatus::Ok);
    ASSERT_EQ(setReservation(guard, SubvolumeId { 1ULL }, 30ULL), ReservationStatus::Ok);

    // Runaway peer subvolume 2 consumes all 70 unreserved blocks, then stops cleanly.
    ASSERT_EQ(allocateWithReservation(guard, SubvolumeId { 2ULL }, 70ULL), ReservationStatus::Ok);
    EXPECT_EQ(allocateWithReservation(guard, SubvolumeId { 2ULL }, 1ULL), ReservationStatus::EncroachesReservation);

    // Reserved subvolume 1 still receives every guaranteed block (30/30).
    ASSERT_EQ(allocateWithReservation(guard, SubvolumeId { 1ULL }, 30ULL), ReservationStatus::Ok);
    EXPECT_EQ(unmetReservedBlocks(guard), 0ULL);
    ASSERT_EQ(releaseReservedUsage(guard, SubvolumeId { 1ULL }, 10ULL), ReservationStatus::Ok);
    EXPECT_EQ(unmetReservedBlocks(guard), 10ULL);
    EXPECT_EQ(allocateWithReservation(guard, SubvolumeId { 2ULL }, 1ULL), ReservationStatus::EncroachesReservation);

    // Parent directory W|X DAC on delete/rename overrides target inode permissions.
    CallerCreds user { 1000U, 1000U, 0U, { } };
    InodeRecord roFile { };
    roFile.id       = InodeId { 99ULL };
    roFile.kind     = PosixNodeKind::Regular;
    roFile.mode     = 0444U;
    roFile.ownerUid = 2000U;
    roFile.ownerGid = 2000U;
    EXPECT_EQ(evaluatePosixDac(user, roFile, { kAccessWrite, true, 0777U, 2000U, 2000U }), DacStatus::Allowed);
    InodeRecord rwFile = roFile;
    rwFile.mode        = 0777U;
    EXPECT_EQ(evaluatePosixDac(user, rwFile, { kAccessWrite, true, 0555U, 2000U, 2000U }), DacStatus::Denied);

    // Real subtree ancestry verification blocks spoofed targetInsideBadgeSubtree booleans.
    auto ns                  = std::make_unique<ironduke::posix::MutableNamespace>();
    ns->subvolumeId          = 1ULL;
    ns->nextInodeNumber      = 2ULL;
    ns->inodes[0].active     = true;
    ns->inodes[0].inode.id   = InodeId { 1ULL };
    ns->inodes[0].inode.kind = PosixNodeKind::Directory;
    ns->dirs[0].dirInode     = InodeId { 1ULL };
    InodeId dirA { };
    InodeId dirB { };
    InodeId childA { };
    ASSERT_EQ(ironduke::posix::createNode(*ns, InodeId { 1ULL }, "a", 1U, PosixNodeKind::Directory, dirA),
        ironduke::posix::MutationStatus::Ok);
    ASSERT_EQ(ironduke::posix::createNode(*ns, InodeId { 1ULL }, "b", 1U, PosixNodeKind::Directory, dirB),
        ironduke::posix::MutationStatus::Ok);
    ASSERT_EQ(ironduke::posix::createNode(*ns, dirA, "f", 1U, PosixNodeKind::Regular, childA),
        ironduke::posix::MutationStatus::Ok);
    Digest256 secret { };
    secret.bytes[0] = 0x66U;
    CapabilityBadge badgeA { };
    ASSERT_EQ(mintRootBadge(secret, 1ULL, dirA, 1ULL, kRightRead, badgeA), BadgeStatus::Ok);
    EXPECT_TRUE(ironduke::access::verifySubtreeDelegation(*ns, badgeA, childA));
    EXPECT_FALSE(ironduke::access::verifySubtreeDelegation(*ns, badgeA, dirB));
    AuthorityContext realCtx { secret, 1ULL, 1ULL, true /* spoofed! */, kRightRead, ns.get() };
    InodeRecord outside = ns->inodes[ironduke::posix::findInodeSlot(*ns, dirB)].inode;
    outside.mode        = 0777U;
    EXPECT_EQ(authoriseOperation(realCtx, badgeA, user, outside, { kAccessRead, false, 0U, 0U }).verdict,
        GateVerdict::DeniedByBadge);
    InodeRecord inside = ns->inodes[ironduke::posix::findInodeSlot(*ns, childA)].inode;
    inside.mode        = 0777U;
    EXPECT_EQ(authoriseOperation(realCtx, badgeA, user, inside, { kAccessRead, false, 0U, 0U }).verdict,
        GateVerdict::Authorised);

    // 50 transient unreserved subvolumes auto-reclaim without exhausting 32-slot guard.
    SpaceReservationGuard transient { };
    ASSERT_EQ(initReservationGuard(transient, 1000ULL), ReservationStatus::Ok);
    for (uint64_t sid = 1ULL; sid <= 50ULL; ++sid) {
        ASSERT_EQ(allocateWithReservation(transient, SubvolumeId { sid }, 1ULL), ReservationStatus::Ok);
        ASSERT_EQ(releaseReservedUsage(transient, SubvolumeId { sid }, 1ULL), ReservationStatus::Ok);
    }
    EXPECT_EQ(transient.count, 0U);
    ASSERT_EQ(setReservation(transient, SubvolumeId { 77ULL }, 10ULL), ReservationStatus::Ok);
    EXPECT_EQ(
        ironduke::access::removeReservationEntry(transient, SubvolumeId { 0ULL }), ReservationStatus::InvalidArgs);
    EXPECT_EQ(ironduke::access::removeReservationEntry(transient, SubvolumeId { 88ULL }), ReservationStatus::NotFound);
    ASSERT_EQ(ironduke::access::removeReservationEntry(transient, SubvolumeId { 77ULL }), ReservationStatus::Ok);
    EXPECT_EQ(transient.count, 0U);
}

TEST(Phase007Security, AuthorityGateFailClosedCycleOrderAndBounds)
{
    auto ns                  = std::make_unique<ironduke::posix::MutableNamespace>();
    ns->subvolumeId          = 1ULL;
    ns->nextInodeNumber      = 4ULL;
    ns->inodes[0].active     = true;
    ns->inodes[0].inode.id   = InodeId { 1ULL };
    ns->inodes[0].inode.kind = PosixNodeKind::Directory;
    ns->inodes[0].parentDir  = InodeId { 2ULL };
    ns->inodes[1].active     = true;
    ns->inodes[1].inode.id   = InodeId { 2ULL };
    ns->inodes[1].inode.kind = PosixNodeKind::Directory;
    ns->inodes[1].parentDir  = InodeId { 1ULL };
    ns->inodes[2].active     = true;
    ns->inodes[2].inode.id   = InodeId { 3ULL };
    ns->inodes[2].inode.kind = PosixNodeKind::Directory;
    ns->inodes[2].parentDir  = InodeId { 1ULL };

    // Parent cycle (1 -> 2 -> 1) must fail closed for subtree confinement.
    EXPECT_FALSE(ironduke::access::verifyBadgeSubtreeConfinement(*ns, InodeId { 3ULL }, InodeId { 1ULL }));
    // Non-existent matching inode must fail closed.
    EXPECT_FALSE(ironduke::access::verifyBadgeSubtreeConfinement(*ns, InodeId { 99ULL }, InodeId { 99ULL }));

    // Invalid badge MAC must report AuthenticationFailed before probing subtree confinement.
    Digest256 key { };
    key.bytes[0] = 0x77U;
    CapabilityBadge forged { };
    ASSERT_EQ(mintRootBadge(key, 1ULL, InodeId { 3ULL }, 1ULL, kRightRead, forged), BadgeStatus::Ok);
    forged.tag.bytes[0] ^= 0xFFU;
    CallerCreds creds { 1000U, 1000U, 0U, { } };
    InodeRecord outside = ns->inodes[0].inode;
    outside.subvolumeId = 1ULL;
    outside.mode        = 0777U;
    AuthorityContext ctx { key, 1ULL, 1ULL, false, kRightRead, ns.get() };
    const AuthorityDecision dec = authoriseOperation(ctx, forged, creds, outside, { kAccessRead, false, 0U, 0U });
    EXPECT_EQ(dec.verdict, GateVerdict::DeniedByBadge);
    EXPECT_EQ(dec.badgeOutcome, BadgeStatus::AuthenticationFailed);

    // Cross-subvolume mismatch must fail closed with ScopeMismatch.
    CapabilityBadge validBadge { };
    ASSERT_EQ(mintRootBadge(key, 2ULL, InodeId { 1ULL }, 1ULL, kRightRead, validBadge), BadgeStatus::Ok);
    AuthorityContext wrongSubCtx { key, 2ULL, 1ULL, true, kRightRead, ns.get() };
    const AuthorityDecision subDec
        = authoriseOperation(wrongSubCtx, validBadge, creds, outside, { kAccessRead, false, 0U, 0U });
    EXPECT_EQ(subDec.verdict, GateVerdict::DeniedByBadge);
    EXPECT_EQ(subDec.badgeOutcome, BadgeStatus::ScopeMismatch);

    // Invalid LockKind must be rejected fail-closed.
    AdvisoryLockTable locks { };
    ByteRangeLock badLock { 1ULL, InodeId { 1ULL }, 10ULL, 0ULL, 16ULL, static_cast<LockKind>(99U), true };
    EXPECT_EQ(applyLock(locks, badLock), LockStatus::InvalidRange);

    // SpaceReservationGuard rejects over-consumed pool state fail-closed.
    SpaceReservationGuard guard { };
    ASSERT_EQ(initReservationGuard(guard, 100ULL), ReservationStatus::Ok);
    guard.totalUsedBlocks = 150ULL;
    EXPECT_EQ(setReservation(guard, SubvolumeId { 1ULL }, 10ULL), ReservationStatus::InvalidArgs);
}

} // namespace
