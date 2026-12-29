// @esbmc-extra-flags: --unwind 70
#include "ironduke/access/AdvisoryLockTable.hpp"
#include "ironduke/access/CapabilityBadge.hpp"
#include "ironduke/access/PosixDacEvaluator.hpp"
#include "ironduke/access/SubvolumeQuotaTracker.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" unsigned long long __VERIFIER_nondet_ulonglong(void);
extern "C" unsigned int __VERIFIER_nondet_uint(void);

using ironduke::access::AdvisoryLockTable;
using ironduke::access::BadgeStatus;
using ironduke::access::ByteRangeLock;
using ironduke::access::CallerCreds;
using ironduke::access::CapabilityBadge;
using ironduke::access::clearSpecialBitsOnWrite;
using ironduke::access::DacRequest;
using ironduke::access::delegateBadge;
using ironduke::access::evaluatePosixDac;
using ironduke::access::hasConflictingPeerLock;
using ironduke::access::intervalsOverlap;
using ironduke::access::kAccessWrite;
using ironduke::access::kModeSetGidBit;
using ironduke::access::kModeSetUidBit;
using ironduke::access::kModeStickyBit;
using ironduke::access::kRightRead;
using ironduke::access::kRightWrite;
using ironduke::access::LockKind;
using ironduke::access::mintRootBadge;
using ironduke::access::QuotaLimits;
using ironduke::access::QuotaStatus;
using ironduke::access::QuotaUsage;
using ironduke::access::SubvolumeQuotaTracker;
using ironduke::cow::SubvolumeId;
using ironduke::posix::InodeId;
using ironduke::posix::InodeRecord;
using ironduke::security::Digest256;

int main()
{
    // 1. Capability badge delegation rejects widening rights monotonically.
    Digest256 key { };
    key.bytes[0] = 0x5AU;
    CapabilityBadge root { };
    assert(mintRootBadge(key, 1ULL, InodeId { 1ULL }, 1ULL, kRightRead, root) == BadgeStatus::Ok);
    CapabilityBadge child { };
    const uint32_t reqRights = __VERIFIER_nondet_uint();
    if (delegateBadge(key, root, InodeId { 2ULL }, true, reqRights, child) == BadgeStatus::Ok) {
        assert(child.rightsMask != 0U);
        assert((child.rightsMask & (~root.rightsMask)) == 0U);
        assert(child.subvolumeId == root.subvolumeId);
        assert(child.delegationDepth == 1U);
    }

    // 2. POSIX DAC sticky-bit guard and unprivileged special-bit clearing.
    CallerCreds unpriv { 1001U, 1001U, 0U, { } };
    InodeRecord file { };
    file.ownerUid = 1000U;
    file.ownerGid = 1000U;
    file.mode     = kModeSetUidBit | kModeSetGidBit | 0x01B6U;
    assert(clearSpecialBitsOnWrite(unpriv, file));
    assert((file.mode & (kModeSetUidBit | kModeSetGidBit)) == 0U);
    DacRequest delReq { kAccessWrite, true, kModeStickyBit | 0x01FFU, 0U };
    assert(evaluatePosixDac(unpriv, file, delReq) == ironduke::access::DacStatus::StickyDenied);

    // 3. Advisory byte-range lock overlap symmetry and peer exclusive conflict.
    const uint64_t a0 = __VERIFIER_nondet_ulonglong();
    const uint64_t a1 = __VERIFIER_nondet_ulonglong();
    const uint64_t b0 = __VERIFIER_nondet_ulonglong();
    const uint64_t b1 = __VERIFIER_nondet_ulonglong();
    assert(intervalsOverlap(a0, a1, b0, b1) == intervalsOverlap(b0, b1, a0, a1));
    AdvisoryLockTable locks { };
    locks.locks[0] = { 1ULL, InodeId { 5ULL }, 10ULL, 0ULL, 100ULL, LockKind::Exclusive, true };
    ByteRangeLock peer { 1ULL, InodeId { 5ULL }, 20ULL, 50ULL, 80ULL, LockKind::Shared, true };
    assert(hasConflictingPeerLock(locks, peer));
    AdvisoryLockTable applied { };
    applied.locks[0] = { 1ULL, InodeId { 5ULL }, 10ULL, 10ULL, 50ULL, LockKind::Exclusive, true };
    const ByteRangeLock badReq { 0ULL, InodeId { 5ULL }, 10ULL, 20ULL, 10ULL, LockKind::Exclusive, true };
    const ByteRangeLock peerReq { 1ULL, InodeId { 5ULL }, 20ULL, 20ULL, 40ULL, LockKind::Shared, true };
    assert(ironduke::access::applyLock(applied, badReq) == ironduke::access::LockStatus::InvalidRange);
    assert(ironduke::access::applyLock(applied, peerReq) == ironduke::access::LockStatus::LockConflict);
    ByteRangeLock scratch[1] = { applied.locks[0] };
    size_t scratchCount      = 1U;
    ironduke::access::coalesceScratchLocks(scratch, scratchCount);
    assert(ironduke::access::releaseProcessLocks(applied, 1ULL, InodeId { 5ULL }, 10ULL) == 1U);

    // 4. Dual quota tracker refuses exceeding limits cleanly.
    SubvolumeQuotaTracker qt { };
    assert(configureSubvolumeQuota(qt, SubvolumeId { 1ULL }, QuotaLimits { 8192ULL, 4ULL, 2ULL }) == QuotaStatus::Ok);
    const uint64_t chargeBlks = __VERIFIER_nondet_ulonglong();
    if (chargeQuota(qt, SubvolumeId { 1ULL }, QuotaUsage { 0ULL, 0ULL, chargeBlks }) == QuotaStatus::Ok) {
        assert(chargeBlks <= 2ULL);
        assert(qt.slots[0].usage.exclusiveBlocks <= qt.slots[0].limits.maxExclusiveBlocks);
    }
    SubvolumeQuotaTracker freshQt { };
    assert(ironduke::access::releaseQuota(freshQt, SubvolumeId { 0ULL }, QuotaUsage { }) == QuotaStatus::InvalidArgs);

#ifdef IRONDUKE_BMC_VACUITY_PROBE
    __ESBMC_assert(0, "VANGUARD_VACUITY_PROBE");
#endif
    return 0;
}
