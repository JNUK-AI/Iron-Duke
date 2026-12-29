#include "ironduke/workspace/AgentWorkspaceSandbox.hpp"
#include "ironduke/workspace/MerkleTreeDiff.hpp"
#include "ironduke/workspace/SubvolumeRollback.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < 4U)) {
        return 0;
    }
    ironduke::cow::ExtentAllocator alloc { };
    const auto irc = ironduke::cow::initExtentAllocator(alloc, 256ULL, 1ULL);
    assert(irc == ironduke::cow::AllocStatus::Ok);
    ironduke::workspace::SubvolumeManager mgr { };
    ironduke::workspace::SnapshotEngine snaps { };
    ironduke::workspace::AgentWorkspaceSandbox sandbox { };
    const auto cRc = ironduke::workspace::createSubvolume(mgr, { 1ULL }, 18ULL, 1ULL, { });
    assert(cRc == ironduke::workspace::SubvolMgrStatus::Ok);
    const auto sRc = ironduke::workspace::takeSnapshot(snaps, mgr, alloc, { 1ULL }, { 2ULL });
    assert(sRc == ironduke::workspace::SnapshotStatus::Ok);

    ironduke::security::Digest256 key { };
    key.bytes[0] = data[0];
    key.bytes[1] = 0x5AU;

    constexpr size_t kIds = 4U;
    bool refActive[kIds] { };
    ironduke::access::CapabilityBadge refBadges[kIds] { };
    size_t refCount = 0U;

    size_t pos = 1U;
    while ((pos + 2U) <= size) {
        const uint8_t op  = data[pos] % 3U;
        const size_t idx  = static_cast<size_t>(data[pos + 1U] % kIds);
        const uint64_t id = static_cast<uint64_t>(idx + 1U);
        const uint64_t sv = static_cast<uint64_t>(10ULL + idx);
        pos += 2U;

        if (op == 0U) {
            ironduke::access::CapabilityBadge b { };
            const auto bRc = ironduke::access::mintRootBadge(key, sv, { 1ULL }, 1ULL, ironduke::access::kRightWrite, b);
            assert(bRc == ironduke::access::BadgeStatus::Ok);
            const auto st = ironduke::workspace::spawnAgentBranch(
                sandbox, snaps, mgr, alloc, { id, { 2ULL }, { sv }, 1ULL, key, b });
            if (refActive[idx]) {
                assert(st == ironduke::workspace::SandboxStatus::BranchExists);
            } else {
                assert(st == ironduke::workspace::SandboxStatus::Ok);
                refActive[idx] = true;
                refBadges[idx] = b;
                ++refCount;
            }
        } else if (op == 1U) {
            ironduke::workspace::BranchPathEdit edit { };
            edit.pathKey  = { id, pos };
            const auto st = ironduke::workspace::stageBranchEdit(sandbox, id, key, refBadges[idx], edit);
            if (refActive[idx]) {
                assert(st == ironduke::workspace::SandboxStatus::Ok);
            } else {
                assert((st == ironduke::workspace::SandboxStatus::BranchNotFound)
                    || (st == ironduke::workspace::SandboxStatus::BranchNotActive));
            }
        } else {
            const auto st = ironduke::workspace::discardAgentBranch(sandbox, mgr, alloc, id, 3ULL);
            if (refActive[idx]) {
                assert(st == ironduke::workspace::SandboxStatus::Ok);
                refActive[idx] = false;
                --refCount;
            } else {
                assert((st == ironduke::workspace::SandboxStatus::BranchNotFound)
                    || (st == ironduke::workspace::SandboxStatus::BranchNotActive));
            }
        }
        assert(sandbox.activeBranches == refCount);
        size_t slot = 0U;
        if (refActive[idx]) {
            assert(ironduke::workspace::findBranchSlot(sandbox, id, slot));
            const uint64_t gotBranchIds[kIds] = { sandbox.branches[slot].branchId, 0ULL, 0ULL, 0ULL };
            assert(gotBranchIds[0] == id);
            assert(sandbox.branches[slot].state == ironduke::workspace::BranchState::Active);
            assert(ironduke::workspace::findSubvolumeSlot(mgr, { sv }, slot));
        }
    }
    const ironduke::cow::BTreeChildPtr ptrA { 18ULL, 1ULL + static_cast<uint64_t>(data[0]), { } };
    const ironduke::cow::BTreeChildPtr ptrB { 18ULL, ptrA.generation + 1ULL, { } };
    assert(!ironduke::workspace::subtreesIdentical(ptrA, ptrB));
    ironduke::cow::ExtentAllocator rbAlloc { };
    assert(ironduke::cow::initExtentAllocator(rbAlloc, 64ULL, 1ULL) == ironduke::cow::AllocStatus::Ok);
    uint64_t rbFreed = 0ULL;
    assert(ironduke::cow::drainQuarantine(rbAlloc, 2ULL, rbFreed) == ironduke::cow::AllocStatus::Ok);
    ironduke::workspace::SubvolumeManager rbMgr { };
    ironduke::workspace::SnapshotEngine rbSnaps { };
    assert(ironduke::workspace::createSubvolume(rbMgr, { 1ULL }, 18ULL, 1ULL, { })
        == ironduke::workspace::SubvolMgrStatus::Ok);
    assert(ironduke::workspace::takeSnapshot(rbSnaps, rbMgr, rbAlloc, { 1ULL }, { 2ULL })
        == ironduke::workspace::SnapshotStatus::Ok);
    const ironduke::workspace::RollbackResult rb
        = ironduke::workspace::rollbackToAncestor(rbMgr, rbSnaps, rbAlloc, { 1ULL }, { 2ULL });
    assert(rb.status == ironduke::workspace::RollbackStatus::Ok);
    assert(rb.restoredGeneration > rbAlloc.committedGeneration);
    return 0;
}
