#include "ironduke/access/CapabilityBadge.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ironduke::access::CapabilityBadgeWire wire { };
    const size_t copyLen = (size < sizeof(wire.bytes)) ? size : sizeof(wire.bytes);
    for (size_t i = 0U; i < copyLen; ++i) {
        wire.bytes[i] = data[i];
    }
    ironduke::security::Digest256 key { };
    key.bytes[0] = 0x5AU;
    ironduke::access::CapabilityBadge badge { };
    if (ironduke::access::decodeBadgeWire(wire, badge) == ironduke::access::BadgeStatus::Ok) {
        (void)ironduke::access::verifyBadge(key, badge, 1ULL, 1ULL, ironduke::access::kRightRead);
        ironduke::access::CapabilityBadge child { };
        if (ironduke::access::delegateBadge(
                key, badge, ironduke::posix::InodeId { 2ULL }, true, ironduke::access::kRightRead, child)
            == ironduke::access::BadgeStatus::Ok) {
            assert((child.rightsMask & (~badge.rightsMask)) == 0U);
            assert(child.subvolumeId == badge.subvolumeId);
        }
    }
    if (size >= 4U) {
        ironduke::access::CapabilityBadge root { };
        const uint32_t rights = static_cast<uint32_t>(data[0] & 0x07U) | ironduke::access::kRightRead;
        assert(ironduke::access::mintRootBadge(key, 1ULL, ironduke::posix::InodeId { 1ULL }, 1ULL, rights, root)
            == ironduke::access::BadgeStatus::Ok);
        assert(ironduke::access::verifyBadge(key, root, 1ULL, 1ULL, ironduke::access::kRightRead)
            == ironduke::access::BadgeStatus::Ok);
        root.tag.bytes[data[1] % sizeof(root.tag.bytes)] ^= 0xFFU;
        assert(ironduke::access::verifyBadge(key, root, 1ULL, 1ULL, ironduke::access::kRightRead)
            != ironduke::access::BadgeStatus::Ok);
    }
    return 0;
}
