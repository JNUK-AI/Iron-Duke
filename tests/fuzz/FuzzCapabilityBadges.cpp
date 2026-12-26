#include "ironduke/access/CapabilityBadge.hpp"

#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ironduke::access::CapabilityBadgeWire wire { };
    const size_t copyLen = (size < sizeof(wire.bytes)) ? size : sizeof(wire.bytes);
    for (size_t i = 0U; i < copyLen; ++i) {
        wire.bytes[i] = data[i];
    }
    ironduke::access::CapabilityBadge badge { };
    if (ironduke::access::decodeBadgeWire(wire, badge) == ironduke::access::BadgeStatus::Ok) {
        ironduke::security::Digest256 key { };
        key.bytes[0] = 0x5AU;
        (void)ironduke::access::verifyBadge(key, badge, 1ULL, 1ULL, ironduke::access::kRightRead);
        ironduke::access::CapabilityBadge child { };
        (void)ironduke::access::delegateBadge(
            key, badge, ironduke::posix::InodeId { 2ULL }, true, ironduke::access::kRightRead, child);
    }
    return 0;
}
