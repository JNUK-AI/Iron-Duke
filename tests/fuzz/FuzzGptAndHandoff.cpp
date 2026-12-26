#include "ironduke/boot/GptPartitionLocator.hpp"
#include "ironduke/boot/RootfsHandoffWire.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size >= ironduke::boot::kGptHeaderBytes) {
        const uint8_t* entries
            = (size > ironduke::boot::kGptSectorBytes) ? (data + ironduke::boot::kGptSectorBytes) : nullptr;
        const size_t entryLen
            = (size > ironduke::boot::kGptSectorBytes) ? (size - ironduke::boot::kGptSectorBytes) : 0U;
        const size_t headerLen = (size < ironduke::boot::kGptSectorBytes) ? size : ironduke::boot::kGptSectorBytes;
        ironduke::boot::GptPartitionSpan span { };
        if (ironduke::boot::locateIronDukePartition(data, entries, entryLen, nullptr, span, headerLen)
            == ironduke::boot::GptLocatorStatus::Ok) {
            assert(span.firstLba <= span.lastLba);
        }
    }

    ironduke::boot::BootModuleWire wire { };
    const size_t copyLen = (size < sizeof(wire.bytes)) ? size : sizeof(wire.bytes);
    for (size_t i = 0U; i < copyLen; ++i) {
        wire.bytes[i] = data[i];
    }
    ironduke::boot::RootfsHandoffDescriptor desc { };
    if (ironduke::boot::decodeHandoff(wire, desc) == ironduke::boot::HandoffStatus::Ok) {
        assert(ironduke::boot::isValidHandoffDescriptor(desc));
    }
    return 0;
}
