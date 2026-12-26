#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"

#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ironduke::disk::BlockBuffer blk { };
    const size_t copyLen = (size < sizeof(blk.bytes)) ? size : sizeof(blk.bytes);
    for (size_t i = 0U; i < copyLen; ++i) {
        blk.bytes[i] = data[i];
    }
    ironduke::cow::BTreeNode decoded { };
    (void)ironduke::cow::decodeNode(blk, decoded);

    if (size >= 8U) {
        uint64_t raw = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            raw = raw | (static_cast<uint64_t>(data[b]) << (b * 8U));
        }
        uint64_t gen = 0ULL;
        bool ro      = false;
        (void)ironduke::cow::unpackSubvolumeLeaf(raw, gen, ro);
    }
    return 0;
}
