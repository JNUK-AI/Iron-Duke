#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/SubvolumeRootTree.hpp"

#include <assert.h>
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
    if (ironduke::cow::decodeNode(blk, decoded)) {
        assert(decoded.header.entryCount <= ironduke::cow::kMaxBTreeEntries);
        assert(decoded.header.level < ironduke::cow::kMaxBTreeNodeLevels);
    }

    if (size >= 8U) {
        ironduke::cow::BTreeNode node { };
        node.header.level        = static_cast<uint32_t>(data[0] % ironduke::cow::kMaxBTreeNodeLevels);
        node.header.generation   = static_cast<uint64_t>(data[1]) + 1ULL;
        node.header.nodeBlockIdx = 18ULL + static_cast<uint64_t>(data[2]);
        const uint32_t count     = static_cast<uint32_t>(data[3] % 8U);
        node.header.entryCount   = count;
        for (uint32_t i = 0U; i < count; ++i) {
            node.entries[i].key.objectId     = 1ULL + static_cast<uint64_t>(i);
            node.entries[i].key.offset       = static_cast<uint64_t>(data[(4U + i) % size]);
            node.entries[i].child.blockIdx   = 20ULL + static_cast<uint64_t>(i);
            node.entries[i].child.generation = node.header.generation;
        }
        ironduke::disk::BlockBuffer validBlk { };
        ironduke::security::Digest256 digest { };
        if (ironduke::cow::encodeNode(node, validBlk, &digest)) {
            ironduke::cow::BTreeNode rt { };
            assert(ironduke::cow::decodeNode(validBlk, rt));
            assert(rt.header.entryCount == count);
            assert(rt.header.level == node.header.level);
            validBlk.bytes[size % ironduke::disk::kBlockBytes] ^= 0x01U;
            assert(!ironduke::cow::decodeNode(validBlk, rt));
        }

        uint64_t raw = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            raw = raw | (static_cast<uint64_t>(data[b]) << (b * 8U));
        }
        uint64_t gen = 0ULL;
        bool ro      = false;
        if (ironduke::cow::unpackSubvolumeLeaf(raw, gen, ro)) {
            assert(gen >= 1ULL);
            assert(gen <= ironduke::cow::kSubvolumeGenerationMask);
        }
    }
    return 0;
}
