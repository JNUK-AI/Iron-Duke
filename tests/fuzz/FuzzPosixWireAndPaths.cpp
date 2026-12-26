#include "ironduke/posix/DirectoryBTree.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/posix/PathResolver.hpp"

#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ironduke::posix::InodeWire iWire { };
    const size_t iLen = (size < sizeof(iWire.bytes)) ? size : sizeof(iWire.bytes);
    for (size_t i = 0U; i < iLen; ++i) {
        iWire.bytes[i] = data[i];
    }
    ironduke::posix::InodeRecord inode { };
    (void)ironduke::posix::decodeInode(iWire, inode);

    uint8_t dWire[ironduke::posix::kDirEntryWireBytes] { };
    const size_t dLen = (size < sizeof(dWire)) ? size : sizeof(dWire);
    for (size_t i = 0U; i < dLen; ++i) {
        dWire[i] = data[i];
    }
    ironduke::posix::DirEntry entry { };
    (void)ironduke::posix::decodeDirEntry(dWire, entry);

    char pathBuf[ironduke::posix::kMaxPathBytes] { };
    const size_t pLen = (size < (sizeof(pathBuf) - 1U)) ? size : (sizeof(pathBuf) - 1U);
    for (size_t i = 0U; i < pLen; ++i) {
        pathBuf[i] = static_cast<char>(data[i]);
    }
    char norm[ironduke::posix::kMaxPathBytes] { };
    size_t normLen = 0U;
    (void)ironduke::posix::hashEntryName(pathBuf, pLen);
    (void)ironduke::posix::normalisePath(pathBuf, pLen, norm, normLen);
    return 0;
}
