#include "ironduke/posix/DirectoryBTree.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/posix/PathResolver.hpp"

#include <assert.h>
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
    if (ironduke::posix::decodeInode(iWire, inode) == ironduke::posix::InodeStatus::Ok) {
        assert(inode.inlineLength <= ironduke::posix::kInodeInlineCapacity);
    }

    uint8_t dWire[ironduke::posix::kDirEntryWireBytes] { };
    const size_t dLen = (size < sizeof(dWire)) ? size : sizeof(dWire);
    for (size_t i = 0U; i < dLen; ++i) {
        dWire[i] = data[i];
    }
    ironduke::posix::DirEntry entry { };
    if (ironduke::posix::decodeDirEntry(dWire, entry) == ironduke::posix::DirStatus::Ok) {
        assert(entry.nameLength <= ironduke::posix::kMaxNameBytes);
    }

    char pathBuf[ironduke::posix::kMaxPathBytes] { };
    const size_t pLen = (size < (sizeof(pathBuf) - 1U)) ? size : (sizeof(pathBuf) - 1U);
    for (size_t i = 0U; i < pLen; ++i) {
        pathBuf[i] = static_cast<char>(data[i]);
    }
    char norm[ironduke::posix::kMaxPathBytes] { };
    size_t normLen = 0U;
    (void)ironduke::posix::hashEntryName(pathBuf, pLen);
    if (ironduke::posix::normalisePath(pathBuf, pLen, norm, normLen) == ironduke::posix::PathStatus::Ok) {
        assert(normLen < ironduke::posix::kMaxPathBytes);
        assert(norm[normLen] == '\0');
    }

    ironduke::posix::PathNamespaceView view { };
    view.chrootInode             = ironduke::posix::InodeId { 1ULL };
    view.rootSubvolumeId         = 1ULL;
    view.dirCount                = 1U;
    view.directories[0].dirInode = ironduke::posix::InodeId { 1ULL };
    (void)ironduke::posix::insertDirEntry(
        view.directories[0], "file", 4U, ironduke::posix::InodeId { 2ULL }, ironduke::posix::PosixNodeKind::Regular);
    ironduke::posix::ResolvedPath resolved { };
    if (ironduke::posix::resolvePath(view, pathBuf, pLen, resolved) == ironduke::posix::PathStatus::Ok) {
        assert(resolved.byteLength < ironduke::posix::kMaxPathBytes);
        assert(resolved.canonical[resolved.byteLength] == '\0');
    }

    ironduke::posix::FileExtentMap map { };
    map.isInline   = true;
    map.byteLength = (size < ironduke::posix::kMaxInlineBytes) ? size : ironduke::posix::kMaxInlineBytes;
    for (size_t i = 0U; i < map.byteLength; ++i) {
        map.inlineData[i] = data[i];
    }
    uint8_t outBuf[ironduke::posix::kMaxInlineBytes] { };
    if (ironduke::posix::readInlineOrExtent(map, 0ULL, outBuf, map.byteLength)
        == ironduke::posix::ExtentMapStatus::Ok) {
        assert(map.byteLength <= ironduke::posix::kMaxInlineBytes);
    }
    (void)ironduke::posix::bindBlockExtent(map, 0ULL, { 18ULL, 1ULL }, false);
    ironduke::posix::truncateExtentMap(map, 0ULL);
    assert(map.byteLength == 0ULL);
    return 0;
}
