#pragma once

#include "ironduke/cow/BTreeNodeWire.hpp"
#include "ironduke/cow/ExtentAllocator.hpp"
#include "ironduke/disk/CheckedArithmetic.hpp"
#include "ironduke/disk/CheckpointCommitter.hpp"
#include "ironduke/ipc/BlkIpcAdapter.hpp"
#include "ironduke/posix/FileExtentMap.hpp"
#include "ironduke/posix/NamespaceMutations.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Operator command routing, rootless image formatting, accessible diagnostics, exit codes, and conformance.
namespace ironduke::cli {

/// @brief Fixed `TAR` header block size in bytes (`512 B`).
inline constexpr size_t kTarBlockBytes = 512U;

/// @brief Maximum files imported into one rootless image population batch.
inline constexpr size_t kMaxImportEntries = 32U;

/// @brief Status codes emitted by rootless volume formatting and import routines.
/// @satisfies REQ-ID-010-02
enum class FormatStatus : uint8_t {
    /// @brief Image format or import completed cleanly.
    Ok = 0U,
    /// @brief Caller supplied invalid block count, path, or buffer bounds.
    InvalidArgs = 1U,
    /// @brief Backing `blk.elf` adapter rejected checkpoint commit.
    DeviceFault = 2U,
    /// @brief Archive exceeded `kMaxImportEntries` or namespace table capacity.
    TableFull = 3U,
    /// @brief `TAR` header contained invalid size or name fields.
    CorruptArchive = 4U,
};

/// @brief Options configuring rootless creation of an `Iron Duke` bootable image.
/// @satisfies REQ-ID-010-02
struct FormatOptions {
    /// @brief Total logical `4096 B` blocks in the target image (`>= 256`).
    uint64_t totalBlocks { 0ULL };
    /// @brief Identifier assigned to the initial bootable root subvolume.
    uint64_t bootSubvolumeId { 1ULL };
    /// @brief Initial root tree block index (`>= 18`).
    uint64_t rootTreeBlock { 18ULL };
};

/// @brief Summary describing files imported from a `TAR` archive or directory list.
/// @satisfies REQ-ID-010-02
struct ImportEntrySummary {
    /// @brief Number of regular files or directories created.
    size_t entriesImported { 0U };
    /// @brief Sum of logical file byte sizes parsed from the input.
    uint64_t totalBytes { 0ULL };
};

/// @brief Initialise an `Iron Duke` image rootlessly by committing generation `1`.
/// @satisfies REQ-ID-010-02
/// @param adapter Connected `ipc::BlkIpcAdapter` fronting the target image.
/// @param opts Volume geometry and initial boot subvolume options.
/// @return `FormatStatus::Ok`, `InvalidArgs`, or `DeviceFault`.
[[nodiscard]] inline FormatStatus formatImage(ipc::BlkIpcAdapter& adapter, const FormatOptions& opts) noexcept
{
    if ((opts.totalBlocks < disk::kMinVolumeBlocks) || (opts.totalBlocks > disk::kMaxVolumeBlocks)
        || (opts.bootSubvolumeId == 0ULL) || (opts.rootTreeBlock < 18ULL)
        || (opts.rootTreeBlock >= (opts.totalBlocks - 2ULL))) {
        return FormatStatus::InvalidArgs;
    }
    if (!adapter.isInitialised()) {
        return FormatStatus::DeviceFault;
    }
    cow::BTreeNode rootNode { };
    rootNode.header.subvolumeId  = opts.bootSubvolumeId;
    rootNode.header.generation   = 1ULL;
    rootNode.header.nodeBlockIdx = opts.rootTreeBlock;
    rootNode.header.level        = cow::kBTreeLeafLevel;
    rootNode.header.entryCount   = 0U;
    disk::BlockBuffer rootWire { };
    security::Digest256 rootDigest { };
    if (!cow::encodeNode(rootNode, rootWire, &rootDigest)) {
        return FormatStatus::DeviceFault;
    }
    disk::SuperblockHeader sb { };
    sb.generation         = 1ULL;
    sb.totalBlocks        = opts.totalBlocks;
    sb.subvolumeTreeRoot  = opts.rootTreeBlock;
    sb.activeBootSubvolId = opts.bootSubvolumeId;
    for (size_t b = 0U; b < disk::kSuperblockDigestBytes; ++b) {
        sb.subvolumeTreeRootDigest[b] = rootDigest.bytes[b];
    }
    const disk::ShadowBlockWrite rootWrite { { opts.rootTreeBlock }, &rootWire };
    const disk::CommitOutcome res = disk::commitCheckpoint(adapter, 0ULL, sb, &rootWrite, 1U);
    return (res.status == disk::CommitStatus::Ok) ? FormatStatus::Ok : FormatStatus::DeviceFault;
}

/// @brief Resolve or create intermediate directories and the leaf entry for a `TAR` path.
/// @satisfies REQ-ID-010-02
/// @param ns Target mutable namespace rooted at inode `1`.
/// @param nameBuf Validated relative path buffer without leading or trailing slashes.
/// @param nameLen Length of `nameBuf` in bytes.
/// @param kind Leaf node kind to create (`Directory` or `Regular`).
/// @param outLeaf Output inode identifier for the resolved or created leaf.
/// @return True when every segment is valid and the leaf exists or is created.
// clean-allow: CC-004
[[nodiscard]] constexpr bool ensureTarPath(posix::MutableNamespace& ns, const char* nameBuf, size_t nameLen,
    posix::PosixNodeKind kind, posix::InodeId& outLeaf) noexcept
{
    posix::InodeId curDir { 1ULL };
    size_t pos = 0U;
    while (pos < nameLen) {
        size_t segEnd = pos;
        while ((segEnd < nameLen) && (nameBuf[segEnd] != '/')) {
            ++segEnd;
        }
        const size_t segLen = segEnd - pos;
        const bool isLast   = (segEnd == nameLen);
        const char* segPtr  = nameBuf + pos;
        const bool badDot   = (segLen == 0U) || ((segLen == 1U) && (segPtr[0] == '.'))
            || ((segLen == 2U) && (segPtr[0] == '.') && (segPtr[1] == '.'));
        if (badDot) {
            return false;
        }
        const size_t pSlot = posix::findInodeSlot(ns, curDir);
        if ((pSlot == posix::kMaxMutableNodes) || (ns.inodes[pSlot].inode.kind != posix::PosixNodeKind::Directory)) {
            return false;
        }
        posix::DirEntry existing { };
        const bool exists = (posix::lookupDirEntry(ns.dirs[pSlot], segPtr, segLen, existing) == posix::DirStatus::Ok);
        if (isLast && (kind != posix::PosixNodeKind::Directory)) {
            return posix::createNode(ns, curDir, segPtr, segLen, kind, outLeaf) == posix::MutationStatus::Ok;
        }
        if (exists) {
            if (existing.kind != posix::PosixNodeKind::Directory) {
                return false;
            }
            curDir = existing.targetInode;
        } else {
            if (posix::createNode(ns, curDir, segPtr, segLen, posix::PosixNodeKind::Directory, curDir)
                != posix::MutationStatus::Ok) {
                return false;
            }
        }
        outLeaf = curDir;
        pos     = isLast ? nameLen : (segEnd + 1U);
    }
    return true;
}

/// @brief Parsed metadata for one `512 B` `TAR` archive header block.
/// @satisfies REQ-ID-010-06
struct TarHeaderMeta {
    /// @brief Null-terminated relative entry path.
    char nameBuf[101] { };
    /// @brief Character length of `nameBuf` without trailing slash.
    size_t nameLen { 0U };
    /// @brief Logical payload byte length parsed from octal header bytes.
    uint64_t fileSize { 0ULL };
    /// @brief Total archive byte stride covering header and padded payload blocks.
    uint64_t step { 0ULL };
    /// @brief POSIX node kind derived from the `TAR` type flag byte.
    posix::PosixNodeKind kind { posix::PosixNodeKind::Regular };
};

/// @brief Parse an unsigned octal file size field from a `TAR` header block.
/// @satisfies REQ-ID-010-06
/// @param field Pointer to the `12`-byte octal size field.
/// @param outSize Output parsed byte length.
/// @return `true` when all digits before null or space are valid octal.
[[nodiscard]] constexpr bool parseTarOctalSize(const uint8_t* field, uint64_t& outSize) noexcept
{
    outSize = 0ULL;
    for (size_t i = 0U; i < 12U; ++i) {
        const uint8_t ch = field[i];
        if ((ch == 0U) || (ch == ' ')) {
            break;
        }
        if ((ch < '0') || (ch > '7')) {
            return false;
        }
        outSize = (outSize * 8ULL) + static_cast<uint64_t>(ch - '0');
    }
    return true;
}

/// @brief Copy and validate a relative `TAR` entry path, stripping a directory trailing slash.
/// @satisfies REQ-ID-010-06
/// @param hdr Pointer to the `512 B` header block.
/// @param nameLen Measured raw name length (`1..100`).
/// @param outMeta Output metadata populated with `kind`, `nameBuf`, and `nameLen`.
/// @return `true` when the path is relative and non-empty after stripping.
[[nodiscard]] constexpr bool normaliseTarEntryPath(const uint8_t* hdr, size_t nameLen, TarHeaderMeta& outMeta) noexcept
{
    outMeta.kind = (hdr[156U] == '5') ? posix::PosixNodeKind::Directory : posix::PosixNodeKind::Regular;
    for (size_t i = 0U; i < nameLen; ++i) {
        outMeta.nameBuf[i] = static_cast<char>(hdr[i]);
    }
    if (outMeta.nameBuf[0] == '/') {
        return false;
    }
    if (outMeta.nameBuf[nameLen - 1U] == '/') {
        if (outMeta.kind != posix::PosixNodeKind::Directory) {
            return false;
        }
        --nameLen;
        outMeta.nameBuf[nameLen] = '\0';
        if (nameLen == 0U) {
            return false;
        }
    }
    outMeta.nameLen = nameLen;
    return true;
}

/// @brief Parse and validate one `512 B` `TAR` header record against remaining bytes.
/// @satisfies REQ-ID-010-06
/// @param hdr Pointer to the `512 B` header block.
/// @param remaining Remaining archive byte count starting at `hdr`.
/// @param outMeta Output validated header metadata.
/// @return `true` when the entry path, size, and stride are valid.
[[nodiscard]] constexpr bool parseTarHeaderRecord(const uint8_t* hdr, size_t remaining, TarHeaderMeta& outMeta) noexcept
{
    outMeta        = TarHeaderMeta { };
    size_t nameLen = 0U;
    while ((nameLen < 100U) && (hdr[nameLen] != 0U)) {
        ++nameLen;
    }
    if ((nameLen == 0U) || !parseTarOctalSize(hdr + 124U, outMeta.fileSize)) {
        return false;
    }
    uint64_t dataBlocks = 0ULL;
    uint64_t dataBytes  = 0ULL;
    if (!disk::checkedCeilDiv(outMeta.fileSize, static_cast<uint64_t>(kTarBlockBytes), dataBlocks)
        || !disk::checkedMultiply(dataBlocks, static_cast<uint64_t>(kTarBlockBytes), dataBytes)
        || !disk::checkedAdd(static_cast<uint64_t>(kTarBlockBytes), dataBytes, outMeta.step)
        || (outMeta.step > static_cast<uint64_t>(remaining))) {
        return false;
    }
    return normaliseTarEntryPath(hdr, nameLen, outMeta);
}

/// @brief Parse one `TAR` header and accumulate total archive bytes with overflow checks.
/// @satisfies REQ-ID-010-06
/// @param hdr Pointer to the `512 B` header block.
/// @param remaining Remaining archive byte count starting at `hdr`.
/// @param outSummary Summary whose `totalBytes` is checked against overflow.
/// @param outMeta Output validated header metadata.
/// @return `FormatStatus::Ok`, `TableFull`, or `CorruptArchive`.
[[nodiscard]] constexpr FormatStatus parseAndAdvanceTarMeta(
    const uint8_t* hdr, size_t remaining, ImportEntrySummary& outSummary, TarHeaderMeta& outMeta) noexcept
{
    if (outSummary.entriesImported >= kMaxImportEntries) {
        return FormatStatus::TableFull;
    }
    uint64_t nextTotalBytes = 0ULL;
    if (!parseTarHeaderRecord(hdr, remaining, outMeta)
        || !disk::checkedAdd(outSummary.totalBytes, outMeta.fileSize, nextTotalBytes)) {
        return FormatStatus::CorruptArchive;
    }
    outSummary.totalBytes = nextTotalBytes;
    return FormatStatus::Ok;
}

/// @brief Store an inline `TAR` regular file payload into its namespace inode slot.
/// @satisfies REQ-ID-010-06
/// @param ns Target mutable namespace owning the destination inode.
/// @param slot Valid inode table slot index.
/// @param payload Pointer to raw file payload bytes.
/// @param fileSize Logical payload byte length.
/// @return `FormatStatus::Ok` or `InvalidArgs` when exceeding inline capacity.
[[nodiscard]] constexpr FormatStatus storeTarInlineSlot(
    posix::MutableNamespace& ns, size_t slot, const uint8_t* payload, uint64_t fileSize) noexcept
{
    if (fileSize > posix::kInodeInlineCapacity) {
        return FormatStatus::InvalidArgs;
    }
    ns.inodes[slot].inode.byteLength = fileSize;
    if (fileSize == 0ULL) {
        return FormatStatus::Ok;
    }
    ns.inodes[slot].inode.hasInlineData = true;
    ns.inodes[slot].inode.inlineLength  = static_cast<uint16_t>(fileSize);
    for (size_t b = 0U; b < static_cast<size_t>(fileSize); ++b) {
        ns.inodes[slot].inode.inlineBytes[b] = payload[b];
    }
    return FormatStatus::Ok;
}

/// @brief Populate a root namespace rootlessly from a raw `512 B`-block `TAR` buffer.
/// @satisfies REQ-ID-010-02
/// @param ns Target mutable namespace initialised with root inode `1`.
/// @param tarData Pointer to `TAR` archive bytes.
/// @param tarLen Byte length of `tarData`.
/// @param outSummary Output imported entry count and total byte size.
/// @return `FormatStatus::Ok`, `InvalidArgs`, `CorruptArchive`, or `TableFull`.
[[nodiscard]] constexpr FormatStatus populateFromTar(
    posix::MutableNamespace& ns, const uint8_t* tarData, size_t tarLen, ImportEntrySummary& outSummary) noexcept
{
    outSummary = ImportEntrySummary { };
    if ((tarData == nullptr) || (tarLen < kTarBlockBytes)) {
        return FormatStatus::InvalidArgs;
    }
    size_t offset = 0U;
    while ((offset + kTarBlockBytes) <= tarLen) {
        const uint8_t* hdr = tarData + offset;
        if (hdr[0] == 0U) {
            break;
        }
        TarHeaderMeta meta { };
        const FormatStatus hrc = parseAndAdvanceTarMeta(hdr, tarLen - offset, outSummary, meta);
        if (hrc != FormatStatus::Ok) {
            return hrc;
        }
        posix::InodeId created { };
        if (!ensureTarPath(ns, meta.nameBuf, meta.nameLen, meta.kind, created)) {
            return FormatStatus::CorruptArchive;
        }
        const size_t slot = (meta.kind == posix::PosixNodeKind::Regular) ? posix::findInodeSlot(ns, created)
                                                                         : posix::kMaxMutableNodes;
        if (slot < posix::kMaxMutableNodes) {
            const FormatStatus irc = storeTarInlineSlot(ns, slot, tarData + offset + kTarBlockBytes, meta.fileSize);
            if (irc != FormatStatus::Ok) {
                return irc;
            }
        }
        ++outSummary.entriesImported;
        offset += static_cast<size_t>(meta.step);
    }
    return FormatStatus::Ok;
}

/// @brief Populate a root namespace rootlessly from an explicit list of entry names.
/// @satisfies REQ-ID-010-02
/// @param ns Target mutable namespace initialised with root inode `1`.
/// @param names Array of null-terminated entry names to create.
/// @param count Number of names in `names`.
/// @param outSummary Output imported entry count.
/// @return `FormatStatus::Ok`, `InvalidArgs`, or `TableFull`.
[[nodiscard]] constexpr FormatStatus populateFromDirectory(
    posix::MutableNamespace& ns, const char* const* names, size_t count, ImportEntrySummary& outSummary) noexcept
{
    outSummary = ImportEntrySummary { };
    if ((count > 0U) && (names == nullptr)) {
        return FormatStatus::InvalidArgs;
    }
    if (count > kMaxImportEntries) {
        return FormatStatus::TableFull;
    }
    for (size_t i = 0U; i < count; ++i) {
        const char* nm = names[i];
        size_t len     = 0U;
        while ((nm != nullptr) && (nm[len] != '\0') && (len <= posix::kMaxNameBytes)) {
            ++len;
        }
        posix::InodeId created { };
        if (posix::createNode(ns, posix::InodeId { 1ULL }, nm, len, posix::PosixNodeKind::Regular, created)
            != posix::MutationStatus::Ok) {
            return FormatStatus::InvalidArgs;
        }
        ++outSummary.entriesImported;
    }
    return FormatStatus::Ok;
}

/// @brief Destination inode and extent map paired for TAR payload persistence.
/// @satisfies REQ-ID-010-07
struct TarFileTarget {
    /// @brief Target inode metadata record updated with byte length and inline flags.
    posix::InodeRecord* inode { nullptr };
    /// @brief Target file extent map updated with inline or external extents.
    posix::FileExtentMap* extentMap { nullptr };
};

/// @brief Write a `TAR` regular file payload across allocated `4096 B` device blocks.
/// @satisfies REQ-ID-010-07
/// @tparam Dev Block device adapter satisfying `disk::BlockDevice`.
/// @param dev Target block device receiving payload blocks.
/// @param range Allocated contiguous extent range on `dev`.
/// @param payload Source payload bytes.
/// @param fileSize Total logical payload byte count.
/// @param blocks Total allocated block count covering `fileSize`.
/// @return `FormatStatus::Ok` or `DeviceFault`.
template <disk::BlockDevice Dev>
[[nodiscard]] inline FormatStatus writeTarExtentBlocks(
    Dev& dev, const cow::ExtentRange& range, const uint8_t* payload, uint64_t fileSize, uint64_t blocks) noexcept
{
    for (uint64_t bi = 0ULL; bi < blocks; ++bi) {
        disk::BlockBuffer blk { };
        const uint64_t off = bi * static_cast<uint64_t>(disk::kBlockBytes);
        const uint64_t rem = fileSize - off;
        const size_t copyN = (rem < static_cast<uint64_t>(disk::kBlockBytes)) ? static_cast<size_t>(rem)
                                                                              : static_cast<size_t>(disk::kBlockBytes);
        for (size_t c = 0U; c < copyN; ++c) {
            blk.bytes[c] = payload[off + c];
        }
        if (disk::writeBlock(dev, { range.startBlock + bi }, blk) != disk::TransferStatus::Ok) {
            return FormatStatus::DeviceFault;
        }
    }
    return FormatStatus::Ok;
}

/// @brief Persist one `TAR` regular file payload across inline bytes or allocated `4096 B` extents.
/// @satisfies REQ-ID-010-07
/// @tparam Dev Block device adapter satisfying `disk::BlockDevice`.
/// @param dev Target block device receiving allocated data blocks.
/// @param alloc Extent allocator supplying contiguous data extents.
/// @param payload Pointer to raw file payload bytes.
/// @param fileSize Logical payload length in bytes.
/// @param target Destination inode and extent map pointers.
/// @return `FormatStatus::Ok`, `InvalidArgs`, or `DeviceFault`.
template <disk::BlockDevice Dev>
[[nodiscard]] inline FormatStatus persistTarPayload(
    Dev& dev, cow::ExtentAllocator& alloc, const uint8_t* payload, uint64_t fileSize, TarFileTarget target) noexcept
{
    if ((target.inode == nullptr) || (target.extentMap == nullptr)) {
        return FormatStatus::InvalidArgs;
    }
    posix::InodeRecord& outInode = *target.inode;
    posix::FileExtentMap& outMap = *target.extentMap;
    if (fileSize == 0ULL) {
        outInode.byteLength = 0ULL;
        return FormatStatus::Ok;
    }
    if (fileSize <= posix::kInodeInlineCapacity) {
        return (posix::storeInlinePayload(outInode, outMap, payload, static_cast<size_t>(fileSize))
                   == posix::ExtentMapStatus::Ok)
            ? FormatStatus::Ok
            : FormatStatus::InvalidArgs;
    }
    uint64_t blocks = 0ULL;
    cow::ExtentRange range { };
    if (!disk::checkedCeilDiv(fileSize, static_cast<uint64_t>(disk::kBlockBytes), blocks)) {
        return FormatStatus::CorruptArchive;
    }
    if (cow::allocateExtent(alloc, blocks, range) != cow::AllocStatus::Ok) {
        return FormatStatus::TableFull;
    }
    FormatStatus rc = writeTarExtentBlocks(dev, range, payload, fileSize, blocks);
    if (rc == FormatStatus::Ok) {
        rc = (posix::bindBlockExtent(outMap, 0ULL, range, false) == posix::ExtentMapStatus::Ok)
            ? FormatStatus::Ok
            : FormatStatus::TableFull;
    }
    if (rc != FormatStatus::Ok) {
        return (cow::reclaimUncommittedExtent(alloc, range) == cow::AllocStatus::Ok) ? rc : FormatStatus::DeviceFault;
    }
    outInode.hasInlineData = false;
    outInode.inlineLength  = 0U;
    outInode.byteLength    = fileSize;
    outMap.byteLength      = fileSize;
    return FormatStatus::Ok;
}

/// @brief Extent-backed destination context for full `TAR` image imports.
/// @satisfies REQ-ID-010-07
/// @tparam Dev Block device adapter satisfying `disk::BlockDevice`.
template <disk::BlockDevice Dev> struct TarExtentContext {
    /// @brief Target block device receiving allocated data blocks.
    Dev* dev { nullptr };
    /// @brief Extent allocator supplying contiguous data extents.
    cow::ExtentAllocator* alloc { nullptr };
    /// @brief Parallel array of file extent maps indexed by namespace inode slot.
    posix::FileExtentMap (*extentMaps)[posix::kMaxMutableNodes] { nullptr };
};

/// @brief Return `true` when `extCtx`, `tarData`, and `tarLen` are usable for import.
/// @satisfies REQ-ID-010-07
/// @tparam Dev Block device adapter satisfying `disk::BlockDevice`.
/// @param extCtx Extent-backed destination context to check.
/// @param tarData Pointer to `TAR` archive bytes.
/// @param tarLen Byte length of `tarData`.
/// @return `true` when every pointer is non-null and `tarLen >= kTarBlockBytes`.
template <disk::BlockDevice Dev>
[[nodiscard]] constexpr bool isValidTarExtentImportArgs(
    const TarExtentContext<Dev>& extCtx, const uint8_t* tarData, size_t tarLen) noexcept
{
    return (extCtx.dev != nullptr) && (extCtx.alloc != nullptr) && (extCtx.extentMaps != nullptr)
        && (tarData != nullptr) && (tarLen >= kTarBlockBytes);
}

/// @brief Populate a namespace from a `TAR` buffer while persisting `> 256 B` payloads into extents.
/// @satisfies REQ-ID-010-07
/// @tparam Dev Block device adapter satisfying `disk::BlockDevice`.
/// @param ns Target mutable namespace initialised with root inode `1`.
/// @param extCtx Device, allocator, and extent-map table receiving imported file payloads.
/// @param tarData Pointer to `TAR` archive bytes.
/// @param tarLen Byte length of `tarData`.
/// @param outSummary Output imported entry count and total byte size.
/// @return `FormatStatus::Ok`, `InvalidArgs`, `CorruptArchive`, `TableFull`, or `DeviceFault`.
template <disk::BlockDevice Dev>
[[nodiscard]] inline FormatStatus populateFromTarWithExtents(posix::MutableNamespace& ns, TarExtentContext<Dev>& extCtx,
    const uint8_t* tarData, size_t tarLen, ImportEntrySummary& outSummary) noexcept
{
    outSummary = ImportEntrySummary { };
    if (!isValidTarExtentImportArgs(extCtx, tarData, tarLen)) {
        return FormatStatus::InvalidArgs;
    }
    size_t offset = 0U;
    while ((offset + kTarBlockBytes) <= tarLen) {
        const uint8_t* hdr = tarData + offset;
        if (hdr[0] == 0U) {
            break;
        }
        TarHeaderMeta meta { };
        const FormatStatus hrc = parseAndAdvanceTarMeta(hdr, tarLen - offset, outSummary, meta);
        if (hrc != FormatStatus::Ok) {
            return hrc;
        }
        posix::InodeId created { };
        if (!ensureTarPath(ns, meta.nameBuf, meta.nameLen, meta.kind, created)) {
            return FormatStatus::CorruptArchive;
        }
        const size_t slot = (meta.kind == posix::PosixNodeKind::Regular) ? posix::findInodeSlot(ns, created)
                                                                         : posix::kMaxMutableNodes;
        if (slot < posix::kMaxMutableNodes) {
            const TarFileTarget target { &ns.inodes[slot].inode, &(*extCtx.extentMaps)[slot] };
            const FormatStatus prc = persistTarPayload(
                *extCtx.dev, *extCtx.alloc, tarData + offset + kTarBlockBytes, meta.fileSize, target);
            if (prc != FormatStatus::Ok) {
                return prc;
            }
        }
        ++outSummary.entriesImported;
        offset += static_cast<size_t>(meta.step);
    }
    return FormatStatus::Ok;
}

} // namespace ironduke::cli
