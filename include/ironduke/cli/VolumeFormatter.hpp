#pragma once

#include "ironduke/disk/CheckedArithmetic.hpp"
#include "ironduke/disk/CheckpointCommitter.hpp"
#include "ironduke/ipc/BlkIpcAdapter.hpp"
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
    disk::SuperblockHeader sb { };
    sb.generation                 = 1ULL;
    sb.totalBlocks                = opts.totalBlocks;
    sb.subvolumeTreeRoot          = opts.rootTreeBlock;
    sb.activeBootSubvolId         = opts.bootSubvolumeId;
    const disk::CommitOutcome res = disk::commitCheckpoint(adapter, 0ULL, sb, nullptr, 0U);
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

/// @brief Populate a root namespace rootlessly from a raw `512 B`-block `TAR` buffer.
/// @satisfies REQ-ID-010-02
/// @param ns Target mutable namespace initialised with root inode `1`.
/// @param tarData Pointer to `TAR` archive bytes.
/// @param tarLen Byte length of `tarData`.
/// @param outSummary Output imported entry count and total byte size.
/// @return `FormatStatus::Ok`, `InvalidArgs`, `CorruptArchive`, or `TableFull`.
// clean-allow: CC-001, CC-004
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
        if (outSummary.entriesImported >= kMaxImportEntries) {
            return FormatStatus::TableFull;
        }
        size_t nameLen = 0U;
        while ((nameLen < 100U) && (hdr[nameLen] != 0U)) {
            ++nameLen;
        }
        if (nameLen == 0U) {
            return FormatStatus::CorruptArchive;
        }
        uint64_t fileSize = 0ULL;
        for (size_t i = 0U; i < 12U; ++i) {
            const uint8_t ch = hdr[124U + i];
            if ((ch == 0U) || (ch == ' ')) {
                break;
            }
            if ((ch < '0') || (ch > '7')) {
                return FormatStatus::CorruptArchive;
            }
            fileSize = (fileSize * 8ULL) + static_cast<uint64_t>(ch - '0');
        }
        uint64_t dataBlocks = 0ULL;
        uint64_t dataBytes  = 0ULL;
        uint64_t step       = 0ULL;
        if (!disk::checkedCeilDiv(fileSize, static_cast<uint64_t>(kTarBlockBytes), dataBlocks)
            || !disk::checkedMultiply(dataBlocks, static_cast<uint64_t>(kTarBlockBytes), dataBytes)
            || !disk::checkedAdd(static_cast<uint64_t>(kTarBlockBytes), dataBytes, step)
            || (step > static_cast<uint64_t>(tarLen - offset))) {
            return FormatStatus::CorruptArchive;
        }
        uint64_t nextTotalBytes = 0ULL;
        if (!disk::checkedAdd(outSummary.totalBytes, fileSize, nextTotalBytes)) {
            return FormatStatus::CorruptArchive;
        }
        const uint8_t typeFlag = hdr[156U];
        const posix::PosixNodeKind kind
            = (typeFlag == '5') ? posix::PosixNodeKind::Directory : posix::PosixNodeKind::Regular;
        char nameBuf[101] { };
        for (size_t i = 0U; i < nameLen; ++i) {
            nameBuf[i] = static_cast<char>(hdr[i]);
        }
        if (nameBuf[0] == '/') {
            return FormatStatus::CorruptArchive;
        }
        if (nameBuf[nameLen - 1U] == '/') {
            if (kind != posix::PosixNodeKind::Directory) {
                return FormatStatus::CorruptArchive;
            }
            --nameLen;
            nameBuf[nameLen] = '\0';
            if (nameLen == 0U) {
                return FormatStatus::CorruptArchive;
            }
        }
        posix::InodeId created { };
        if (!ensureTarPath(ns, nameBuf, nameLen, kind, created)) {
            return FormatStatus::CorruptArchive;
        }
        const size_t slot
            = (kind == posix::PosixNodeKind::Regular) ? posix::findInodeSlot(ns, created) : posix::kMaxMutableNodes;
        if (slot < posix::kMaxMutableNodes) {
            ns.inodes[slot].inode.byteLength = fileSize;
        }
        if ((slot < posix::kMaxMutableNodes) && (fileSize > 0ULL) && (fileSize <= posix::kInodeInlineCapacity)) {
            ns.inodes[slot].inode.hasInlineData = true;
            ns.inodes[slot].inode.inlineLength  = static_cast<uint16_t>(fileSize);
            const uint8_t* payload              = tarData + offset + kTarBlockBytes;
            for (size_t b = 0U; b < static_cast<size_t>(fileSize); ++b) {
                ns.inodes[slot].inode.inlineBytes[b] = payload[b];
            }
        }
        ++outSummary.entriesImported;
        outSummary.totalBytes = nextTotalBytes;
        offset += static_cast<size_t>(step);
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

} // namespace ironduke::cli
