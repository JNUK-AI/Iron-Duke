#pragma once

#include "ironduke/posix/DirectoryBTree.hpp"
#include "ironduke/posix/InodeRecord.hpp"
#include "ironduke/posix/SubvolumePortal.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief POSIX.1-2024 inodes, B+tree directories, sparse files, streams, paths, portals, and reflinks.
namespace ironduke::posix {

/// @brief Maximum symbolic link expansions permitted during one path resolution (`40` hops).
inline constexpr size_t kMaxSymlinkHops = 40U;

/// @brief Maximum byte length including null terminator of canonical `POSIX` paths.
inline constexpr size_t kMaxPathBytes = 512U;

/// @brief Maximum directories or symlinks held inside one bounded resolver view.
inline constexpr size_t kMaxResolverNodes = 64U;

/// @brief Status codes emitted by path normalisation and `chroot`-confined resolution.
/// @satisfies REQ-ID-004-05
enum class PathStatus : uint8_t {
    /// @brief Path resolved cleanly inside `chroot` confinement.
    Ok = 0U,
    /// @brief Input path was empty, null, or contained an embedded null byte.
    InvalidPath = 1U,
    /// @brief One path component exceeded `255 B`.
    NameTooLong = 2U,
    /// @brief Target path component did not exist.
    NotFound = 3U,
    /// @brief Non-terminal component did not reference a directory.
    NotDirectory = 4U,
    /// @brief Symbolic link expansion exceeded `40` hops (`ELOOP`).
    SymlinkLoop = 5U,
    /// @brief Input or expanded canonical path exceeded `kMaxPathBytes`.
    PathTooLong = 6U,
};

/// @brief Canonical resolved path output describing target inode and hop count.
/// @satisfies REQ-ID-004-05
struct ResolvedPath {
    /// @brief Null-terminated normalised canonical path rooted at `chroot`.
    char canonical[kMaxPathBytes] { };
    /// @brief Byte length of `canonical` excluding null terminator.
    size_t byteLength { 0U };
    /// @brief Target inode identifier reached by resolution.
    InodeId targetInode { };
    /// @brief Subvolume identifier owning the resolved inode.
    uint64_t subvolumeId { 0ULL };
    /// @brief Total symbolic link hops expanded during resolution (`0..40`).
    uint32_t symlinkHops { 0U };
};

/// @brief Target mapping binding a symbolic link inode to its replacement path string.
/// @satisfies REQ-ID-004-05
struct SymlinkTarget {
    /// @brief Symbolic link inode identifier.
    InodeId symlinkInode { };
    /// @brief Subvolume identifier owning this symlink.
    uint64_t subvolumeId { 0ULL };
    /// @brief Null-terminated link target path string.
    char target[kMaxPathBytes] { };
    /// @brief Byte length of `target` excluding null terminator.
    size_t targetLen { 0U };
    /// @brief True while this symlink slot remains active.
    bool active { false };
};

/// @brief Bounded namespace snapshot backing iterative `chroot`-confined path walks.
/// @satisfies REQ-ID-004-05
struct PathNamespaceView {
    /// @brief Directory inode acting as the immutable `chroot` root barrier.
    InodeId chrootInode { };
    /// @brief Subvolume identifier owning the `chroot` root.
    uint64_t rootSubvolumeId { 1ULL };
    /// @brief Directories reachable inside this namespace view.
    DirectoryBTree directories[kMaxResolverNodes] { };
    /// @brief Count of active directory entries inside `directories`.
    size_t dirCount { 0U };
    /// @brief Symbolic link targets reachable inside this namespace view.
    SymlinkTarget symlinks[kMaxResolverNodes] { };
    /// @brief Count of active symlink targets inside `symlinks`.
    size_t symlinkCount { 0U };
};

/// @brief Normalise a path while clamping parent traversals at the `chroot` root `"/"`.
/// @satisfies REQ-ID-004-05
/// @param input Raw input path string bytes.
/// @param inputLen Input byte length (checked against embedded null bytes).
/// @param outNorm Output buffer receiving canonical null-terminated path.
/// @param outLen Output canonical path length excluding null terminator.
/// @return `PathStatus::Ok`, `InvalidPath`, or `NameTooLong`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr PathStatus normalisePath(
    const char* input, size_t inputLen, char (&outNorm)[kMaxPathBytes], size_t& outLen) noexcept
{
    if ((input == nullptr) || (inputLen == 0U)) {
        return PathStatus::InvalidPath;
    }
    if (inputLen >= kMaxPathBytes) {
        return PathStatus::PathTooLong;
    }
    for (size_t i = 0U; i < inputLen; ++i) {
        if (input[i] == '\0') {
            return PathStatus::InvalidPath;
        }
    }
    size_t segStarts[64] { };
    size_t segLens[64] { };
    size_t segCount = 0U;
    size_t pos      = 0U;
    while (pos < inputLen) {
        while ((pos < inputLen) && (input[pos] == '/')) {
            ++pos;
        }
        if (pos >= inputLen) {
            break;
        }
        const size_t start = pos;
        while ((pos < inputLen) && (input[pos] != '/')) {
            ++pos;
        }
        const size_t compLen = pos - start;
        if (compLen > kMaxNameBytes) {
            return PathStatus::NameTooLong;
        }
        if ((compLen == 1U) && (input[start] == '.')) {
            continue;
        }
        if ((compLen == 2U) && (input[start] == '.') && (input[start + 1U] == '.')) {
            if (segCount > 0U) {
                --segCount;
            }
            continue;
        }
        if (segCount >= 64U) {
            return PathStatus::PathTooLong;
        }
        segStarts[segCount] = start;
        segLens[segCount]   = compLen;
        ++segCount;
    }
    outNorm[0] = '/';
    size_t w   = 1U;
    for (size_t s = 0U; s < segCount; ++s) {
        if (s > 0U) {
            if ((w + 1U) >= kMaxPathBytes) {
                return PathStatus::PathTooLong;
            }
            outNorm[w] = '/';
            ++w;
        }
        if ((w + segLens[s]) >= kMaxPathBytes) {
            return PathStatus::PathTooLong;
        }
        for (size_t c = 0U; c < segLens[s]; ++c) {
            outNorm[w] = input[segStarts[s] + c];
            ++w;
        }
    }
    outNorm[w] = '\0';
    outLen     = w;
    return PathStatus::Ok;
}

/// @brief Find a directory index inside `view` by inode identifier.
/// @satisfies REQ-ID-004-05
/// @param view Namespace view to search.
/// @param dirInode Target directory inode identifier.
/// @return Slot index inside `view.directories` or `kMaxResolverNodes`.
[[nodiscard]] constexpr size_t findDirInView(const PathNamespaceView& view, InodeId dirInode) noexcept
{
    for (size_t i = 0U; i < view.dirCount; ++i) {
        if (view.directories[i].dirInode.value == dirInode.value) {
            return i;
        }
    }
    return kMaxResolverNodes;
}

/// @brief Find an active symlink target record inside `view` by inode identifier.
/// @satisfies REQ-ID-004-05
/// @param view Namespace view to search.
/// @param symInode Target symlink inode identifier.
/// @return Slot index inside `view.symlinks` or `kMaxResolverNodes`.
[[nodiscard]] constexpr size_t findSymlinkInView(const PathNamespaceView& view, InodeId symInode) noexcept
{
    for (size_t i = 0U; i < view.symlinkCount; ++i) {
        if (view.symlinks[i].active && (view.symlinks[i].symlinkInode.value == symInode.value)) {
            return i;
        }
    }
    return kMaxResolverNodes;
}

/// @brief Extract the next non-slash path component starting at `pos`.
/// @satisfies REQ-ID-004-05
/// @param path Working path buffer.
/// @param pathLen Length of `path`.
/// @param pos Current cursor updated past the extracted component.
/// @param outStart Output starting offset of the component.
/// @param outLen Output component length (`0` when no components remain).
constexpr void extractNextComponent(
    const char* path, size_t pathLen, size_t& pos, size_t& outStart, size_t& outLen) noexcept
{
    while ((pos < pathLen) && (path[pos] == '/')) {
        ++pos;
    }
    outStart = pos;
    while ((pos < pathLen) && (path[pos] != '/')) {
        ++pos;
    }
    outLen = pos - outStart;
}

/// @brief Splice a symlink target ahead of the remaining unread path suffix.
/// @satisfies REQ-ID-004-05
/// @param target Symlink target string.
/// @param targetLen Length of `target`.
/// @param rest Remaining unread suffix bytes.
/// @param restLen Length of `rest`.
/// @param outBuf Combined output path buffer.
/// @return New combined length, or `kMaxPathBytes` on overflow.
// clean-allow: CC-002
[[nodiscard]] constexpr size_t spliceSymlinkPath(
    const char* target, size_t targetLen, const char* rest, size_t restLen, char (&outBuf)[kMaxPathBytes]) noexcept
{
    if ((targetLen == 0U) || (targetLen >= kMaxPathBytes)) {
        return kMaxPathBytes;
    }
    size_t w = 0U;
    for (size_t i = 0U; i < targetLen; ++i) {
        outBuf[w] = target[i];
        ++w;
    }
    if (restLen > 0U) {
        if ((w + 1U + restLen) >= kMaxPathBytes) {
            return kMaxPathBytes;
        }
        outBuf[w] = '/';
        ++w;
        for (size_t i = 0U; i < restLen; ++i) {
            outBuf[w] = rest[i];
            ++w;
        }
    }
    outBuf[w] = '\0';
    return w;
}

/// @brief Resolve a path inside `chroot` confinement with a `40`-hop symlink limit.
/// @satisfies REQ-ID-004-05
/// @satisfies REQ-ID-004-11
/// @param view Namespace snapshot defining `chroot` root, directories, and symlinks.
/// @param rawPath Input path bytes to resolve.
/// @param rawLen Byte length of `rawPath`.
/// @param outResolved Output canonical path, inode, and symlink hop count.
/// @param portals Optional nested subvolume portal table for cross-subvolume traversal.
/// @return `PathStatus::Ok`, `SymlinkLoop`, `NotFound`, `NotDirectory`, or `InvalidPath`.
// clean-allow: CC-001, CC-004
[[nodiscard]] constexpr PathStatus resolvePath(const PathNamespaceView& view, const char* rawPath, size_t rawLen,
    ResolvedPath& outResolved, const SubvolumePortalTable* portals = nullptr) noexcept
{
    if ((rawPath == nullptr) || (rawLen == 0U)) {
        return PathStatus::InvalidPath;
    }
    if (rawLen >= kMaxPathBytes) {
        return PathStatus::PathTooLong;
    }
    for (size_t i = 0U; i < rawLen; ++i) {
        if (rawPath[i] == '\0') {
            return PathStatus::InvalidPath;
        }
    }
    bool trailingSlashRequired = (rawPath[rawLen - 1U] == '/');
    char work[kMaxPathBytes] { };
    for (size_t i = 0U; i < rawLen; ++i) {
        work[i] = rawPath[i];
    }
    work[rawLen]       = '\0';
    size_t workLen     = rawLen;
    InodeId curInode   = view.chrootInode;
    uint64_t curSubvol = view.rootSubvolumeId;
    uint32_t hops      = 0U;
    size_t pos         = 0U;
    InodeId parentStack[64] { };
    uint64_t subvolStack[64] { };
    char nameStack[64][kMaxNameBytes + 1U] { };
    size_t nameLens[64] { };
    size_t depth = 0U;
    while (pos < workLen) {
        size_t compStart = 0U;
        size_t compLen   = 0U;
        extractNextComponent(work, workLen, pos, compStart, compLen);
        if (compLen == 0U) {
            break;
        }
        if (compLen > kMaxNameBytes) {
            return PathStatus::NameTooLong;
        }
        if ((compLen == 1U) && (work[compStart] == '.')) {
            if (findDirInView(view, curInode) == kMaxResolverNodes) {
                return PathStatus::NotDirectory;
            }
            continue;
        }
        if ((compLen == 2U) && (work[compStart] == '.') && (work[compStart + 1U] == '.')) {
            if (findDirInView(view, curInode) == kMaxResolverNodes) {
                return PathStatus::NotDirectory;
            }
            if (depth > 0U) {
                --depth;
                curInode  = parentStack[depth];
                curSubvol = subvolStack[depth];
            } else {
                curInode  = view.chrootInode;
                curSubvol = view.rootSubvolumeId;
            }
            continue;
        }
        const size_t dirIdx = findDirInView(view, curInode);
        if (dirIdx == kMaxResolverNodes) {
            return PathStatus::NotDirectory;
        }
        DirEntry entry { };
        if (lookupDirEntry(view.directories[dirIdx], work + compStart, compLen, entry) != DirStatus::Ok) {
            return PathStatus::NotFound;
        }
        if (entry.kind == PosixNodeKind::Symlink) {
            if (hops >= static_cast<uint32_t>(kMaxSymlinkHops)) {
                return PathStatus::SymlinkLoop;
            }
            const size_t symIdx = findSymlinkInView(view, entry.targetInode);
            if (symIdx == kMaxResolverNodes) {
                return PathStatus::NotFound;
            }
            ++hops;
            const SymlinkTarget& sym = view.symlinks[symIdx];
            while ((pos < workLen) && (work[pos] == '/')) {
                ++pos;
            }
            char nextWork[kMaxPathBytes] { };
            const size_t nextLen = spliceSymlinkPath(sym.target, sym.targetLen, work + pos, workLen - pos, nextWork);
            if (nextLen >= kMaxPathBytes) {
                return PathStatus::PathTooLong;
            }
            for (size_t i = 0U; i <= nextLen; ++i) {
                work[i] = nextWork[i];
            }
            workLen = nextLen;
            if ((workLen > 0U) && (work[workLen - 1U] == '/')) {
                trailingSlashRequired = true;
            }
            pos = 0U;
            if (sym.target[0] == '/') {
                curInode  = view.chrootInode;
                curSubvol = view.rootSubvolumeId;
                depth     = 0U;
            }
            continue;
        }
        if (depth >= 64U) {
            return PathStatus::PathTooLong;
        }
        parentStack[depth] = curInode;
        subvolStack[depth] = curSubvol;
        nameLens[depth]    = compLen;
        for (size_t c = 0U; c < compLen; ++c) {
            nameStack[depth][c] = work[compStart + c];
        }
        ++depth;
        curInode = entry.targetInode;
        if ((portals != nullptr) && isPortalAttachment(*portals, curSubvol, curInode)) {
            cow::SubvolumeId targetSub { };
            InodeId targetRoot { };
            const PortalStatus pRc = traversePortal(*portals, curSubvol, curInode, targetSub, targetRoot);
            if (pRc == PortalStatus::PortalCycle) {
                return PathStatus::SymlinkLoop;
            }
            if (pRc == PortalStatus::Ok) {
                curSubvol = targetSub.value;
                curInode  = targetRoot;
            }
        }
    }
    if (trailingSlashRequired && (findDirInView(view, curInode) == kMaxResolverNodes)) {
        return PathStatus::NotDirectory;
    }
    outResolved.canonical[0] = '/';
    size_t w                 = 1U;
    for (size_t d = 0U; d < depth; ++d) {
        if (d > 0U) {
            if ((w + 1U) >= kMaxPathBytes) {
                return PathStatus::PathTooLong;
            }
            outResolved.canonical[w] = '/';
            ++w;
        }
        if ((w + nameLens[d]) >= kMaxPathBytes) {
            return PathStatus::PathTooLong;
        }
        for (size_t c = 0U; c < nameLens[d]; ++c) {
            outResolved.canonical[w] = nameStack[d][c];
            ++w;
        }
    }
    outResolved.canonical[w] = '\0';
    outResolved.byteLength   = w;
    outResolved.targetInode  = curInode;
    outResolved.subvolumeId  = curSubvol;
    outResolved.symlinkHops  = hops;
    return PathStatus::Ok;
}

} // namespace ironduke::posix
