#pragma once

#include "ironduke/cow/ShadowBTree.hpp"
#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/security/Blake3Hasher.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Shadow-paged copy-on-write B+tree engine, extent allocator, batches, cache, and subvolume roots.
namespace ironduke::cow {

/// @brief High bit encoding read-only state inside packed `BTreeChildPtr::generation`.
inline constexpr uint64_t kSubvolumeReadOnlyBit = 0x8000000000000000ULL;

/// @brief Lower `63`-bit mask extracting subvolume generation values.
inline constexpr uint64_t kSubvolumeGenerationMask = 0x7FFFFFFFFFFFFFFFULL;

/// @brief Maximum independent subvolume roots retained in one directory node.
inline constexpr size_t kMaxSubvolumeRoots = 62U;

/// @brief Status codes emitted by subvolume root directory operations.
/// @satisfies REQ-ID-003-06
enum class SubvolumeStatus : uint8_t {
    /// @brief Operation completed without error.
    Ok = 0U,
    /// @brief Entry violated identifier, block index, or generation bounds.
    InvalidArgs = 1U,
    /// @brief Subvolume identifier was absent from the root tree.
    NotFound = 2U,
    /// @brief Mutation targeted a read-only subvolume or snapshot root.
    ReadOnlyViolation = 3U,
    /// @brief Directory reached `kMaxSubvolumeRoots`.
    TableFull = 4U,
};

/// @brief Strongly typed `64`-bit subvolume identifier.
/// @satisfies REQ-ID-003-06
struct SubvolumeId {
    /// @brief Unique non-zero `64`-bit subvolume number.
    uint64_t value { 0ULL };
};

static_assert(sizeof(SubvolumeId) == 8U, "SubvolumeId must equal 8 B");

/// @brief Independent directory record linking a subvolume ID to its `B+tree` root.
/// @satisfies REQ-ID-003-06
struct SubvolumeRootEntry {
    /// @brief Unique non-zero `64`-bit subvolume identifier.
    SubvolumeId id { };
    /// @brief Root `4096 B` block index for this subvolume tree.
    uint64_t rootBlockIdx { 0ULL };
    /// @brief Monotonic generation bound to this subvolume root (`1..2^63-1`).
    uint64_t generation { 0ULL };
    /// @brief Expected `256`-bit `BLAKE3` digest of the root node block.
    security::Digest256 rootDigest { };
    /// @brief True for immutable read-only snapshots.
    bool readOnly { false };
    /// @brief True while this directory slot holds an active subvolume.
    bool active { false };
};

/// @brief Directory mapping `64`-bit subvolume IDs to independent roots over array or `ShadowBTree`.
/// @satisfies REQ-ID-003-06
struct SubvolumeRootTree {
    /// @brief Active and unused subvolume root entries for standalone mode.
    SubvolumeRootEntry entries[kMaxSubvolumeRoots] { };
    /// @brief Count of currently active subvolume roots.
    size_t count { 0U };
    /// @brief Optional shadow `B+tree` mutation context backing unbounded subvolume roots.
    ShadowMutationContext* shadowCtx { nullptr };
    /// @brief Active shadow `B+tree` root used when `shadowCtx` is non-null.
    ShadowTreeRoot btreeRoot { };
};

/// @brief Validate identifier, root block address, and `63`-bit generation bounds.
/// @satisfies REQ-ID-003-06
/// @param entry Candidate subvolume root descriptor.
/// @return True when all fields satisfy bounds.
[[nodiscard]] constexpr bool isValidSubvolumeEntry(const SubvolumeRootEntry& entry) noexcept
{
    const bool idOk  = entry.id.value >= 1ULL;
    const bool blkOk = entry.rootBlockIdx < disk::kMaxVolumeBlocks;
    const bool genOk = (entry.generation >= 1ULL) && (entry.generation <= kSubvolumeGenerationMask);
    return idOk && blkOk && genOk;
}

/// @brief Pack a `63`-bit generation and read-only bit into one `64`-bit leaf field.
/// @satisfies REQ-ID-003-06
/// @param generation Positive generation fitting inside `63` bits.
/// @param readOnly True when the target subvolume or snapshot is immutable.
/// @param outPacked Output `64`-bit packed word.
/// @return True when generation fits within `kSubvolumeGenerationMask`.
[[nodiscard]] constexpr bool packSubvolumeLeaf(uint64_t generation, bool readOnly, uint64_t& outPacked) noexcept
{
    if ((generation < 1ULL) || (generation > kSubvolumeGenerationMask)) {
        return false;
    }
    outPacked = readOnly ? (generation | kSubvolumeReadOnlyBit) : generation;
    return true;
}

/// @brief Unpack a `64`-bit leaf field into generation and read-only flag.
/// @satisfies REQ-ID-003-06
/// @param packed Packed `64`-bit field from a `B+tree` leaf pointer.
/// @param outGeneration Output generation value (`>= 1`).
/// @param outReadOnly Output immutable read-only flag.
/// @return True when the unpacked generation is positive.
[[nodiscard]] constexpr bool unpackSubvolumeLeaf(uint64_t packed, uint64_t& outGeneration, bool& outReadOnly) noexcept
{
    outReadOnly   = (packed & kSubvolumeReadOnlyBit) != 0ULL;
    outGeneration = packed & kSubvolumeGenerationMask;
    return outGeneration >= 1ULL;
}

/// @brief Look up the independent root record for `id`.
/// @satisfies REQ-ID-003-06
/// @param tree Subvolume root directory to search.
/// @param id Target `64`-bit subvolume identifier.
/// @param outEntry Output copy populated on `SubvolumeStatus::Ok`.
/// @return `SubvolumeStatus::Ok`, `InvalidArgs`, or `NotFound`.
[[nodiscard]] inline SubvolumeStatus findRoot(
    const SubvolumeRootTree& tree, SubvolumeId id, SubvolumeRootEntry& outEntry) noexcept
{
    if (id.value == 0ULL) {
        return SubvolumeStatus::InvalidArgs;
    }
    if (tree.shadowCtx != nullptr) {
        if (tree.shadowCtx->store == nullptr) {
            return SubvolumeStatus::InvalidArgs;
        }
        BTreeChildPtr val { };
        const TreeStatus rc = lookup(*tree.shadowCtx->store, tree.btreeRoot, { 0ULL, id.value }, val);
        if (rc != TreeStatus::Ok) {
            return SubvolumeStatus::NotFound;
        }
        uint64_t gen = 0ULL;
        bool ro      = false;
        if (!unpackSubvolumeLeaf(val.generation, gen, ro)) {
            return SubvolumeStatus::InvalidArgs;
        }
        outEntry.id           = id;
        outEntry.rootBlockIdx = val.blockIdx;
        outEntry.generation   = gen;
        outEntry.rootDigest   = val.digest;
        outEntry.readOnly     = ro;
        outEntry.active       = true;
        return SubvolumeStatus::Ok;
    }
    for (size_t i = 0U; i < kMaxSubvolumeRoots; ++i) {
        if (tree.entries[i].active && (tree.entries[i].id.value == id.value)) {
            outEntry = tree.entries[i];
            return SubvolumeStatus::Ok;
        }
    }
    return SubvolumeStatus::NotFound;
}

/// @brief Insert a new subvolume root or update an existing writable root entry.
/// @satisfies REQ-ID-003-06
/// @param tree Subvolume root directory updated in place.
/// @param entry Validated subvolume root record to insert or update.
/// @return `SubvolumeStatus::Ok`, `InvalidArgs`, `ReadOnlyViolation`, or `TableFull`.
// clean-allow: CC-001, CC-004
[[nodiscard]] inline SubvolumeStatus upsertRoot(SubvolumeRootTree& tree, const SubvolumeRootEntry& entry) noexcept
{
    if (!isValidSubvolumeEntry(entry)) {
        return SubvolumeStatus::InvalidArgs;
    }
    if (tree.shadowCtx != nullptr) {
        if ((tree.shadowCtx->store == nullptr) || (tree.shadowCtx->allocator == nullptr)) {
            return SubvolumeStatus::InvalidArgs;
        }
        BTreeChildPtr existing { };
        const BTreeKey key { 0ULL, entry.id.value };
        const bool exists = (lookup(*tree.shadowCtx->store, tree.btreeRoot, key, existing) == TreeStatus::Ok);
        uint64_t oldGen   = 0ULL;
        bool oldRo        = false;
        if (exists && unpackSubvolumeLeaf(existing.generation, oldGen, oldRo) && oldRo) {
            return SubvolumeStatus::ReadOnlyViolation;
        }
        uint64_t packed = 0ULL;
        if (!packSubvolumeLeaf(entry.generation, entry.readOnly, packed)) {
            return SubvolumeStatus::InvalidArgs;
        }
        ShadowTreeRoot nextRoot { };
        if (insertShadow(
                *tree.shadowCtx, tree.btreeRoot, { key, { entry.rootBlockIdx, packed, entry.rootDigest } }, nextRoot)
            != TreeStatus::Ok) {
            return SubvolumeStatus::TableFull;
        }
        tree.btreeRoot = nextRoot;
        tree.count += exists ? 0U : 1U;
        return SubvolumeStatus::Ok;
    }
    size_t freeSlot = kMaxSubvolumeRoots;
    for (size_t i = 0U; i < kMaxSubvolumeRoots; ++i) {
        if (tree.entries[i].active && (tree.entries[i].id.value == entry.id.value)) {
            if (tree.entries[i].readOnly) {
                return SubvolumeStatus::ReadOnlyViolation;
            }
            tree.entries[i]        = entry;
            tree.entries[i].active = true;
            return SubvolumeStatus::Ok;
        }
        freeSlot = (!tree.entries[i].active && (freeSlot == kMaxSubvolumeRoots)) ? i : freeSlot;
    }
    if (freeSlot == kMaxSubvolumeRoots) {
        return SubvolumeStatus::TableFull;
    }
    tree.entries[freeSlot]        = entry;
    tree.entries[freeSlot].active = true;
    ++tree.count;
    return SubvolumeStatus::Ok;
}

/// @brief Remove a writable subvolume root entry while protecting read-only snapshots.
/// @satisfies REQ-ID-003-06
/// @param tree Subvolume root directory updated in place.
/// @param id Target subvolume identifier to remove.
/// @return `SubvolumeStatus::Ok`, `InvalidArgs`, `NotFound`, or `ReadOnlyViolation`.
// clean-allow: CC-004
[[nodiscard]] inline SubvolumeStatus removeRoot(SubvolumeRootTree& tree, SubvolumeId id) noexcept
{
    if (id.value == 0ULL) {
        return SubvolumeStatus::InvalidArgs;
    }
    if (tree.shadowCtx != nullptr) {
        if ((tree.shadowCtx->store == nullptr) || (tree.shadowCtx->allocator == nullptr)) {
            return SubvolumeStatus::InvalidArgs;
        }
        BTreeChildPtr existing { };
        const BTreeKey key { 0ULL, id.value };
        if (lookup(*tree.shadowCtx->store, tree.btreeRoot, key, existing) != TreeStatus::Ok) {
            return SubvolumeStatus::NotFound;
        }
        uint64_t oldGen = 0ULL;
        bool oldRo      = false;
        if (unpackSubvolumeLeaf(existing.generation, oldGen, oldRo) && oldRo) {
            return SubvolumeStatus::ReadOnlyViolation;
        }
        ShadowTreeRoot nextRoot { };
        if (removeShadow(*tree.shadowCtx, tree.btreeRoot, key, nextRoot) != TreeStatus::Ok) {
            return SubvolumeStatus::NotFound;
        }
        tree.btreeRoot = nextRoot;
        --tree.count;
        return SubvolumeStatus::Ok;
    }
    for (size_t i = 0U; i < kMaxSubvolumeRoots; ++i) {
        SubvolumeRootEntry& cur = tree.entries[i];
        if (cur.active && (cur.id.value == id.value)) {
            if (cur.readOnly) {
                return SubvolumeStatus::ReadOnlyViolation;
            }
            cur.active       = false;
            cur.id.value     = 0ULL;
            cur.rootBlockIdx = 0ULL;
            cur.generation   = 0ULL;
            cur.readOnly     = false;
            for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
                cur.rootDigest.bytes[b] = 0U;
            }
            --tree.count;
            return SubvolumeStatus::Ok;
        }
    }
    return SubvolumeStatus::NotFound;
}

/// @brief Remove a snapshot root entry from both flat array and `ShadowBTree` storage.
/// @satisfies REQ-ID-003-10
/// @param tree Subvolume root directory updated in place.
/// @param id Target read-only snapshot identifier being deleted after dependency checks.
/// @return `SubvolumeStatus::Ok`, `InvalidArgs`, or `NotFound`.
[[nodiscard]] inline SubvolumeStatus removeSnapshotRoot(SubvolumeRootTree& tree, SubvolumeId id) noexcept
{
    if (id.value == 0ULL) {
        return SubvolumeStatus::InvalidArgs;
    }
    if (tree.shadowCtx != nullptr) {
        if ((tree.shadowCtx->store == nullptr) || (tree.shadowCtx->allocator == nullptr)) {
            return SubvolumeStatus::InvalidArgs;
        }
        BTreeChildPtr existing { };
        const BTreeKey key { 0ULL, id.value };
        if (lookup(*tree.shadowCtx->store, tree.btreeRoot, key, existing) != TreeStatus::Ok) {
            return SubvolumeStatus::NotFound;
        }
        ShadowTreeRoot nextRoot { };
        if (removeShadow(*tree.shadowCtx, tree.btreeRoot, key, nextRoot) != TreeStatus::Ok) {
            return SubvolumeStatus::NotFound;
        }
        tree.btreeRoot = nextRoot;
        --tree.count;
        return SubvolumeStatus::Ok;
    }
    for (size_t i = 0U; i < kMaxSubvolumeRoots; ++i) {
        if (tree.entries[i].active && (tree.entries[i].id.value == id.value)) {
            tree.entries[i].readOnly = false;
            return removeRoot(tree, id);
        }
    }
    return SubvolumeStatus::NotFound;
}

} // namespace ironduke::cow
