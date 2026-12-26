#pragma once

#include "ironduke/disk/DiskGeometry.hpp"
#include "ironduke/disk/SectorTransport.hpp"
#include "ironduke/security/Blake3Hasher.hpp"
#include "ironduke/security/MerkleVerifier.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Shadow-paged copy-on-write B+tree engine, extent allocator, batches, cache, and subvolume roots.
namespace ironduke::cow {

/// @brief Fixed wire size in bytes of a `B+tree` node header.
inline constexpr size_t kBTreeHeaderBytes = 48U;

/// @brief Fixed wire size in bytes of one `B+tree` node entry.
inline constexpr size_t kBTreeEntryBytes = 64U;

/// @brief Maximum sorted entries stored inside one `4096 B` `B+tree` node.
inline constexpr size_t kMaxBTreeEntries = 62U;

/// @brief Maximum supported `B+tree` levels from leaf `0` to root `7`.
inline constexpr size_t kMaxBTreeNodeLevels = 8U;

/// @brief Byte offset of the trailing `32 B` `BLAKE3` node digest inside `4096 B`.
inline constexpr size_t kBTreeDigestOffset = 4064U;

/// @brief Byte offset immediately after the last serialised entry slot.
inline constexpr size_t kBTreeEntriesEndOffset = kBTreeHeaderBytes + (kMaxBTreeEntries * kBTreeEntryBytes);

/// @brief Wire magic identifying an `Iron Duke` `B+tree` node (`"IDBT"`).
inline constexpr uint32_t kBTreeMagic = 0x49444254U;

/// @brief Wire format version for `4096 B` `B+tree` nodes.
inline constexpr uint32_t kBTreeNodeVersion = 1U;

/// @brief Level index identifying leaf nodes inside the shadow `B+tree`.
inline constexpr uint32_t kBTreeLeafLevel = 0U;

/// @brief Ordered `16 B` key pairing an object identifier with a logical offset.
/// @satisfies REQ-ID-003-01
struct BTreeKey {
    /// @brief Primary `64`-bit object or namespace identifier.
    uint64_t objectId { 0ULL };
    /// @brief Secondary `64`-bit byte offset, block index, or sequence key.
    uint64_t offset { 0ULL };
};

static_assert(sizeof(BTreeKey) == 16U, "BTreeKey must equal 16 B");

/// @brief Fixed `48 B` child pointer binding block address, generation, and `BLAKE3` digest.
/// @satisfies REQ-ID-003-01
struct BTreeChildPtr {
    /// @brief Target logical `4096 B` block index.
    uint64_t blockIdx { 0ULL };
    /// @brief Generation stored with this pointer or packed subvolume metadata.
    uint64_t generation { 0ULL };
    /// @brief Expected `256`-bit `BLAKE3` digest verifying the child block.
    security::Digest256 digest { };
};

static_assert(sizeof(BTreeChildPtr) == 48U, "BTreeChildPtr must equal 48 B");

/// @brief Fixed `64 B` entry combining one sorted key with one child pointer.
/// @satisfies REQ-ID-003-01
struct BTreeNodeEntry {
    /// @brief Sorted `16 B` lookup key.
    BTreeKey key { };
    /// @brief Associated `48 B` child or leaf value pointer.
    BTreeChildPtr child { };
};

static_assert(sizeof(BTreeNodeEntry) == 64U, "BTreeNodeEntry must equal 64 B");

/// @brief Fixed `48 B` header stored at the start of every `4096 B` `B+tree` node.
/// @satisfies REQ-ID-003-01
struct BTreeNodeHeader {
    /// @brief Magic tag equal to `kBTreeMagic`.
    uint32_t magic { kBTreeMagic };
    /// @brief Wire version equal to `kBTreeNodeVersion`.
    uint32_t version { kBTreeNodeVersion };
    /// @brief Tree level (`0` for leaves, up to `kMaxBTreeNodeLevels - 1`).
    uint32_t level { kBTreeLeafLevel };
    /// @brief Number of active sorted entries (`0..62`).
    uint32_t entryCount { 0U };
    /// @brief Owning subvolume identifier.
    uint64_t subvolumeId { 0ULL };
    /// @brief Commit generation that created this node.
    uint64_t generation { 0ULL };
    /// @brief Logical `4096 B` block address assigned to this node.
    uint64_t nodeBlockIdx { 0ULL };
    /// @brief Reserved field that must equal zero on wire.
    uint64_t reserved { 0ULL };
};

static_assert(sizeof(BTreeNodeHeader) == 48U, "BTreeNodeHeader must equal 48 B");

/// @brief In-memory representation of one `4096 B` Merkle `B+tree` node.
/// @satisfies REQ-ID-003-01
struct BTreeNode {
    /// @brief Decoded `48 B` node header.
    BTreeNodeHeader header { };
    /// @brief Sorted entry array bounded at `kMaxBTreeEntries`.
    BTreeNodeEntry entries[kMaxBTreeEntries] { };
    /// @brief Trailing `256`-bit `BLAKE3` digest over bytes `0..4063`.
    security::Digest256 nodeDigest { };
};

/// @brief Compare two `B+tree` keys lexicographically by `objectId` then `offset`.
/// @satisfies REQ-ID-003-01
/// @param lhs First key operand.
/// @param rhs Second key operand.
/// @return `-1` when `lhs < rhs`, `0` when equal, or `1` when `lhs > rhs`.
[[nodiscard]] constexpr int32_t compareKeys(const BTreeKey& lhs, const BTreeKey& rhs) noexcept
{
    if (lhs.objectId != rhs.objectId) {
        return (lhs.objectId < rhs.objectId) ? -1 : 1;
    }
    if (lhs.offset != rhs.offset) {
        return (lhs.offset < rhs.offset) ? -1 : 1;
    }
    return 0;
}

/// @brief Validate header bounds, strict key ordering, and child block bounds.
/// @satisfies REQ-ID-003-01
/// @param node Candidate `B+tree` node to validate.
/// @return True when header invariants and strictly sorted keys hold.
[[nodiscard]] constexpr bool areEntriesSortedAndValid(const BTreeNode& node) noexcept
{
    const bool magicOk  = (node.header.magic == kBTreeMagic) && (node.header.version == kBTreeNodeVersion);
    const bool boundsOk = (node.header.level < static_cast<uint32_t>(kMaxBTreeNodeLevels))
        && (node.header.entryCount <= static_cast<uint32_t>(kMaxBTreeEntries)) && (node.header.reserved == 0ULL);
    if (!magicOk || !boundsOk) {
        return false;
    }
    if ((node.header.generation < 1ULL) || (node.header.nodeBlockIdx >= disk::kMaxVolumeBlocks)) {
        return false;
    }
    const size_t count = static_cast<size_t>(node.header.entryCount);
    for (size_t i = 0U; i < count; ++i) {
        if (node.entries[i].child.blockIdx >= disk::kMaxVolumeBlocks) {
            return false;
        }
        if ((i > 0U) && (compareKeys(node.entries[i - 1U].key, node.entries[i].key) >= 0)) {
            return false;
        }
    }
    return true;
}

/// @brief Serialise one `64 B` entry into little-endian wire bytes.
/// @satisfies REQ-ID-003-01
/// @param entry Source node entry.
/// @param outBytes Destination buffer holding at least `64 B`.
constexpr void encodeEntryWire(const BTreeNodeEntry& entry, uint8_t* outBytes) noexcept
{
    if (outBytes == nullptr) {
        return;
    }
    const uint64_t words[4] = {
        entry.key.objectId,
        entry.key.offset,
        entry.child.blockIdx,
        entry.child.generation,
    };
    for (size_t w = 0U; w < 4U; ++w) {
        const disk::EncodedLe64 le = disk::encodeBlockIndexLe64({ words[w] });
        for (size_t b = 0U; b < disk::kEncodedBlockIndexBytes; ++b) {
            outBytes[(w * disk::kEncodedBlockIndexBytes) + b] = le.bytes[b];
        }
    }
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outBytes[32U + b] = entry.child.digest.bytes[b];
    }
}

/// @brief Serialise a validated `B+tree` node and `BLAKE3` digest into `4096 B`.
/// @satisfies REQ-ID-003-01
/// @param node Source node whose header and entries pass validation.
/// @param outBlock Destination `4096 B` wire block buffer.
/// @param outDigest Optional pointer receiving the computed node digest.
/// @return True when encoding succeeded inside `4096 B`.
[[nodiscard]] constexpr bool encodeNode(
    const BTreeNode& node, disk::BlockBuffer& outBlock, security::Digest256* outDigest = nullptr) noexcept
{
    if (!areEntriesSortedAndValid(node)) {
        return false;
    }
    for (size_t i = 0U; i < static_cast<size_t>(disk::kBlockBytes); ++i) {
        outBlock.bytes[i] = 0U;
    }
    const uint64_t hdrWords[6] = {
        static_cast<uint64_t>(node.header.magic) | (static_cast<uint64_t>(node.header.version) << 32U),
        static_cast<uint64_t>(node.header.level) | (static_cast<uint64_t>(node.header.entryCount) << 32U),
        node.header.subvolumeId,
        node.header.generation,
        node.header.nodeBlockIdx,
        node.header.reserved,
    };
    for (size_t w = 0U; w < 6U; ++w) {
        const disk::EncodedLe64 le = disk::encodeBlockIndexLe64({ hdrWords[w] });
        for (size_t b = 0U; b < disk::kEncodedBlockIndexBytes; ++b) {
            outBlock.bytes[(w * disk::kEncodedBlockIndexBytes) + b] = le.bytes[b];
        }
    }
    const size_t count = static_cast<size_t>(node.header.entryCount);
    for (size_t i = 0U; i < count; ++i) {
        encodeEntryWire(node.entries[i], outBlock.bytes + kBTreeHeaderBytes + (i * kBTreeEntryBytes));
    }
    const security::Digest256 digest = security::hashBytes(outBlock.bytes, kBTreeDigestOffset);
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        outBlock.bytes[kBTreeDigestOffset + b] = digest.bytes[b];
    }
    if (outDigest != nullptr) {
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            outDigest->bytes[b] = digest.bytes[b];
        }
    }
    return true;
}

/// @brief Decode and verify one `4096 B` wire block into a `B+tree` node.
/// @satisfies REQ-ID-003-01
/// @param block Candidate `4096 B` wire block buffer.
/// @param outNode Destination node populated only when digest and keys pass checks.
/// @return True when padding, `BLAKE3` digest, header, and sorted keys verify.
[[nodiscard]] constexpr bool decodeNode(const disk::BlockBuffer& block, BTreeNode& outNode) noexcept
{
    for (size_t i = kBTreeEntriesEndOffset; i < kBTreeDigestOffset; ++i) {
        if (block.bytes[i] != 0U) {
            return false;
        }
    }
    security::Digest256 stored { };
    for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
        stored.bytes[b] = block.bytes[kBTreeDigestOffset + b];
    }
    if (!security::constantTimeDigestEqual(stored, security::hashBytes(block.bytes, kBTreeDigestOffset))) {
        return false;
    }
    auto readLe64 = [&](size_t off) constexpr noexcept -> uint64_t {
        uint64_t v = 0ULL;
        for (size_t b = 0U; b < disk::kEncodedBlockIndexBytes; ++b) {
            v = v | (static_cast<uint64_t>(block.bytes[off + b]) << (b * 8U));
        }
        return v;
    };
    const uint64_t h0           = readLe64(0U);
    const uint64_t h1           = readLe64(8U);
    outNode.header.magic        = static_cast<uint32_t>(h0 & 0xFFFFFFFFULL);
    outNode.header.version      = static_cast<uint32_t>(h0 >> 32U);
    outNode.header.level        = static_cast<uint32_t>(h1 & 0xFFFFFFFFULL);
    outNode.header.entryCount   = static_cast<uint32_t>(h1 >> 32U);
    outNode.header.subvolumeId  = readLe64(16U);
    outNode.header.generation   = readLe64(24U);
    outNode.header.nodeBlockIdx = readLe64(32U);
    outNode.header.reserved     = readLe64(40U);
    if (outNode.header.entryCount > static_cast<uint32_t>(kMaxBTreeEntries)) {
        return false;
    }
    const size_t count = static_cast<size_t>(outNode.header.entryCount);
    for (size_t i = 0U; i < count; ++i) {
        const size_t base                   = kBTreeHeaderBytes + (i * kBTreeEntryBytes);
        outNode.entries[i].key.objectId     = readLe64(base);
        outNode.entries[i].key.offset       = readLe64(base + 8U);
        outNode.entries[i].child.blockIdx   = readLe64(base + 16U);
        outNode.entries[i].child.generation = readLe64(base + 24U);
        for (size_t b = 0U; b < security::kBlake3DigestBytes; ++b) {
            outNode.entries[i].child.digest.bytes[b] = block.bytes[base + 32U + b];
        }
    }
    outNode.nodeDigest = stored;
    return areEntriesSortedAndValid(outNode);
}

} // namespace ironduke::cow
