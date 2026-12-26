#pragma once

#include <stddef.h>
#include <stdint.h>

/// @brief Dedicated Ring-3 server opcodes, shared-buffer framing, block adapters, SMP dispatch, and lifecycle.
namespace ironduke::ipc {

/// @brief Lowest reserved `IronDukeOp` opcode (`0x701`).
inline constexpr uint64_t kIronDukeOpMin = 0x701ULL;

/// @brief Highest reserved `IronDukeOp` opcode (`0x7FF`).
inline constexpr uint64_t kIronDukeOpMax = 0x7FFULL;

/// @brief Reserved `VictoriOS` wire opcodes for `ironduke.elf` (`0x701..0x7FF`).
/// @satisfies REQ-ID-009-01
enum class IronDukeOp : uint64_t {
    /// @brief Mount and recover the highest valid superblock generation.
    MountVolume = 0x701ULL,
    /// @brief Open a file or directory inode handle.
    OpenNode = 0x702ULL,
    /// @brief Read verified bytes from an open file descriptor.
    ReadBytes = 0x703ULL,
    /// @brief Write bytes via copy-on-write staging.
    WriteBytes = 0x704ULL,
    /// @brief Close an open descriptor and reclaim eligible orphans.
    CloseNode = 0x705ULL,
    /// @brief Query inode metadata and timestamps.
    StatNode = 0x706ULL,
    /// @brief Execute link, unlink, create, or atomic rename transitions.
    MutateNamespace = 0x707ULL,
    /// @brief Create a new writable subvolume.
    CreateSubvolume = 0x708ULL,
    /// @brief Capture an atomic read-only snapshot.
    CaptureSnapshot = 0x709ULL,
    /// @brief Roll a subvolume back to an ancestor snapshot.
    RollbackSubvolume = 0x70AULL,
    /// @brief Clone file extents using shared reference counts.
    ReflinkClone = 0x70BULL,
    /// @brief Export a read-only zero-copy tensor shared-memory window.
    MapTensorWindow = 0x70CULL,
    /// @brief Append a hash-chained provenance record to the ledger.
    AppendProvenance = 0x70DULL,
    /// @brief Execute deterministic top-K `Q15` vector similarity search.
    QueryVectorTopK = 0x70EULL,
    /// @brief Run one bounded online integrity scrubbing batch.
    ScrubBatch = 0x70FULL,
    /// @brief Commit a final checkpoint and stop the server cleanly.
    Shutdown = 0x7FFULL,
};

/// @brief Return true when `rawOpcode` identifies a defined `IronDukeOp` in `0x701..0x7FF`.
/// @satisfies REQ-ID-009-01
/// @param rawOpcode Candidate `64`-bit wire opcode.
/// @return True when the opcode matches a supported `IronDukeOp` value.
[[nodiscard]] constexpr bool isValidIronDukeOp(uint64_t rawOpcode) noexcept
{
    if ((rawOpcode < kIronDukeOpMin) || (rawOpcode > kIronDukeOpMax)) {
        return false;
    }
    return ((rawOpcode >= static_cast<uint64_t>(IronDukeOp::MountVolume))
               && (rawOpcode <= static_cast<uint64_t>(IronDukeOp::ScrubBatch)))
        || (rawOpcode == static_cast<uint64_t>(IronDukeOp::Shutdown));
}

/// @brief Return true when `op` mutates storage metadata or data and requires exclusive commit order.
/// @satisfies REQ-ID-009-01
/// @param op Validated `IronDukeOp` identifier.
/// @return True for mutating operations, false for read-only queries.
// clean-allow: CC-004
[[nodiscard]] constexpr bool isMutatingIronDukeOp(IronDukeOp op) noexcept
{
    switch (op) {
    case IronDukeOp::WriteBytes:
    case IronDukeOp::MutateNamespace:
    case IronDukeOp::CreateSubvolume:
    case IronDukeOp::CaptureSnapshot:
    case IronDukeOp::RollbackSubvolume:
    case IronDukeOp::ReflinkClone:
    case IronDukeOp::AppendProvenance:
    case IronDukeOp::ScrubBatch:
    case IronDukeOp::Shutdown:
        return true;
    case IronDukeOp::MountVolume:
    case IronDukeOp::OpenNode:
    case IronDukeOp::ReadBytes:
    case IronDukeOp::CloseNode:
    case IronDukeOp::StatNode:
    case IronDukeOp::MapTensorWindow:
    case IronDukeOp::QueryVectorTopK:
        return false;
    default:
        return false;
    }
}

/// @brief Return true when `op` requires an already mounted volume.
/// @satisfies REQ-ID-009-01
/// @param op Validated `IronDukeOp` identifier.
/// @return False only for `MountVolume` and `Shutdown`.
[[nodiscard]] constexpr bool opRequiresVolumeMount(IronDukeOp op) noexcept
{
    return (op != IronDukeOp::MountVolume) && (op != IronDukeOp::Shutdown);
}

} // namespace ironduke::ipc
