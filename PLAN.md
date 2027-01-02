# Iron Duke — Multi-Phase Implementation Plan

## Metadata

| Field | Value |
| :--- | :--- |
| Project Name | `Iron Duke` |
| Slug | `ironduke` |
| Requirement Prefix | `REQ-ID` |
| Target Profile | `cpp23` |
| Licence | `MIT License` (`Copyright (c) 2026 Jonathan Noble`) |
| Date | `2026-12-25` |
| Capture Status | `LOCKED` |
| Total Regions | `11` |
| Total Parent Requirements | `12` |
| Total Leaf Requirements | `87` |
| Total Phases | `12` |

## Concept Brief

`Iron Duke` is an `MIT`-licensed, formally verified freestanding `C++23` Copy-on-Write (`CoW`) filesystem replacing legacy `ext2` storage in `VictoriOS`. A dedicated `Ring-3` server (`ironduke.elf`) manages multi-device `RAID` pools with `BLAKE3` Merkle verification and `ChaCha20-Poly1305` `AEAD` encryption. Self-healing `GF(256)` Reed-Solomon parity through `RAID-Z3`, bootable `GPT`/`UEFI` Boot Environments, and Btrfs/ZFS subvolumes protect system reliability. First-class `AI` primitives add `CAS` deduplication, `4096 B` zero-copy `GGUF` tensor windows, agent workspaces, provenance ledgers, and `Q15` vector indexes.

### Target Users and Runtime Environment

- **Users:** `VictoriOS` operators, system services, sandboxed `AI` agent harnesses, and local `GGUF` inference pipelines.
- **Runtime:** `VictoriOS` (`x86_64` `SMP` `UEFI` pre-kernel loader plus `Ring-3` `ironduke.elf` mounting `/` rootfs with `IronDukeOp` `0x701..0x7FF`) and Linux (`x86_64` `C++23` `irondukectl` tool).

### Constraints (`SI` Units)

- `0 B` `Ring-0` `TCB` growth; zero host `STL` inside `include/ironduke/` and zero copyleft dependencies (`MIT` licence).
- `4096 B` logical blocks over `512 B` sectors (`8` sectors per block) supporting volumes from `1 MB` to `256 TB`.
- Up to `16` member devices per `RAID` pool and a `65536 B` (`blocks 0..15`) leading boot reserve pad.
- At most `7680 B` (`15` sectors) per `blk.elf` transfer and `8192 B` `SharedIpcBuffer` frames (`256 B` path, `7848 B` payload, `88 B` tail).
- At most `4 MB` (`4194304 B`) `Ring-3` `ARC` block cache and `4194304 B` per read-only zero-copy tensor shared-memory window.
- At most `64 MB` host test `RSS` during verification and fault-injection conformance runs.
- `gcov` floors of `>= 90%` lines, `>= 95%` functions, and `>= 70%` branches (`>= 80%` lines and `>= 60%` branches per file).
- Zero waivers across all `11` `Vanguard` testing disciplines at Phase `012` release closure.

### Explicit Non-Goals

- Zero `Ring-0` microkernel edits in `VictoriOS`.
- Zero legacy `ext2`, `ext4`, or `FAT` on-disk compatibility.
- Zero multi-node distributed or network filesystem protocols in the baseline implementation.

## Regions of Effort

| Region ID | Title | Module(s) | Responsibility Boundary | Parent Range | Leaf Count |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `R1` | On-Disk Layout, Block Transport, and Atomic Superblocks | `disk` | Fixed `4096 B` geometry, `512 B` sector transport, `4`-slot superblock ring, and crash-atomic recovery | `REQ-ID-001` | `8` |
| `R2` | Merkle Integrity, `AEAD` Encryption, and Self-Healing Parity | `security` | `BLAKE3` hashing, Merkle validation, `ChaCha20-Poly1305` `AEAD`, key zeroing, `GF(256)` parity, and online scrubbing | `REQ-ID-002` | `8` |
| `R3` | Copy-on-Write Extent `B+tree`, Subvolume Roots, and `POSIX` Namespace | `cow`, `posix` | Shadow-paged `B+tree` engine, refcounted extents, `ARC` cache, `64`-bit inodes, portals, and reflinks | `REQ-ID-003`..`REQ-ID-004` | `21` |
| `R4` | Object Capabilities, `POSIX` `DAC`, Advisory Locks, and Quotas | `access` | Attenuated `BLAKE3` badges, `POSIX.1-2024` `DAC`, byte-range locks, dual quotas, and reservations | `REQ-ID-005` | `7` |
| `R5` | `CAS` Deduplication and Zero-Copy Tensor Extents | `cas` | Opt-in chunk deduplication, `4096 B`-aligned `GGUF` extents, immutable pins, and `4 MB` shared windows | `REQ-ID-006` | `5` |
| `R6` | Subvolumes, Snapshots, Send/Receive Streams, and `AI` Workspaces | `workspace` | Subvolumes, snapshots, clone promotion, atomic rollback, delta streams, and isolated agent branches | `REQ-ID-007` | `8` |
| `R7` | Provenance Ledger, Typed Attributes, and Vector Index | `meta` | Hash-chained lineage ledger, schema-typed attributes, namespace guards, and `Q15` vector ranking | `REQ-ID-008` | `6` |
| `R8` | `Ring-3` Server (`ironduke.elf`) and `VictoriOS` `IPC` | `ipc` | `IronDukeOp` bindings, `8192 B` framing, `blk.elf` adapter, `SMP` workers, and restart lifecycle | `REQ-ID-009` | `5` |
| `R9` | Operator Tooling (`irondukectl`), Accessibility, and Conformance | `cli` | Rootless image formatter, monochrome diagnostics, exit taxonomy, and fault-injection conformance runner | `REQ-ID-010` | `7` |
| `R10` | Bootable `GPT` Partition, `UEFI` Reader, and Rootfs Handoff | `boot` | `CRC32`-checked `GPT` discovery, Boot Environments, Merkle-verified loader, and `BootModule` handoff | `REQ-ID-011` | `6` |
| `R11` | Multi-Device Storage Pools and Self-Healing `RAID` | `raid` | `16`-device `VDEV` assembly, split redundancy profiles, `RAID-Z1`/`Z2`/`Z3`, degraded I/O, and resilvering | `REQ-ID-012` | `6` |

## Acyclic Module `DAG` (`ARCH-001`)

The `12` modules under `include/ironduke/<module>/` obey one strict topological order. Each module includes headers only from modules placed earlier in this chain:

`disk -> security -> raid -> cow -> posix -> boot -> access -> cas -> workspace -> meta -> ipc -> cli`

## Phase Dependency Graph

```mermaid
flowchart LR
    P001["Phase 001: Disk & Superblocks"] --> P002["Phase 002: Security & Parity"]
    P001 --> P003["Phase 003: Pools & RAID-Z3"]
    P002 --> P003
    P001 --> P004["Phase 004: CoW B+tree & Cache"]
    P002 --> P004
    P003 --> P004
    P004 --> P005["Phase 005: POSIX & Reflinks"]
    P003 --> P006["Phase 006: GPT & UEFI Boot"]
    P005 --> P006
    P005 --> P007["Phase 007: Access & Quotas"]
    P004 --> P008["Phase 008: CAS & Tensors"]
    P005 --> P008
    P007 --> P008
    P005 --> P009["Phase 009: Snapshots & Workspaces"]
    P007 --> P009
    P005 --> P010["Phase 010: Provenance & Vectors"]
    P007 --> P010
    P006 --> P011["Phase 011: Ring-3 Server & IPC"]
    P008 --> P011
    P009 --> P011
    P010 --> P011
    P011 --> P012["Phase 012: CLI & Release"]
```

## Phase Index

| Phase | Title | Link | Covered Regions | Assigned Requirements | Depends On |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `001` | Foundation, `MIT` Licence, `SysML` Models, On-Disk Geometry, and Checkpoint Superblocks | [Phase 001](./phases/phase-001.MD) | `R1` | `REQ-ID-001-01`..`REQ-ID-001-08` (`8` leaves) | None |
| `002` | `BLAKE3` Merkle Integrity, `ChaCha20-Poly1305` `AEAD`, Key Zeroing, and `GF(256)` Parity | [Phase 002](./phases/phase-002.MD) | `R2` | `REQ-ID-002-01`..`REQ-ID-002-08` (`8` leaves) | `001` |
| `003` | Multi-Device Storage Pools (`VDEV`), Split Profiles, Self-Healing `RAID-Z3`, and Live Resilvering | [Phase 003](./phases/phase-003.MD) | `R11` | `REQ-ID-012-01`..`REQ-ID-012-06` (`6` leaves) | `001`, `002` |
| `004` | Copy-on-Write `B+tree` Engine, Reference-Counted Extents, Subvolume Roots, and `ARC` Cache | [Phase 004](./phases/phase-004.MD) | `R3` | `REQ-ID-003-01`..`REQ-ID-003-10` (`10` leaves) | `001`, `002`, `003` |
| `005` | `POSIX.1-2024` Inodes, `B+tree` Directories, Sparse Files, Nested Subvolume Portals, and Reflinks | [Phase 005](./phases/phase-005.MD) | `R3` | `REQ-ID-004-01`..`REQ-ID-004-11` (`11` leaves) | `004` |
| `006` | Bootable `GPT` Partition, `UEFI` Pre-Kernel Reader, Boot Environments, and `/` Rootfs Handoff | [Phase 006](./phases/phase-006.MD) | `R10` | `REQ-ID-011-01`..`REQ-ID-011-06` (`6` leaves) | `003`, `005` |
| `007` | Object-Capability Badges, `POSIX.1-2024` `DAC`, Byte-Range Advisory Locks, and Dual Quotas | [Phase 007](./phases/phase-007.MD) | `R4` | `REQ-ID-005-01`..`REQ-ID-005-07` (`7` leaves) | `005` |
| `008` | `CAS` Chunk Deduplication, `4096 B` `GGUF` Tensor Alignment, and `4 MB` Zero-Copy Shared Windows | [Phase 008](./phases/phase-008.MD) | `R5` | `REQ-ID-006-01`..`REQ-ID-006-05` (`5` leaves) | `004`, `005`, `007` |
| `009` | Subvolumes, `O(1)` Snapshots, Incremental Send/Receive Streams, and `AI` Agent Workspaces | [Phase 009](./phases/phase-009.MD) | `R6` | `REQ-ID-007-01`..`REQ-ID-007-08` (`8` leaves) | `005`, `007` |
| `010` | Hash-Chained `AI` Provenance Ledger, Schema-Typed Attributes, and Fixed-Point Vector Index | [Phase 010](./phases/phase-010.MD) | `R7` | `REQ-ID-008-01`..`REQ-ID-008-06` (`6` leaves) | `005`, `007` |
| `011` | Dedicated `Ring-3` Server (`ironduke.elf`), `IronDukeOp` Wire Bindings, and `SMP` `VictoriOS` `IPC` | [Phase 011](./phases/phase-011.MD) | `R8` | `REQ-ID-009-01`..`REQ-ID-009-05` (`5` leaves) | `006`, `008`, `009`, `010` |
| `012` | Operator Tooling (`irondukectl`), Accessibility, Fault-Injection Conformance, and Zero-Waiver Release | [Phase 012](./phases/phase-012.MD) | `R9` | `REQ-ID-010-01`..`REQ-ID-010-07` (`7` leaves) | `011` |

## Parent Requirements Catalogue

| Requirement ID | Name | Region | Normative `shall` Statement | Children |
| :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-001` | `AtomicDiskSubstrate` | `R1` | The disk module shall manage 4096 B block geometry, 512 B sector transport, and crash-atomic checkpoint superblocks. | `REQ-ID-001-01`..`REQ-ID-001-08` (`8`) |
| `REQ-ID-002` | `CryptographicSecurityAndSelfHealing` | `R2` | The security module shall enforce BLAKE3 Merkle verification, ChaCha20-Poly1305 subvolume encryption, key zeroing, and Reed-Solomon self-healing parity. | `REQ-ID-002-01`..`REQ-ID-002-08` (`8`) |
| `REQ-ID-003` | `CopyOnWriteStorageEngine` | `R3` | The copy-on-write engine shall manage shadow-paged B+tree nodes, reference-counted extents, subvolume root trees, and bounded block caching. | `REQ-ID-003-01`..`REQ-ID-003-10` (`10`) |
| `REQ-ID-004` | `PosixNamespaceAndFiles` | `R3` | The POSIX module shall implement 64-bit inodes, B+tree directories, sparse files, nested subvolume portals, reflink clones, and atomic namespace mutations. | `REQ-ID-004-01`..`REQ-ID-004-11` (`11`) |
| `REQ-ID-005` | `AccessControlLocksAndQuotas` | `R4` | The access module shall enforce attenuated capability badges, POSIX discretionary permissions, byte-range advisory locks, and dual subvolume quotas. | `REQ-ID-005-01`..`REQ-ID-005-07` (`7`) |
| `REQ-ID-006` | `CasDeduplicationAndZeroCopyTensors` | `R5` | The content-addressed module shall deduplicate BLAKE3-keyed chunks, align immutable GGUF tensor extents, and export bounded 4 MB read-only shared-memory windows. | `REQ-ID-006-01`..`REQ-ID-006-05` (`5`) |
| `REQ-ID-007` | `SubvolumesSnapshotsAndAgentWorkspaces` | `R6` | The workspace module shall manage subvolumes, read-only snapshots, writable clones, atomic rollback, incremental send streams, and isolated agent workspaces. | `REQ-ID-007-01`..`REQ-ID-007-08` (`8`) |
| `REQ-ID-008` | `ProvenanceAttributesAndVectorIndex` | `R7` | The metadata module shall maintain hash-chained provenance ledgers, schema-typed extended attributes, and deterministic fixed-point vector similarity indexes. | `REQ-ID-008-01`..`REQ-ID-008-06` (`6`) |
| `REQ-ID-009` | `Ring3ServerAndIpcProtocol` | `R8` | The inter-process communication module shall define IronDukeOp wire bindings, 8192 B shared-buffer framing, SMP worker concurrency, and supervised server recovery. | `REQ-ID-009-01`..`REQ-ID-009-05` (`5`) |
| `REQ-ID-010` | `OperatorToolingAccessibilityAndConformance` | `R9` | The operator tooling module shall provide rootless boot-image formatting, unified administration commands, accessible monochrome diagnostics, and fault-injection conformance checks. | `REQ-ID-010-01`..`REQ-ID-010-07` (`7`) |
| `REQ-ID-011` | `BootablePartitionAndUefiLoader` | `R10` | The boot module shall discover Iron Duke GPT partitions, select verified boot environment subvolumes, load kernel artefacts, and pass rootfs descriptors. | `REQ-ID-011-01`..`REQ-ID-011-06` (`6`) |
| `REQ-ID-012` | `MultiDevicePoolsAndSelfHealingRaid` | `R11` | The RAID module shall assemble 16-device pools, enforce independent metadata and data profiles through RAID-Z3, serve degraded I/O, and resilver live extents. | `REQ-ID-012-01`..`REQ-ID-012-06` (`6`) |

## Master Requirements Traceability Registry

| Requirement ID | Parent | Region | Normative `shall` Statement | Target File | Verification | Phase |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-001-01` | `REQ-ID-001` | `R1` | The geometry validator shall encode 64-bit little-endian 4096 B block indices for volumes from 1 MB to 256 TB and reject out-of-range addresses. | `include/ironduke/disk/DiskGeometry.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `001` |
| `REQ-ID-001-02` | `REQ-ID-001` | `R1` | The block device contract shall reject storage devices whose logical sector size differs from 512 B or whose capacity falls below 1 MB. | `include/ironduke/disk/BlockDeviceContract.hpp` | `unit`, `resilience`, `security`, `coverage`, `Z3` | `001` |
| `REQ-ID-001-03` | `REQ-ID-001` | `R1` | The sector transport shall map each 4096 B block onto eight contiguous 512 B sectors within 7680 B calls and reject partial transfers. | `include/ironduke/disk/SectorTransport.hpp` | `unit`, `integration`, `resilience`, `coverage`, `ESBMC` | `001` |
| `REQ-ID-001-04` | `REQ-ID-001` | `R1` | The superblock codec shall serialise the magic number, format version, 64-bit generation, root pointers, and digest inside one fixed 4096 B block. | `include/ironduke/disk/SuperblockWire.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `001` |
| `REQ-ID-001-05` | `REQ-ID-001` | `R1` | The superblock ring shall reserve blocks 0 to 15 and place primary slots at blocks 16 and 17 plus two trailing mirror slots. | `include/ironduke/disk/SuperblockRing.hpp` | `unit`, `resilience`, `coverage`, `Z3`, `TLA+` | `001` |
| `REQ-ID-001-06` | `REQ-ID-001` | `R1` | The checkpoint committer shall flush written shadow blocks before writing the next superblock slot and execute a second flush barrier before commit completion. | `include/ironduke/disk/CheckpointCommitter.hpp` | `unit`, `integration`, `resilience`, `coverage`, `TLA+` | `001` |
| `REQ-ID-001-07` | `REQ-ID-001` | `R1` | The mount recovery selector shall mount the valid superblock slot bearing the highest 64-bit generation and fail closed when zero valid slots exist. | `include/ironduke/disk/MountRecovery.hpp` | `unit`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` | `001` |
| `REQ-ID-001-08` | `REQ-ID-001` | `R1` | The checked arithmetic module shall validate unsigned additions, multiplications, ranges, alignments, ceiling divisions, and inclusive spans without wraparound. | `include/ironduke/disk/CheckedArithmetic.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `001` |
| `REQ-ID-002-01` | `REQ-ID-002` | `R2` | The BLAKE3 hasher shall compute constant-time 256-bit cryptographic digests and domain-separated derived keys across 4096 B blocks. | `include/ironduke/security/Blake3Hasher.hpp` | `unit`, `fuzz`, `security`, `performance`, `coverage`, `ESBMC` | `002` |
| `REQ-ID-002-02` | `REQ-ID-002` | `R2` | The Merkle verifier shall validate the parent-stored 256-bit BLAKE3 digest and block identity before returning any metadata or data block. | `include/ironduke/security/MerkleVerifier.hpp` | `unit`, `security`, `resilience`, `coverage`, `Z3`, `ESBMC` | `002` |
| `REQ-ID-002-03` | `REQ-ID-002` | `R2` | The AEAD cipher shall encrypt 4096 B blocks using ChaCha20-Poly1305 with unique subvolume-block-generation nonces and reject invalid 128-bit authentication tags. | `include/ironduke/security/ChaChaPolyAead.hpp` | `unit`, `security`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `002` |
| `REQ-ID-002-04` | `REQ-ID-002` | `R2` | The subvolume key store shall wrap independent 256-bit subvolume keys and destroy a target wrapped key slot for instant cryptographic erasure. | `include/ironduke/security/SubvolumeKeyStore.hpp` | `unit`, `security`, `integration`, `coverage`, `Z3`, `TLA+` | `002` |
| `REQ-ID-002-05` | `REQ-ID-002` | `R2` | The volatile zeroiser shall overwrite key material and plaintext scratch buffers with zero bytes before releasing memory. | `include/ironduke/security/VolatileZeroiser.hpp` | `unit`, `security`, `coverage`, `ESBMC` | `002` |
| `REQ-ID-002-06` | `REQ-ID-002` | `R2` | The Reed-Solomon codec shall encode and reconstruct one to three GF(256) parity shards across data stripes of 4096 B blocks. | `include/ironduke/security/ReedSolomonParity.hpp` | `unit`, `resilience`, `fuzz`, `performance`, `coverage`, `Z3`, `ESBMC` | `002` |
| `REQ-ID-002-07` | `REQ-ID-002` | `R2` | The online scrubber shall verify bounded block batches, rewrite healed blocks safely, and isolate unrecoverable corruption with fail-closed error records. | `include/ironduke/security/OnlineScrubber.hpp` | `unit`, `resilience`, `integration`, `system`, `coverage`, `TLA+` | `002` |
| `REQ-ID-002-08` | `REQ-ID-002` | `R2` | The online scrubber shall reject physical block addresses inside boot pad or superblock ring regions before writing repaired shards. | `include/ironduke/security/OnlineScrubber.hpp` | `unit`, `security`, `resilience`, `coverage`, `Z3` | `002` |
| `REQ-ID-003-01` | `REQ-ID-003` | `R3` | The B+tree node codec shall serialise sorted keys, child block addresses, and 256-bit BLAKE3 digests inside fixed 4096 B nodes. | `include/ironduke/cow/BTreeNodeWire.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `004` |
| `REQ-ID-003-02` | `REQ-ID-003` | `R3` | The shadow B+tree shall cap tree depth at eight levels and allocate new shadow nodes without overwriting committed generation blocks. | `include/ironduke/cow/ShadowBTree.hpp` | `unit`, `integration`, `performance`, `coverage`, `Z3`, `ESBMC` | `004` |
| `REQ-ID-003-03` | `REQ-ID-003` | `R3` | The extent allocator shall track free block ranges and shared extent reference counts while quarantining zero-reference blocks until checkpoint commit. | `include/ironduke/cow/ExtentAllocator.hpp` | `unit`, `resilience`, `performance`, `coverage`, `Z3`, `TLA+` | `004` |
| `REQ-ID-003-04` | `REQ-ID-003` | `R3` | The transaction batcher shall abort incomplete multi-block mutations and release staged shadow allocations with zero leaks on space exhaustion. | `include/ironduke/cow/TransactionBatch.hpp` | `unit`, `resilience`, `integration`, `coverage`, `Z3`, `TLA+` | `004` |
| `REQ-ID-003-05` | `REQ-ID-003` | `R3` | The block cache shall retain at most 4 MB of cached 4096 B blocks and pin dirty shadow blocks until checkpoint flush. | `include/ironduke/cow/ArcBlockCache.hpp` | `unit`, `performance`, `resilience`, `coverage`, `Z3`, `ESBMC` | `004` |
| `REQ-ID-003-06` | `REQ-ID-003` | `R3` | The subvolume root tree shall map each 64-bit subvolume identifier to its independent B+tree root pointer, generation, and read-only state. | `include/ironduke/cow/SubvolumeRootTree.hpp` | `unit`, `integration`, `coverage`, `Z3`, `ESBMC` | `004` |
| `REQ-ID-003-07` | `REQ-ID-003` | `R3` | The extent allocator shall reclaim uncommitted single-reference extents through an owning rollback helper without leaking tracking slots. | `include/ironduke/cow/ExtentAllocator.hpp` | `unit`, `resilience`, `coverage`, `Z3` | `004` |
| `REQ-ID-003-08` | `REQ-ID-003` | `R3` | The shadow B+tree shall reclaim aborted RAM slots and uncommitted shadow blocks when mutations fail or batches abort. | `include/ironduke/cow/ShadowBTree.hpp` | `unit`, `resilience`, `coverage`, `Z3`, `ESBMC` | `004` |
| `REQ-ID-003-09` | `REQ-ID-003` | `R3` | The ARC block cache shall evict uncommitted dirty shadow blocks when their owning transaction batch aborts. | `include/ironduke/cow/ArcBlockCache.hpp` | `unit`, `resilience`, `coverage`, `Z3`, `ESBMC` | `004` |
| `REQ-ID-003-10` | `REQ-ID-003` | `R3` | The subvolume root tree shall remove deleted snapshot roots from shadow B+tree storage without leaving stale entries. | `include/ironduke/cow/SubvolumeRootTree.hpp` | `unit`, `integration`, `coverage`, `Z3`, `ESBMC` | `004` |
| `REQ-ID-004-01` | `REQ-ID-004` | `R3` | The inode codec shall store 64-bit inode identifiers, POSIX node kinds, link counts, mode bits, and nanosecond access, modification, status, and birth timestamps. | `include/ironduke/posix/InodeRecord.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `005` |
| `REQ-ID-004-02` | `REQ-ID-004` | `R3` | The directory index shall resolve entry names up to 255 B using 64-bit BLAKE3 hash keys and reject slash or null bytes. | `include/ironduke/posix/DirectoryBTree.hpp` | `unit`, `fuzz`, `performance`, `coverage`, `Z3`, `ESBMC` | `005` |
| `REQ-ID-004-03` | `REQ-ID-004` | `R3` | The file extent mapper shall store payloads up to 256 B inline inside inodes and return zero bytes across unallocated sparse holes. | `include/ironduke/posix/FileExtentMap.hpp` | `unit`, `integration`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `005` |
| `REQ-ID-004-04` | `REQ-ID-004` | `R3` | The file stream engine shall execute positional reads, copy-on-write writes, appends, and truncations while updating file length and timestamps atomically. | `include/ironduke/posix/FileStreamIo.hpp` | `unit`, `integration`, `system`, `coverage`, `ESBMC` | `005` |
| `REQ-ID-004-05` | `REQ-ID-004` | `R3` | The path resolver shall normalise chroot-confined paths and expand symbolic links up to 40 hops before rejecting cycles with ELOOP. | `include/ironduke/posix/PathResolver.hpp` | `unit`, `security`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `005` |
| `REQ-ID-004-06` | `REQ-ID-004` | `R3` | The namespace mutator shall execute atomic link, unlink, FIFO, directory, and cycle-free rename transitions while reclaiming zero-link inodes after descriptor closure. | `include/ironduke/posix/NamespaceMutations.hpp` | `unit`, `integration`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` | `005` |
| `REQ-ID-004-07` | `REQ-ID-004` | `R3` | The subvolume portal resolver shall traverse nested subvolume attachment directories transparently while assigning distinct device identifiers and rejecting cross-subvolume hard links with EXDEV. | `include/ironduke/posix/SubvolumePortal.hpp` | `unit`, `integration`, `security`, `coverage`, `Z3` | `005` |
| `REQ-ID-004-08` | `REQ-ID-004` | `R3` | The reflink cloner shall create file-level copy-on-write clones within or across subvolumes by incrementing shared extent reference counts without copying blocks. | `include/ironduke/posix/ReflinkCloner.hpp` | `unit`, `integration`, `performance`, `coverage`, `Z3`, `ESBMC` | `005` |
| `REQ-ID-004-09` | `REQ-ID-004` | `R3` | The file stream engine shall translate allocator status exhaustively and stage inline promotions with centralised pool slot rollback. | `include/ironduke/posix/FileStreamIo.hpp` | `unit`, `resilience`, `coverage`, `Z3`, `TLA+`, `ESBMC` | `005` |
| `REQ-ID-004-10` | `REQ-ID-004` | `R3` | The directory B+tree shall clear mirrored raw filename slots whenever a shadow-backed directory entry is removed. | `include/ironduke/posix/DirectoryBTree.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `005` |
| `REQ-ID-004-11` | `REQ-ID-004` | `R3` | Path resolution shall restore portal subvolume identifiers across parent directory walks and reject portal cycles. | `include/ironduke/posix/PathResolver.hpp` | `unit`, `security`, `coverage`, `Z3`, `ESBMC` | `005` |
| `REQ-ID-005-01` | `REQ-ID-005` | `R4` | The capability verifier shall authenticate keyed BLAKE3 badges scoped to subvolume, subtree inode, and rights mask while rejecting rights escalation on delegation. | `include/ironduke/access/CapabilityBadge.hpp` | `unit`, `security`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `007` |
| `REQ-ID-005-02` | `REQ-ID-005` | `R4` | The discretionary evaluator shall enforce POSIX user, group, supplementary-group, and sticky-bit rules while clearing setuid and setgid bits on unprivileged writes. | `include/ironduke/access/PosixDacEvaluator.hpp` | `unit`, `security`, `integration`, `coverage`, `Z3`, `ESBMC` | `007` |
| `REQ-ID-005-03` | `REQ-ID-005` | `R4` | The authority gate shall authorise an operation only when both the capability badge check and the POSIX discretionary check pass. | `include/ironduke/access/AuthorityGate.hpp` | `unit`, `security`, `resilience`, `coverage`, `Z3`, `TLA+` | `007` |
| `REQ-ID-005-04` | `REQ-ID-005` | `R4` | The advisory lock table shall split and coalesce byte-range locks per subvolume inode and release process locks upon descriptor closure. | `include/ironduke/access/AdvisoryLockTable.hpp` | `unit`, `integration`, `resilience`, `coverage`, `Z3`, `ESBMC` | `007` |
| `REQ-ID-005-05` | `REQ-ID-005` | `R4` | The quota tracker shall enforce per-subvolume referenced logical byte, inode, and exclusive physical block limits while rejecting excess allocations with EDQUOT. | `include/ironduke/access/SubvolumeQuotaTracker.hpp` | `unit`, `security`, `resilience`, `coverage`, `Z3`, `ESBMC` | `007` |
| `REQ-ID-005-06` | `REQ-ID-005` | `R4` | The reservation guard shall protect guaranteed per-subvolume minimum block reservations and deny unreserved peer writes that encroach upon reserved blocks. | `include/ironduke/access/SpaceReservationGuard.hpp` | `unit`, `resilience`, `security`, `coverage`, `Z3`, `TLA+` | `007` |
| `REQ-ID-005-07` | `REQ-ID-005` | `R4` | Subtree confinement shall authenticate capability badges first and reject ancestor cycles or subvolume mismatches. | `include/ironduke/access/AuthorityGate.hpp` | `unit`, `security`, `coverage`, `Z3`, `TLA+` | `007` |
| `REQ-ID-006-01` | `REQ-ID-006` | `R5` | The content-addressed index shall map 256-bit BLAKE3 digests to physical extents between 4096 B and 64 kB inside a copy-on-write B+tree. | `include/ironduke/cas/CasDigestIndex.hpp` | `unit`, `fuzz`, `performance`, `coverage`, `Z3`, `ESBMC` | `008` |
| `REQ-ID-006-02` | `REQ-ID-006` | `R5` | The deduplicator shall share matching content-addressed extents by reference count on opted-in writes while bypassing index lookups on standard writes. | `include/ironduke/cas/CasDeduplicator.hpp` | `unit`, `integration`, `performance`, `coverage`, `Z3`, `TLA+` | `008` |
| `REQ-ID-006-03` | `REQ-ID-006` | `R5` | The tensor extent aligner shall place GGUF and model tensor payloads on 4096 B block boundaries to eliminate unaligned page copies. | `include/ironduke/cas/TensorExtentAligner.hpp` | `unit`, `integration`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `008` |
| `REQ-ID-006-04` | `REQ-ID-006` | `R5` | The immutable pin tracker shall freeze mapped tensor extents against in-place mutation and redirect concurrent file writes to new shadow blocks. | `include/ironduke/cas/ImmutableExtentPin.hpp` | `unit`, `security`, `resilience`, `coverage`, `Z3`, `TLA+` | `008` |
| `REQ-ID-006-05` | `REQ-ID-006` | `R5` | The shared window mapper shall export Merkle-verified tensor extents into read-only non-executable shared-memory windows up to 4194304 B within bounded region quotas. | `include/ironduke/cas/TensorSharedWindow.hpp` | `unit`, `security`, `performance`, `integration`, `coverage`, `Z3`, `ESBMC` | `008` |
| `REQ-ID-007-01` | `REQ-ID-007` | `R6` | The subvolume manager shall create independent subvolumes, support clone promotion, and reclaim unshared extents in bounded reference-counted batches on deletion. | `include/ironduke/workspace/SubvolumeManager.hpp` | `unit`, `integration`, `resilience`, `coverage`, `Z3`, `TLA+` | `009` |
| `REQ-ID-007-02` | `REQ-ID-007` | `R6` | The snapshot engine shall capture atomic read-only snapshots and writable clones while rejecting deletion of snapshots referenced by dependent clones. | `include/ironduke/workspace/SnapshotEngine.hpp` | `unit`, `integration`, `security`, `resilience`, `coverage`, `Z3`, `TLA+` | `009` |
| `REQ-ID-007-03` | `REQ-ID-007` | `R6` | The rollback controller shall restore a target subvolume atomically to a chosen ancestor snapshot root and release unshared newer extents. | `include/ironduke/workspace/SubvolumeRollback.hpp` | `unit`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` | `009` |
| `REQ-ID-007-04` | `REQ-ID-007` | `R6` | The tree differencer shall compute deterministic path deltas between two subvolume roots while skipping subtrees sharing identical 256-bit BLAKE3 digests. | `include/ironduke/workspace/MerkleTreeDiff.hpp` | `unit`, `performance`, `integration`, `coverage`, `Z3`, `ESBMC` | `009` |
| `REQ-ID-007-05` | `REQ-ID-007` | `R6` | The workspace sandbox shall provision capability-scoped writable agent branches over frozen snapshots and discard aborted branches without modifying base subvolumes. | `include/ironduke/workspace/AgentWorkspaceSandbox.hpp` | `unit`, `security`, `integration`, `resilience`, `coverage`, `Z3`, `TLA+` | `009` |
| `REQ-ID-007-06` | `REQ-ID-007` | `R6` | The workspace committer shall commit agent deltas atomically when target paths remain unchanged since base generation or fail closed reporting conflicts. | `include/ironduke/workspace/WorkspaceCommitter.hpp` | `unit`, `integration`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` | `009` |
| `REQ-ID-007-07` | `REQ-ID-007` | `R6` | The replication engine shall emit BLAKE3-authenticated full or incremental snapshot streams and publish received temporary subvolumes atomically after digest verification. | `include/ironduke/workspace/SnapshotSendReceive.hpp` | `unit`, `fuzz`, `resilience`, `system`, `coverage`, `Z3`, `ESBMC` | `009` |
| `REQ-ID-007-08` | `REQ-ID-007` | `R6` | Agent branch edit staging shall verify caller badges against the stored branch verification key. | `include/ironduke/workspace/AgentWorkspaceSandbox.hpp` | `unit`, `security`, `coverage`, `Z3`, `TLA+` | `009` |
| `REQ-ID-008-01` | `REQ-ID-008` | `R7` | The provenance codec shall serialise the previous record digest, actor badge, model digest, input digests, run identifier, and output artefact digest. | `include/ironduke/meta/ProvenanceRecordWire.hpp` | `unit`, `fuzz`, `security`, `coverage`, `Z3`, `ESBMC` | `010` |
| `REQ-ID-008-02` | `REQ-ID-008` | `R7` | The provenance ledger shall append lineage records monotonically per subvolume and verify unbroken 256-bit BLAKE3 hash chains from genesis. | `include/ironduke/meta/ProvenanceLedger.hpp` | `unit`, `security`, `resilience`, `integration`, `coverage`, `Z3`, `TLA+` | `010` |
| `REQ-ID-008-03` | `REQ-ID-008` | `R7` | The attribute codec shall validate typed byte, UTF-8, integer, finite float, and digest values up to 256 B inline or 64 kB spilled. | `include/ironduke/meta/TypedAttributeCodec.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `010` |
| `REQ-ID-008-04` | `REQ-ID-008` | `R7` | The attribute guard shall enforce namespace permissions across user, AI, and security prefixes while denying unprivileged writes to security attributes. | `include/ironduke/meta/AttributeNamespaceGuard.hpp` | `unit`, `security`, `integration`, `coverage`, `Z3` | `010` |
| `REQ-ID-008-05` | `REQ-ID-008` | `R7` | The vector quantiser shall convert finite embeddings of 64 to 1536 dimensions into normalised Q15 fixed-point vectors and reject non-finite inputs. | `include/ironduke/meta/VectorQuantiser.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `010` |
| `REQ-ID-008-06` | `REQ-ID-008` | `R7` | The vector index shall store fixed-point vectors inside centroid-partitioned 4096 B blocks and rank top-K matches deterministically using integer dot products. | `include/ironduke/meta/VectorSimilarityIndex.hpp` | `unit`, `integration`, `performance`, `system`, `coverage`, `Z3`, `ESBMC` | `010` |
| `REQ-ID-009-01` | `REQ-ID-009` | `R8` | The wire protocol shall assign IronDukeOp opcodes within 0x701 to 0x7FF covering POSIX, subvolume, snapshot, reflink, tensor, provenance, and vector operations. | `include/ironduke/ipc/IronDukeProtocol.hpp` | `unit`, `integration`, `fuzz`, `coverage`, `Z3`, `ESBMC` | `011` |
| `REQ-ID-009-02` | `REQ-ID-009` | `R8` | The shared buffer codec shall validate 8192 B frames containing 256 B paths, 7848 B payloads, and 88 B credential tails. | `include/ironduke/ipc/SharedBufferCodec.hpp` | `unit`, `fuzz`, `security`, `coverage`, `Z3`, `ESBMC` | `011` |
| `REQ-ID-009-03` | `REQ-ID-009` | `R8` | The block adapter shall issue eight-sector 4096 B transfers within 7680 B limits and propagate explicit flush barriers to blk.elf. | `include/ironduke/ipc/BlkIpcAdapter.hpp` | `unit`, `integration`, `resilience`, `coverage`, `ESBMC` | `011` |
| `REQ-ID-009-04` | `REQ-ID-009` | `R8` | The server dispatcher shall serve up to four SMP worker endpoints with concurrent verified reads and lock-ordered copy-on-write transaction commits. | `include/ironduke/ipc/SmpServerDispatcher.hpp` | `unit`, `integration`, `performance`, `coverage`, `Z3`, `TLA+` | `011` |
| `REQ-ID-009-05` | `REQ-ID-009` | `R8` | The lifecycle controller shall commit a final checkpoint on shutdown and remount the highest valid superblock generation after supervised restarts. | `include/ironduke/ipc/ServerLifecycle.hpp` | `unit`, `resilience`, `system`, `security`, `coverage`, `TLA+` | `011` |
| `REQ-ID-010-01` | `REQ-ID-010` | `R9` | The command router shall dispatch irondukectl administration subcommands alongside help and version flags printing the MIT licence notice. | `include/ironduke/cli/CommandRouter.hpp` | `usability`, `smoke`, `unit`, `coverage`, `ESBMC` | `012` |
| `REQ-ID-010-02` | `REQ-ID-010` | `R9` | The volume formatter shall initialise new Iron Duke images and populate bootable root subvolumes offline from directories or TAR archives without root privileges. | `include/ironduke/cli/VolumeFormatter.hpp` | `system`, `integration`, `smoke`, `unit`, `coverage` | `012` |
| `REQ-ID-010-03` | `REQ-ID-010` | `R9` | The diagnostic formatter shall emit plain-text British English metric SI messages respecting NO_COLOR and --no-colour flags alongside deterministic JSON output. | `include/ironduke/cli/AccessibleDiagnostics.hpp` | `accessibility`, `usability`, `unit`, `coverage`, `Z3` | `012` |
| `REQ-ID-010-04` | `REQ-ID-010` | `R9` | The exit classifier shall map success, usage, integrity, conflict, and storage fault outcomes deterministically onto exit codes 0 through 4. | `include/ironduke/cli/ExitCodeClassifier.hpp` | `usability`, `smoke`, `unit`, `coverage`, `Z3` | `012` |
| `REQ-ID-010-05` | `REQ-ID-010` | `R9` | The conformance runner shall verify torn-write recovery, Reed-Solomon repair, tamper rejection, snapshot replication, and boot fallback within 64 MB RSS. | `include/ironduke/cli/FaultConformanceRunner.hpp` | `system`, `resilience`, `security`, `performance`, `integration`, `coverage` | `012` |
| `REQ-ID-010-06` | `REQ-ID-010` | `R9` | The volume formatter shall parse TAR headers strictly, rejecting invalid octal sizes, absolute paths, and oversized inline payloads. | `include/ironduke/cli/VolumeFormatter.hpp` | `unit`, `integration`, `coverage`, `Z3` | `012` |
| `REQ-ID-010-07` | `REQ-ID-010` | `R9` | The volume formatter shall persist TAR file payloads exceeding 256 B into allocated 4096 B device extents. | `include/ironduke/cli/VolumeFormatter.hpp` | `unit`, `integration`, `coverage`, `Z3` | `012` |
| `REQ-ID-011-01` | `REQ-ID-011` | `R10` | The partition locator shall validate GPT header and entry CRC32 checksums before matching the Iron Duke partition type or unique GUID. | `include/ironduke/boot/GptPartitionLocator.hpp` | `unit`, `fuzz`, `security`, `coverage`, `Z3`, `ESBMC` | `006` |
| `REQ-ID-011-02` | `REQ-ID-011` | `R10` | The UEFI block adapter shall translate 512 B or 4096 B firmware block reads into partition-bounded read-only 4096 B filesystem blocks. | `include/ironduke/boot/UefiBlockAdapter.hpp` | `unit`, `integration`, `resilience`, `security`, `coverage`, `ESBMC` | `006` |
| `REQ-ID-011-03` | `REQ-ID-011` | `R10` | The boot environment selector shall try the trial or active boot subvolume first and switch automatically to the fallback subvolume on failure. | `include/ironduke/boot/BootEnvironmentSelector.hpp` | `unit`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` | `006` |
| `REQ-ID-011-04` | `REQ-ID-011` | `R10` | The verified boot loader shall load kernel and Ring-3 server images only after every read block passes BLAKE3 Merkle verification. | `include/ironduke/boot/VerifiedBootLoader.hpp` | `unit`, `security`, `resilience`, `system`, `coverage`, `Z3`, `ESBMC` | `006` |
| `REQ-ID-011-05` | `REQ-ID-011` | `R10` | The rootfs handoff codec shall pack the partition GUID, selected subvolume identifier, generation, and BLAKE3 root digest inside one 4096 B BootModule. | `include/ironduke/boot/RootfsHandoffWire.hpp` | `unit`, `fuzz`, `security`, `system`, `coverage`, `Z3`, `ESBMC` | `006` |
| `REQ-ID-011-06` | `REQ-ID-011` | `R10` | Boot RAID-Z1 shard reads shall verify Merkle digests using stripe-derived block identities and positive generations. | `include/ironduke/boot/UefiBlockAdapter.hpp` | `unit`, `integration`, `security`, `coverage`, `Z3`, `ESBMC` | `006` |
| `REQ-ID-012-01` | `REQ-ID-012` | `R11` | The pool topology assembler shall discover and bind up to 16 member devices in any connection order using per-device VDEV UUID labels. | `include/ironduke/raid/VdevPoolTopology.hpp` | `unit`, `integration`, `resilience`, `fuzz`, `coverage`, `Z3`, `TLA+` | `003` |
| `REQ-ID-012-02` | `REQ-ID-012` | `R11` | The profile policy shall assign independent metadata and data redundancy profiles across Single, JBOD, RAID-0, RAID-1, RAID-10, RAID-Z1, RAID-Z2, and RAID-Z3. | `include/ironduke/raid/RaidProfilePolicy.hpp` | `unit`, `integration`, `coverage`, `Z3`, `ESBMC` | `003` |
| `REQ-ID-012-03` | `REQ-ID-012` | `R11` | The mirror-stripe router shall distribute extents across Single, JBOD, RAID-0, RAID-1, and RAID-10 members while healing corrupt replicas from BLAKE3-verified peers. | `include/ironduke/raid/MirrorStripeRouter.hpp` | `unit`, `resilience`, `performance`, `coverage`, `Z3`, `ESBMC` | `003` |
| `REQ-ID-012-04` | `REQ-ID-012` | `R11` | The RAID-Z engine shall write full-stripe copy-on-write RAID-Z1, RAID-Z2, and RAID-Z3 parity groups without write holes and reconstruct up to three failed shards. | `include/ironduke/raid/RaidZParityEngine.hpp` | `unit`, `resilience`, `fuzz`, `performance`, `coverage`, `Z3`, `ESBMC` | `003` |
| `REQ-ID-012-05` | `REQ-ID-012` | `R11` | The degraded pool controller shall sustain online I/O and UEFI boot across surviving members within parity limits and fail closed beyond tolerance. | `include/ironduke/raid/DegradedPoolController.hpp` | `unit`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` | `003` |
| `REQ-ID-012-06` | `REQ-ID-012` | `R11` | The resilver engine shall rebuild replacement or hot-spare devices online by reconstructing only allocated Merkle-verified extents while skipping free pool blocks. | `include/ironduke/raid/LiveResilverEngine.hpp` | `unit`, `resilience`, `integration`, `system`, `performance`, `coverage`, `TLA+` | `003` |

## Optional Vanguard Bootstrap and Model-First Handoff

Execute these commands from the repository root when starting Phase `001`:

```bash
# Attach Vanguard submodule and scaffold repository standards
git init
git submodule add https://github.com/JNUK-AI/Vanguard.git tools/vanguard
python3 tools/vanguard/vanguard.py init-project . --profile cpp23 --install-hooks

# Verify DAG isolation, prose, coding standards, test matrix, and formal models
python3 tools/vanguard/vanguard.py dag .
python3 tools/vanguard/vanguard.py ste100 .
python3 tools/vanguard/vanguard.py code-standards .
python3 tools/vanguard/vanguard.py test-matrix . build
python3 tools/vanguard/vanguard.py sysml-verify . build
```

Translate the Master Requirements Traceability Registry into these Phase `001` normative artefacts:

- `LICENSE` (`MIT License`, `Copyright (c) 2026 Jonathan Noble`)
- `models/sysml/ironduke_requirements.sysml`
- `models/sysml/ironduke_architecture.sysml`
- `models/sysml/ironduke_verification.sysml`
- `models/sysml/abi/ironduke_protocol.sysml`
- `docs/ironduke-standard.md`
- `docs/acronym-allowlist.json`
- `verification/TCB.md`
