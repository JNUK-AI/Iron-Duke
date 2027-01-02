package IronDukeRequirements {
    doc /* Normative requirements across all twelve Iron Duke storage, security, RAID, CoW, POSIX, boot, access, CAS, workspace, metadata, IPC, and CLI modules. */
    private import VanguardNormative::*;

    requirement def <'REQ-ID-001'> AtomicDiskSubstrate {
        doc /* The disk module shall manage 4096 B block geometry, 512 B sector transport, and crash-atomic checkpoint superblocks. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 1: Atomic Disk Substrate";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-001-01'> DiskGeometryValidation :> AtomicDiskSubstrate {
        doc /* The geometry validator shall encode 64-bit little-endian 4096 B block indices for volumes from 1 MB to 256 TB and reject out-of-range addresses. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 1: Disk Geometry";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-001-02'> BlockDeviceGeometryContract :> AtomicDiskSubstrate {
        doc /* The block device contract shall reject storage devices whose logical sector size differs from 512 B or whose capacity falls below 1 MB. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 1: Block Device Contract";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-001-03'> ContiguousSectorTransport :> AtomicDiskSubstrate {
        doc /* The sector transport shall map each 4096 B block onto eight contiguous 512 B sectors within 7680 B calls and reject partial transfers. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 1: Sector Transport";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-001-04'> FixedSuperblockWireCodec :> AtomicDiskSubstrate {
        doc /* The superblock codec shall serialise the magic number, format version, 64-bit generation, root pointers, and digest inside one fixed 4096 B block. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 1: Superblock Wire Format";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-001-05'> DualZoneSuperblockRing :> AtomicDiskSubstrate {
        doc /* The superblock ring shall reserve blocks 0 to 15 and place primary slots at blocks 16 and 17 plus two trailing mirror slots. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 1: Superblock Ring";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-001-06'> TwoBarrierCheckpointCommit :> AtomicDiskSubstrate {
        doc /* The checkpoint committer shall flush written shadow blocks before writing the next superblock slot and execute a second flush barrier before commit completion. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 1: Checkpoint Committer";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-001-07'> HighestGenerationMountRecovery :> AtomicDiskSubstrate {
        doc /* The mount recovery selector shall mount the valid superblock slot bearing the highest 64-bit generation and fail closed when zero valid slots exist. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 1: Mount Recovery";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-001-08'> CheckedUnsignedArithmetic :> AtomicDiskSubstrate {
        doc /* The checked arithmetic module shall validate unsigned additions, multiplications, ranges, alignments, ceiling divisions, and inclusive spans without wraparound. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 1: Atomic Disk Substrate";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-002'> CryptographicSecurityAndSelfHealing {
        doc /* The security module shall enforce BLAKE3 Merkle verification, ChaCha20-Poly1305 subvolume encryption, key zeroing, and Reed-Solomon self-healing parity. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 2: Cryptographic Security and Self-Healing";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-002-01'> Blake3CryptographicHasher :> CryptographicSecurityAndSelfHealing {
        doc /* The BLAKE3 hasher shall compute constant-time 256-bit cryptographic digests and domain-separated derived keys across 4096 B blocks. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 2: BLAKE3 Hashing and Key Derivation";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-002-02'> ParentMerkleBlockVerifier :> CryptographicSecurityAndSelfHealing {
        doc /* The Merkle verifier shall validate the parent-stored 256-bit BLAKE3 digest and block identity before returning any metadata or data block. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 2: Merkle Block Verification";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-002-03'> ChaChaPolyBlockAead :> CryptographicSecurityAndSelfHealing {
        doc /* The AEAD cipher shall encrypt 4096 B blocks using ChaCha20-Poly1305 with unique subvolume-block-generation nonces and reject invalid 128-bit authentication tags. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 2: ChaCha20-Poly1305 Block Encryption";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-002-04'> SubvolumeKeyWrapAndShred :> CryptographicSecurityAndSelfHealing {
        doc /* The subvolume key store shall wrap independent 256-bit subvolume keys and destroy a target wrapped key slot for instant cryptographic erasure. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 2: Subvolume Key Wrapping and Erasure";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-002-05'> VolatileMemoryZeroiser :> CryptographicSecurityAndSelfHealing {
        doc /* The volatile zeroiser shall overwrite key material and plaintext scratch buffers with zero bytes before releasing memory. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 2: Volatile Memory Zeroing";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-002-06'> ReedSolomonStripeCodec :> CryptographicSecurityAndSelfHealing {
        doc /* The Reed-Solomon codec shall encode and reconstruct one to three GF(256) parity shards across data stripes of 4096 B blocks. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 2: Reed-Solomon Parity";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-002-07'> BoundedOnlineScrubber :> CryptographicSecurityAndSelfHealing {
        doc /* The online scrubber shall verify bounded block batches, rewrite healed blocks safely, and isolate unrecoverable corruption with fail-closed error records. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 2: Online Scrubbing";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-002-08'> ScrubberProtectedMetadataGuard :> CryptographicSecurityAndSelfHealing {
        doc /* The online scrubber shall reject physical block addresses inside boot pad or superblock ring regions before writing repaired shards. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 2: Online Scrubbing";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-012'> MultiDevicePoolsAndSelfHealingRaid {
        doc /* The RAID module shall assemble 16-device pools, enforce independent metadata and data profiles through RAID-Z3, serve degraded I/O, and resilver live extents. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 12: Multi-Device Pools and Self-Healing RAID";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-012-01'> OrderIndependentVdevPoolTopology :> MultiDevicePoolsAndSelfHealingRaid {
        doc /* The pool topology assembler shall discover and bind up to 16 member devices in any connection order using per-device VDEV UUID labels. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 12: VDEV Pool Topology Assembly";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-012-02'> SplitMetadataDataProfilePolicy :> MultiDevicePoolsAndSelfHealingRaid {
        doc /* The profile policy shall assign independent metadata and data redundancy profiles across Single, JBOD, RAID-0, RAID-1, RAID-10, RAID-Z1, RAID-Z2, and RAID-Z3. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 12: Redundancy Profile Policy";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-012-03'> SelfHealingMirrorStripeRouter :> MultiDevicePoolsAndSelfHealingRaid {
        doc /* The mirror-stripe router shall distribute extents across Single, JBOD, RAID-0, RAID-1, and RAID-10 members while healing corrupt replicas from BLAKE3-verified peers. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 12: Mirror and Stripe Routing";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-012-04'> FullStripeRaidZParityEngine :> MultiDevicePoolsAndSelfHealingRaid {
        doc /* The RAID-Z engine shall write full-stripe copy-on-write RAID-Z1, RAID-Z2, and RAID-Z3 parity groups without write holes and reconstruct up to three failed shards. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 12: Full-Stripe RAID-Z Parity";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-012-05'> DegradedQuorumPoolController :> MultiDevicePoolsAndSelfHealingRaid {
        doc /* The degraded pool controller shall sustain online I/O and UEFI boot across surviving members within parity limits and fail closed beyond tolerance. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 12: Degraded Pool Quorum and UEFI Boot";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-012-06'> MerkleGuidedLiveResilverEngine :> MultiDevicePoolsAndSelfHealingRaid {
        doc /* The resilver engine shall rebuild replacement or hot-spare devices online by reconstructing only allocated Merkle-verified extents while skipping free pool blocks. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 12: Live Resilvering";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003'> CopyOnWriteStorageEngine {
        doc /* The copy-on-write engine shall manage Merkle B+tree nodes, reference-counted extents, rollback-safe batches, subvolume roots, and a bounded ARC block cache. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: Copy-on-Write Storage Engine";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003-01'> FixedBTreeNodeWireCodec :> CopyOnWriteStorageEngine {
        doc /* The B+tree node codec shall serialise sorted keys, child block addresses, and 256-bit BLAKE3 digests inside fixed 4096 B nodes. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: B+tree Node Wire Format";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003-02'> BoundedDepthShadowBTree :> CopyOnWriteStorageEngine {
        doc /* The shadow B+tree shall cap tree depth at eight levels and allocate new shadow nodes without overwriting committed generation blocks. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: Shadow B+tree";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003-03'> QuarantinedExtentAllocator :> CopyOnWriteStorageEngine {
        doc /* The extent allocator shall track free block ranges and shared extent reference counts while quarantining zero-reference blocks until checkpoint commit. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: Extent Allocator";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003-04'> RollbackSafeTransactionBatch :> CopyOnWriteStorageEngine {
        doc /* The transaction batcher shall abort incomplete multi-block mutations and release staged shadow allocations with zero leaks on space exhaustion. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: Transaction Batcher";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003-05'> PinnedArcBlockCache :> CopyOnWriteStorageEngine {
        doc /* The block cache shall retain at most 4 MB of cached 4096 B blocks and pin dirty shadow blocks until checkpoint flush. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: ARC Block Cache";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003-06'> SubvolumeRootDirectoryTree :> CopyOnWriteStorageEngine {
        doc /* The subvolume root tree shall map each 64-bit subvolume identifier to its independent B+tree root pointer, generation, and read-only state. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: Subvolume Root Tree";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003-07'> UncommittedExtentRollback :> CopyOnWriteStorageEngine {
        doc /* The extent allocator shall reclaim uncommitted single-reference extents through an owning rollback helper without leaking tracking slots. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: Copy-on-Write Storage Engine";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003-08'> ShadowBTreeAbortAndRollbackCleanup :> CopyOnWriteStorageEngine {
        doc /* The shadow B+tree shall reclaim aborted RAM slots and uncommitted shadow blocks when mutations fail or batches abort. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: Shadow B+tree";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003-09'> UncommittedArcDirtyEviction :> CopyOnWriteStorageEngine {
        doc /* The ARC block cache shall evict uncommitted dirty shadow blocks when their owning transaction batch aborts. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: ARC Block Cache";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-003-10'> ShadowSnapshotRootRemoval :> CopyOnWriteStorageEngine {
        doc /* The subvolume root tree shall remove deleted snapshot roots from shadow B+tree storage without leaving stale entries. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 3: Subvolume Root Tree";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004'> PosixNamespaceAndFiles {
        doc /* The POSIX module shall implement 64-bit inodes, B+tree directories, sparse files, nested subvolume portals, reflink clones, and atomic namespace mutations. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: POSIX Namespace and Files";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-01'> PosixInodeRecordCodec :> PosixNamespaceAndFiles {
        doc /* The inode codec shall store 64-bit inode identifiers, POSIX node kinds, link counts, mode bits, and nanosecond access, modification, status, and birth timestamps. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: POSIX Inodes";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-02'> HashIndexedDirectoryBTree :> PosixNamespaceAndFiles {
        doc /* The directory index shall resolve entry names up to 255 B using 64-bit BLAKE3 hash keys and reject slash or null bytes. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: B+tree Directories";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-10'> DirectoryShadowMirrorConsistency :> PosixNamespaceAndFiles {
        doc /* The directory B+tree shall clear mirrored raw filename slots whenever a shadow-backed directory entry is removed. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: B+tree Directories";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-03'> InlineAndSparseFileExtentMap :> PosixNamespaceAndFiles {
        doc /* The file extent mapper shall store payloads up to 256 B inline inside inodes and return zero bytes across unallocated sparse holes. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: Inline and Sparse Extents";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-04'> AtomicCowFileStreamIo :> PosixNamespaceAndFiles {
        doc /* The file stream engine shall execute positional reads, copy-on-write writes, appends, and truncations while updating file length and timestamps atomically. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: Positional File Streams";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-05'> ChrootBoundedPathResolver :> PosixNamespaceAndFiles {
        doc /* The path resolver shall normalise chroot-confined paths and expand symbolic links up to 40 hops before rejecting cycles with ELOOP. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: Path and Symlink Resolution";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-06'> AtomicAcyclicNamespaceMutations :> PosixNamespaceAndFiles {
        doc /* The namespace mutator shall execute atomic link, unlink, FIFO, directory, and cycle-free rename transitions while reclaiming zero-link inodes after descriptor closure. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: Atomic Namespace Mutations";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-07'> NestedSubvolumePortalResolver :> PosixNamespaceAndFiles {
        doc /* The subvolume portal resolver shall traverse nested subvolume attachment directories transparently while assigning distinct device identifiers and rejecting cross-subvolume hard links with EXDEV. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: Nested Subvolume Portals";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-08'> ZeroCopyReflinkCloner :> PosixNamespaceAndFiles {
        doc /* The reflink cloner shall create file-level copy-on-write clones within or across subvolumes by incrementing shared extent reference counts without copying blocks. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: Reflink Clones";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-09'> StreamTransactionAndErrorTranslation :> PosixNamespaceAndFiles {
        doc /* The file stream engine shall translate allocator status exhaustively and stage inline promotions with centralised pool slot rollback. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: Positional File Streams";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-004-11'> PortalParentSubvolumeRestoration :> PosixNamespaceAndFiles {
        doc /* Path resolution shall restore portal subvolume identifiers across parent directory walks and reject portal cycles. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 4: Path and Symlink Resolution";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-011'> BootablePartitionAndUefiLoader {
        doc /* The boot module shall discover Iron Duke GPT partitions, select verified boot environment subvolumes, load kernel artefacts, and pass rootfs descriptors. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 11: Bootable Partition and UEFI Loader";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-011-01'> GptPartitionDiscoveryAndCrc32 :> BootablePartitionAndUefiLoader {
        doc /* The partition locator shall validate GPT header and entry CRC32 checksums before matching the Iron Duke partition type or unique GUID. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 11: GPT Partition Discovery";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-011-02'> ReadOnlyUefiBlockTranslator :> BootablePartitionAndUefiLoader {
        doc /* The UEFI block adapter shall translate 512 B or 4096 B firmware block reads into partition-bounded read-only 4096 B filesystem blocks. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 11: UEFI Block Adapter";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-011-03'> AutomaticFallbackBootSelector :> BootablePartitionAndUefiLoader {
        doc /* The boot environment selector shall try the trial or active boot subvolume first and switch automatically to the fallback subvolume on failure. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 11: Boot Environment Selection";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-011-04'> MerkleVerifiedBootArtefactLoader :> BootablePartitionAndUefiLoader {
        doc /* The verified boot loader shall load kernel and Ring-3 server images only after every read block passes BLAKE3 Merkle verification. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 11: Verified Boot Loader";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-011-05'> FixedBootModuleRootfsHandoff :> BootablePartitionAndUefiLoader {
        doc /* The rootfs handoff codec shall pack the partition GUID, selected subvolume identifier, generation, and BLAKE3 root digest inside one 4096 B BootModule. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 11: Rootfs BootModule Handoff";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-011-06'> BootRaidZ1ShardIdentityVerification :> BootablePartitionAndUefiLoader {
        doc /* Boot RAID-Z1 shard reads shall verify Merkle digests using stripe-derived block identities and positive generations. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 11: UEFI Block Adapter";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-005'> AccessControlLocksAndQuotas {
        doc /* The access module shall enforce attenuated capability badges, POSIX discretionary permissions, byte-range advisory locks, and dual subvolume quotas. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 5: Access Control, Locks, and Quotas";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-005-01'> KeyedCapabilityBadgeVerifier :> AccessControlLocksAndQuotas {
        doc /* The capability verifier shall authenticate keyed BLAKE3 badges scoped to subvolume, subtree inode, and rights mask while rejecting rights escalation on delegation. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 5: Capability Badges";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-005-02'> PosixDiscretionaryAccessEvaluator :> AccessControlLocksAndQuotas {
        doc /* The discretionary evaluator shall enforce POSIX user, group, supplementary-group, and sticky-bit rules while clearing setuid and setgid bits on unprivileged writes. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 5: POSIX Discretionary Access";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-005-03'> DualIntersectionAuthorityGate :> AccessControlLocksAndQuotas {
        doc /* The authority gate shall authorise an operation only when both the capability badge check and the POSIX discretionary check pass. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 5: Dual Authority Gate";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-005-04'> SubvolumeByteRangeLockTable :> AccessControlLocksAndQuotas {
        doc /* The advisory lock table shall split and coalesce byte-range locks per subvolume inode and release process locks upon descriptor closure. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 5: Byte-Range Advisory Locks";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-005-05'> DualSubvolumeQuotaTracker :> AccessControlLocksAndQuotas {
        doc /* The quota tracker shall enforce per-subvolume referenced logical byte, inode, and exclusive physical block limits while rejecting excess allocations with EDQUOT. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 5: Dual Subvolume Quotas";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-005-06'> GuaranteedSpaceReservationGuard :> AccessControlLocksAndQuotas {
        doc /* The reservation guard shall protect guaranteed per-subvolume minimum block reservations and deny unreserved peer writes that encroach upon reserved blocks. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 5: Space Reservations";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-005-07'> FailClosedSubtreeConfinementOrder :> AccessControlLocksAndQuotas {
        doc /* Subtree confinement shall authenticate capability badges first and reject ancestor cycles or subvolume mismatches. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 5: Dual Authority Gate";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-006'> CasDeduplicationAndZeroCopyTensors {
        doc /* The CAS module shall deduplicate opted-in BLAKE3 chunks, align GGUF tensor extents on 4096 B boundaries, and export pinned 4194304 B shared windows. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 6: CAS Deduplication and Zero-Copy Tensors";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-006-01'> CasBlake3DigestBTreeIndex :> CasDeduplicationAndZeroCopyTensors {
        doc /* The content-addressed index shall map 256-bit BLAKE3 digests to physical extents between 4096 B and 64 kB inside a copy-on-write B+tree. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 6: CAS Digest B+tree Index";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-006-02'> OptInCasExtentDeduplicator :> CasDeduplicationAndZeroCopyTensors {
        doc /* The deduplicator shall share matching content-addressed extents by reference count on opted-in writes while bypassing index lookups on standard writes. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 6: Opt-In CAS Deduplication";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-006-03'> GgufBlockBoundaryTensorAligner :> CasDeduplicationAndZeroCopyTensors {
        doc /* The tensor extent aligner shall place GGUF and model tensor payloads on 4096 B block boundaries to eliminate unaligned page copies. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 6: GGUF Tensor Alignment";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-006-04'> ImmutableTensorExtentPinTracker :> CasDeduplicationAndZeroCopyTensors {
        doc /* The immutable pin tracker shall freeze mapped tensor extents against in-place mutation and redirect concurrent file writes to new shadow blocks. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 6: Immutable Tensor Extent Pins";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-006-05'> ReadOnlyTensorSharedWindowMapper :> CasDeduplicationAndZeroCopyTensors {
        doc /* The shared window mapper shall export Merkle-verified tensor extents into read-only non-executable shared-memory windows up to 4194304 B within bounded region quotas. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 6: Shared-Memory Tensor Windows";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-007'> SubvolumesSnapshotsAndAgentWorkspaces {
        doc /* The workspace module shall manage subvolumes, read-only snapshots, Merkle-pruned diffs, isolated agent branches, and authenticated replication streams. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 7: Subvolumes, Snapshots, and Agent Workspaces";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-007-01'> SubvolumeLifecycleAndClonePromoter :> SubvolumesSnapshotsAndAgentWorkspaces {
        doc /* The subvolume manager shall create independent subvolumes, support clone promotion, and reclaim unshared extents in bounded reference-counted batches on deletion. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 7: Subvolume Lifecycle and Clone Promotion";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-007-02'> AtomicSnapshotAndCloneGuard :> SubvolumesSnapshotsAndAgentWorkspaces {
        doc /* The snapshot engine shall capture atomic read-only snapshots and writable clones while rejecting deletion of snapshots referenced by dependent clones. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 7: Snapshots and Dependent Clones";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-007-03'> AtomicAncestorSubvolumeRollback :> SubvolumesSnapshotsAndAgentWorkspaces {
        doc /* The rollback controller shall restore a target subvolume atomically to a chosen ancestor snapshot root and release unshared newer extents. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 7: Atomic Subvolume Rollback";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-007-04'> MerklePrunedSubvolumeTreeDiff :> SubvolumesSnapshotsAndAgentWorkspaces {
        doc /* The tree differencer shall compute deterministic path deltas between two subvolume roots while skipping subtrees sharing identical 256-bit BLAKE3 digests. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 7: Merkle-Pruned Tree Diffs";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-007-05'> CapabilityScopedAgentWorkspaceSandbox :> SubvolumesSnapshotsAndAgentWorkspaces {
        doc /* The workspace sandbox shall provision capability-scoped writable agent branches over frozen snapshots and discard aborted branches without modifying base subvolumes. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 7: Agent Workspace Sandboxes";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-007-06'> ConflictCheckedWorkspaceCommitter :> SubvolumesSnapshotsAndAgentWorkspaces {
        doc /* The workspace committer shall commit agent deltas atomically when target paths remain unchanged since base generation or fail closed reporting conflicts. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 7: Conflict-Checked Workspace Commits";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-007-07'> AuthenticatedSnapshotSendReceive :> SubvolumesSnapshotsAndAgentWorkspaces {
        doc /* The replication engine shall emit BLAKE3-authenticated full or incremental snapshot streams and publish received temporary subvolumes atomically after digest verification. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 7: Authenticated Send and Receive Streams";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-007-08'> BranchEditVerificationKeyBinding :> SubvolumesSnapshotsAndAgentWorkspaces {
        doc /* Agent branch edit staging shall verify caller badges against the stored branch verification key. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 7: Agent Workspace Sandboxes";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-008'> ProvenanceAttributesAndVectorIndex {
        doc /* The metadata module shall maintain hash-chained provenance ledgers, schema-typed extended attributes, and deterministic fixed-point vector similarity indexes. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 8: Provenance, Attributes, and Vector Index";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-008-01'> ProvenanceRecordWireCodec :> ProvenanceAttributesAndVectorIndex {
        doc /* The provenance codec shall serialise the previous record digest, actor badge, model digest, input digests, run identifier, and output artefact digest. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 8: Provenance Record Codec";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-008-02'> MonotonicProvenanceLedger :> ProvenanceAttributesAndVectorIndex {
        doc /* The provenance ledger shall append lineage records monotonically per subvolume and verify unbroken 256-bit BLAKE3 hash chains from genesis. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 8: Provenance Ledger";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-008-03'> SchemaTypedAttributeCodec :> ProvenanceAttributesAndVectorIndex {
        doc /* The attribute codec shall validate typed byte, UTF-8, integer, finite float, and digest values up to 256 B inline or 64 kB spilled. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 8: Typed Attribute Codec";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-008-04'> AttributeNamespaceGuardPolicy :> ProvenanceAttributesAndVectorIndex {
        doc /* The attribute guard shall enforce namespace permissions across user, AI, and security prefixes while denying unprivileged writes to security attributes. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 8: Attribute Namespace Guard";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-008-05'> NormalisedQ15VectorQuantiser :> ProvenanceAttributesAndVectorIndex {
        doc /* The vector quantiser shall convert finite embeddings of 64 to 1536 dimensions into normalised Q15 fixed-point vectors and reject non-finite inputs. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 8: Vector Quantiser";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-008-06'> CentroidVectorSimilarityIndex :> ProvenanceAttributesAndVectorIndex {
        doc /* The vector index shall store fixed-point vectors inside centroid-partitioned 4096 B blocks and rank top-K matches deterministically using integer dot products. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 8: Vector Similarity Index";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-009'> Ring3ServerAndIpcProtocol {
        doc /* The inter-process communication module shall define IronDukeOp wire bindings, 8192 B shared-buffer framing, SMP worker concurrency, and supervised server recovery. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 9: Ring-3 Server and IPC Protocol";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-009-01'> IronDukeOpcodeWireProtocol :> Ring3ServerAndIpcProtocol {
        doc /* The wire protocol shall assign IronDukeOp opcodes within 0x701 to 0x7FF covering POSIX, subvolume, snapshot, reflink, tensor, provenance, and vector operations. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 9: IronDukeOp Wire Protocol";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-009-02'> SharedIpcBufferFrameCodec :> Ring3ServerAndIpcProtocol {
        doc /* The shared buffer codec shall validate 8192 B frames containing 256 B paths, 7848 B payloads, and 88 B credential tails. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 9: Shared Buffer Codec";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-009-03'> BlockIpcSectorAdapter :> Ring3ServerAndIpcProtocol {
        doc /* The block adapter shall issue eight-sector 4096 B transfers within 7680 B limits and propagate explicit flush barriers to blk.elf. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 9: Block IPC Adapter";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-009-04'> SmpLockOrderedServerDispatcher :> Ring3ServerAndIpcProtocol {
        doc /* The server dispatcher shall serve up to four SMP worker endpoints with concurrent verified reads and lock-ordered copy-on-write transaction commits. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 9: SMP Server Dispatcher";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-009-05'> SupervisedServerLifecycle :> Ring3ServerAndIpcProtocol {
        doc /* The lifecycle controller shall commit a final checkpoint on shutdown and remount the highest valid superblock generation after supervised restarts. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 9: Server Lifecycle";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-010'> OperatorToolingAccessibilityAndConformance {
        doc /* The operator tooling module shall provide rootless boot-image formatting, unified administration commands, accessible monochrome diagnostics, and fault-injection conformance checks. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 10: Operator Tooling, Accessibility, and Conformance";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-010-01'> IronDukeCliCommandRouter :> OperatorToolingAccessibilityAndConformance {
        doc /* The command router shall dispatch irondukectl administration subcommands alongside help and version flags printing the MIT licence notice. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 10: Command Router";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-010-02'> RootlessVolumeImageFormatter :> OperatorToolingAccessibilityAndConformance {
        doc /* The volume formatter shall initialise new Iron Duke images and populate bootable root subvolumes offline from directories or TAR archives without root privileges. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 10: Rootless Volume Formatter";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-010-06'> TarArchiveHeaderValidation :> OperatorToolingAccessibilityAndConformance {
        doc /* The volume formatter shall parse TAR headers strictly, rejecting invalid octal sizes, absolute paths, and oversized inline payloads. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 10: Rootless Volume Formatter";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-010-07'> ExtentBackedTarPayloadImport :> OperatorToolingAccessibilityAndConformance {
        doc /* The volume formatter shall persist TAR file payloads exceeding 256 B into allocated 4096 B device extents. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 10: Rootless Volume Formatter";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-010-03'> AccessibleMonochromeDiagnostics :> OperatorToolingAccessibilityAndConformance {
        doc /* The diagnostic formatter shall emit plain-text British English metric SI messages respecting NO_COLOR and --no-colour flags alongside deterministic JSON output. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 10: Accessible Diagnostics";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-010-04'> DeterministicExitCodeClassifier :> OperatorToolingAccessibilityAndConformance {
        doc /* The exit classifier shall map success, usage, integrity, conflict, and storage fault outcomes deterministically onto exit codes 0 through 4. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 10: Exit Code Taxonomy";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }

    requirement def <'REQ-ID-010-05'> BoundedFaultConformanceRunner :> OperatorToolingAccessibilityAndConformance {
        doc /* The conformance runner shall verify torn-write recovery, Reed-Solomon repair, tamper rejection, snapshot replication, and boot fallback within 64 MB RSS. */
        @NormativeRef {
            'standard' = "Iron Duke Standard";
            volume = "1";
            clause = "Clause 10: Fault-Injection Conformance";
            normType = "shall";
            uri = "docs/ironduke-standard.md";
        }
    }
}
