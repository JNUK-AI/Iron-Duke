package IronDukeArchitecture {
    doc /* Acyclic module DAG and structural architecture for Iron Duke Phase 001 through Phase 009. */
    private import ScalarValues::*;

    part def ModuleDagSpec {
        doc /* Allowed direct dependency edges for all twelve Iron Duke modules. */
        attribute diskDeps : String = "";
        attribute securityDeps : String = "disk";
        attribute raidDeps : String = "disk, security";
        attribute cowDeps : String = "disk, security";
        attribute posixDeps : String = "cow, disk, security";
        attribute bootDeps : String = "cow, disk, posix, raid, security";
        attribute accessDeps : String = "cow, posix, security";
        attribute casDeps : String = "access, cow, disk, security";
        attribute workspaceDeps : String = "access, cow, disk, security";
        attribute metaDeps : String = "access, security";
        attribute ipcDeps : String = "access, cas, cow, disk, meta, posix, security, workspace";
        attribute cliDeps : String = "boot, cow, disk, ipc, meta, posix, security, workspace";
        attribute irondukectlDeps : String = "cli";
    }

    part def DiskModule {
        doc /* Block geometry, sector transport, superblock ring, checkpoint commits, and mount recovery. */
        port blockPort : VerifiedBlockPort;
    }

    port def VerifiedBlockPort {
        doc /* Port carrying verified 4096 B blocks and Merkle parent identities. */
    }

    port def KeySlotPort {
        doc /* Port managing wrapped 256-bit subvolume encryption keys and erasure requests. */
    }

    part def SecurityModule {
        doc /* BLAKE3 Merkle verifier, ChaCha20-Poly1305 AEAD, key store, zeroiser, Reed-Solomon parity, and scrubber. */
        port blockPort : ~VerifiedBlockPort;
        port keyPort : KeySlotPort;
    }

    port def VdevMemberPort {
        doc /* Port binding per-device VDEV UUID labels and member health signals up to 16 drives. */
    }

    port def StripeIoPort {
        doc /* Port routing mirrored and RAID-Z full-stripe copy-on-write transfers. */
    }

    part def RaidModule {
        doc /* Multi-device VDEV topology, split redundancy policy, mirror router, RAID-Z3 parity, degraded quorum, and live resilvering. */
        port vdevPort : VdevMemberPort;
        port stripePort : StripeIoPort;
    }

    port def ShadowTreePort {
        doc /* Port publishing immutable Merkle B+tree root pointers and subvolume directory entries. */
    }

    port def ExtentCachePort {
        doc /* Port coupling quarantined extent allocations, rollback batches, and pinned ARC blocks. */
    }

    part def CowModule {
        doc /* Shadow-paged B+tree engine, refcounted extent allocator, transaction batcher, subvolume roots, and ARC cache. */
        port treePort : ShadowTreePort;
        port cachePort : ExtentCachePort;
    }

    port def PosixNamespacePort {
        doc /* Port carrying POSIX inode records, directory lookups, sparse file I/O, and reflink clones. */
    }

    port def SubvolumePortalPort {
        doc /* Port crossing nested subvolume attachments and enforcing EXDEV hard-link boundaries. */
    }

    part def PosixModule {
        doc /* POSIX inodes, B+tree directories, inline and sparse extents, path resolution, portals, and reflinks. */
        port treePort : ~ShadowTreePort;
        port nsPort : PosixNamespacePort;
        port portalPort : SubvolumePortalPort;
    }

    port def UefiFirmwareBlockPort {
        doc /* Read-only port translating 512 B or 4096 B firmware block reads within GPT partition bounds. */
    }

    port def BootHandoffPort {
        doc /* Port publishing the verified 4096 B BootModule rootfs descriptor to Ring-3. */
    }

    part def BootLoaderModule {
        doc /* GPT discovery, read-only UEFI adapter, Boot Environment fallback, Merkle loader, and rootfs handoff. */
        port vdevPort : ~VdevMemberPort;
        port stripePort : ~StripeIoPort;
        port uefiPort : UefiFirmwareBlockPort;
        port handoffPort : BootHandoffPort;
    }

    port def DualAuthorityPort {
        doc /* Port enforcing intersection of attenuated capability badges and POSIX discretionary checks. */
    }

    port def LockAndQuotaPort {
        doc /* Port coordinating byte-range advisory locks, dual quotas, and guaranteed reservations. */
    }

    part def AccessControlModule {
        doc /* Capability badges, POSIX DAC, dual authority gate, advisory locks, quotas, and reservations. */
        port portalPort : ~SubvolumePortalPort;
        port authPort : DualAuthorityPort;
        port quotaPort : LockAndQuotaPort;
    }

    port def CasChunkDeduplicationPort {
        doc /* Port indexing 256-bit BLAKE3 digests and sharing opted-in content-addressed extents. */
    }

    port def TensorSharedWindowPort {
        doc /* Port exporting Merkle-verified immutable tensor extents into read-only non-executable shared windows. */
    }

    part def CasTensorModule {
        doc /* Opt-in CAS deduplication, 4096 B GGUF tensor alignment, immutable pins, and 4194304 B shared windows. */
        port casPort : CasChunkDeduplicationPort;
        port windowPort : TensorSharedWindowPort;
    }

    port def SubvolumeSnapshotPort {
        doc /* Port coordinating subvolume lifecycles, clone promotion, snapshots, and atomic ancestor rollback. */
    }

    port def AgentStreamReplicationPort {
        doc /* Port carrying Merkle-pruned diffs, isolated agent branches, conflict-checked commits, and authenticated streams. */
    }

    part def WorkspaceModule {
        doc /* Subvolume manager, snapshot engine, rollback, Merkle diff, agent sandbox, committer, and send/receive streams. */
        port cachePort : ~ExtentCachePort;
        port snapshotPort : SubvolumeSnapshotPort;
        port streamPort : AgentStreamReplicationPort;
    }

    port def ProvenanceLedgerPort {
        doc /* Port appending monotonic BLAKE3 hash-chained AI provenance records per subvolume. */
    }

    port def TypedVectorIndexPort {
        doc /* Port validating schema-typed attributes and serving deterministic Q15 vector top-K queries. */
    }

    part def MetaModule {
        doc /* Provenance ledger, typed attributes, namespace guard, Q15 vector quantiser, and similarity index. */
        port provenancePort : ProvenanceLedgerPort;
        port vectorPort : TypedVectorIndexPort;
    }

    port def VfsIpcPort {
        doc /* Port receiving 8192 B SharedIpcFrame requests and credential tails from vfs.elf. */
    }

    port def BlkIpcPort {
        doc /* Port issuing eight-sector 4096 B transfers and flush barriers to blk.elf. */
    }

    part def IpcServerModule {
        doc /* IronDukeOp wire bindings, 8192 B frame codec, blk.elf adapter, 4-worker SMP dispatcher, and lifecycle recovery. */
        port keyPort : ~KeySlotPort;
        port nsPort : ~PosixNamespacePort;
        port authPort : ~DualAuthorityPort;
        port quotaPort : ~LockAndQuotaPort;
        port casPort : ~CasChunkDeduplicationPort;
        port windowPort : ~TensorSharedWindowPort;
        port snapshotPort : ~SubvolumeSnapshotPort;
        port provenancePort : ~ProvenanceLedgerPort;
        port vectorPort : ~TypedVectorIndexPort;
        port vfsPort : VfsIpcPort;
        port blkPort : BlkIpcPort;
    }

    port def OperatorCliPort {
        doc /* Port exposing irondukectl subcommands, accessible diagnostics, and exit codes. */
    }

    port def ConformancePort {
        doc /* Port executing torn-write, parity, tamper, replication, and boot fallback conformance checks. */
    }

    part def CliToolingModule {
        doc /* Command router, rootless formatter, accessible diagnostics, exit classifier, and conformance runner. */
        port uefiPort : ~UefiFirmwareBlockPort;
        port handoffPort : ~BootHandoffPort;
        port streamPort : ~AgentStreamReplicationPort;
        port vfsPort : ~VfsIpcPort;
        port blkPort : ~BlkIpcPort;
        port cliPort : OperatorCliPort;
        port confPort : ConformancePort;
    }

    part def IronDukeCtlApp {
        doc /* Executable command-line entrypoint driving operator tooling and conformance checks. */
        port cliPort : ~OperatorCliPort;
        port confPort : ~ConformancePort;
    }

    part def IronDukePhase001System {
        doc /* Top-level composition wiring all twelve Iron Duke modules and irondukectl across the acyclic DAG. */
        part dag : ModuleDagSpec;
        part disk : DiskModule;
        part security : SecurityModule;
        part raid : RaidModule;
        part cow : CowModule;
        part posix : PosixModule;
        part boot : BootLoaderModule;
        part access : AccessControlModule;
        part cas : CasTensorModule;
        part workspace : WorkspaceModule;
        part metaMod : MetaModule;
        part ipc : IpcServerModule;
        part cli : CliToolingModule;
        part ctl : IronDukeCtlApp;
        connect disk.blockPort to security.blockPort;
        connect security.keyPort to ipc.keyPort;
        connect raid.vdevPort to boot.vdevPort;
        connect raid.stripePort to boot.stripePort;
        connect cow.treePort to posix.treePort;
        connect cow.cachePort to workspace.cachePort;
        connect posix.nsPort to ipc.nsPort;
        connect posix.portalPort to access.portalPort;
        connect boot.uefiPort to cli.uefiPort;
        connect boot.handoffPort to cli.handoffPort;
        connect access.authPort to ipc.authPort;
        connect access.quotaPort to ipc.quotaPort;
        connect cas.casPort to ipc.casPort;
        connect cas.windowPort to ipc.windowPort;
        connect workspace.snapshotPort to ipc.snapshotPort;
        connect workspace.streamPort to cli.streamPort;
        connect metaMod.provenancePort to ipc.provenancePort;
        connect metaMod.vectorPort to ipc.vectorPort;
        connect ipc.vfsPort to cli.vfsPort;
        connect ipc.blkPort to cli.blkPort;
        connect cli.cliPort to ctl.cliPort;
        connect cli.confPort to ctl.confPort;
    }

    part ironDukePhase001 : IronDukePhase001System;
}
