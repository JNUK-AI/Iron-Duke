package IronDukeAbiProtocol {
    doc /* Normative ABI opcodes, disk, security, RAID, CoW, POSIX, boot, access, CAS, and Phase 009 workspace constants. */
    private import ScalarValues::*;

    part def IronDukeOps {
        doc /* Reserved IronDukeOp wire opcodes inside 0x701 to 0x7FF above VictoriOS DisplayOp. */
        attribute MountVolume : Integer = 1793; // 0x701
        attribute OpenNode : Integer = 1794; // 0x702
        attribute ReadBytes : Integer = 1795; // 0x703
        attribute WriteBytes : Integer = 1796; // 0x704
        attribute CloseNode : Integer = 1797; // 0x705
        attribute StatNode : Integer = 1798; // 0x706
        attribute MutateNamespace : Integer = 1799; // 0x707
        attribute CreateSubvolume : Integer = 1800; // 0x708
        attribute CaptureSnapshot : Integer = 1801; // 0x709
        attribute RollbackSubvolume : Integer = 1802; // 0x70a
        attribute ReflinkClone : Integer = 1803; // 0x70b
        attribute MapTensorWindow : Integer = 1804; // 0x70c
        attribute AppendProvenance : Integer = 1805; // 0x70d
        attribute QueryVectorTopK : Integer = 1806; // 0x70e
        attribute ScrubBatch : Integer = 1807; // 0x70f
        attribute Shutdown : Integer = 2047; // 0x7ff
    }

    part def DiskGeometryConstants {
        doc /* Fixed logical block size and volume block bounds matching DiskGeometry.hpp. */
        attribute kBlockBytes : Integer = 4096;
        attribute kMinVolumeBlocks : Integer = 256;
        attribute kMaxVolumeBlocks : Integer = 68719476736;
    }

    part def SectorTransportConstants {
        doc /* Fixed sector framing limits matching SectorTransport.hpp. */
        attribute kSectorsPerBlock : Integer = 8;
        attribute kMaxIpcTransferBytes : Integer = 7680;
        attribute kBlockBufferBytes : Integer = 4096;
    }

    part def SuperblockRingConstants {
        doc /* Fixed leading boot pad and ring slot layout matching SuperblockRing.hpp. */
        attribute kBootPadBlocks : Integer = 16;
        attribute kPrimarySlotBase : Integer = 16;
        attribute kRingSlotCount : Integer = 4;
    }

    part def SuperblockWireConstants {
        doc /* Fixed superblock version, header size, digest size, and block byte size matching SuperblockWire.hpp. */
        attribute kFormatVersion : Integer = 1;
        attribute kSuperblockHeaderBytes : Integer = 160;
        attribute kSuperblockDigestBytes : Integer = 32;
        attribute kSuperblockBytes : Integer = 4096;
    }

    part def Blake3Constants {
        doc /* Fixed BLAKE3 digest byte sizes matching Blake3Hasher.hpp. */
        attribute kBlake3DigestBytes : Integer = 32;
        attribute kDigest256Bytes : Integer = 32;
    }

    part def AeadConstants {
        doc /* Fixed ChaCha20-Poly1305 key, nonce, and tag sizes matching ChaChaPolyAead.hpp. */
        attribute kAeadKeyBytes : Integer = 32;
        attribute kAeadNonceBytes : Integer = 12;
        attribute kAeadTagBytes : Integer = 16;
    }

    part def KeyStoreConstants {
        doc /* Fixed subvolume key slot limits and wire size matching SubvolumeKeyStore.hpp. */
        attribute kMaxSubvolumeKeySlots : Integer = 16;
        attribute kWrappedKeySlotBytes : Integer = 72;
    }

    part def ParityConstants {
        doc /* Fixed Reed-Solomon data and parity shard caps matching ReedSolomonParity.hpp. */
        attribute kMaxDataShards : Integer = 15;
        attribute kMaxParityShards : Integer = 3;
    }

    part def VdevTopologyConstants {
        doc /* Fixed pool device limits, UUID width, and label wire size matching VdevPoolTopology.hpp. */
        attribute kMaxPoolDevices : Integer = 16;
        attribute kUuidBytes : Integer = 16;
        attribute kVdevUuidLabelBytes : Integer = 96;
    }

    part def ResilverConstants {
        doc /* Fixed live resilver batch cap matching LiveResilverEngine.hpp. */
        attribute kMaxResilverBatchStripes : Integer = 64;
    }

    part def BTreeNodeConstants {
        doc /* Fixed 4096 B B+tree node wire constants matching BTreeNodeWire.hpp. */
        attribute kBTreeHeaderBytes : Integer = 48;
        attribute kBTreeEntryBytes : Integer = 64;
        attribute kMaxBTreeEntries : Integer = 62;
        attribute kMaxBTreeNodeLevels : Integer = 8;
    }

    part def ArcCacheConstants {
        doc /* Fixed ARC block cache limits matching ArcBlockCache.hpp. */
        attribute kMaxCacheBlocks : Integer = 1024;
        attribute kMaxCacheBytes : Integer = 4194304;
    }

    part def PosixInodeConstants {
        doc /* Fixed POSIX inode wire layout constants matching InodeRecord.hpp. */
        attribute kInodeHeaderBytes : Integer = 128;
        attribute kInodeInlineCapacity : Integer = 256;
        attribute kInodeWireBytes : Integer = 416;
    }

    part def PosixDirConstants {
        doc /* Fixed POSIX directory entry limits matching DirectoryBTree.hpp. */
        attribute kMaxNameBytes : Integer = 255;
        attribute kDirEntryWireBytes : Integer = 320;
        attribute kMaxDirectoryEntries : Integer = 64;
    }

    part def PosixExtentConstants {
        doc /* Fixed inline payload and extent map caps matching FileExtentMap.hpp. */
        attribute kMaxInlineBytes : Integer = 256;
        attribute kMaxFileExtents : Integer = 64;
    }

    part def PosixPathConstants {
        doc /* Fixed symlink hop and canonical path limits matching PathResolver.hpp. */
        attribute kMaxSymlinkHops : Integer = 40;
        attribute kMaxPathBytes : Integer = 512;
    }

    part def BootGptConstants {
        doc /* Fixed GPT GUID, header, and partition entry wire sizes matching GptPartitionLocator.hpp. */
        attribute kGuidBytes : Integer = 16;
        attribute kGptHeaderBytes : Integer = 92;
        attribute kGptEntryBytes : Integer = 128;
    }

    part def BootUefiConstants {
        doc /* Fixed UEFI media and filesystem block sizes matching UefiBlockAdapter.hpp. */
        attribute kUefiSector512Bytes : Integer = 512;
        attribute kUefiSector4096Bytes : Integer = 4096;
        attribute kFilesystemBlockBytes : Integer = 4096;
    }

    part def BootHandoffConstants {
        doc /* Fixed BootModule handoff wire layout matching RootfsHandoffWire.hpp. */
        attribute kBootModuleBytes : Integer = 4096;
        attribute kBootHandoffPayloadBytes : Integer = 128;
        attribute kBootHandoffDigestOffset : Integer = 4064;
    }

    part def AccessBadgeConstants {
        doc /* Fixed capability badge wire and payload widths matching CapabilityBadge.hpp. */
        attribute kCapabilityBadgeWireBytes : Integer = 64;
        attribute kBadgePayloadBytes : Integer = 32;
    }

    part def AccessDacConstants {
        doc /* Fixed supplementary group ceiling matching PosixDacEvaluator.hpp. */
        attribute kMaxSupplementaryGroups : Integer = 16;
    }

    part def AccessLockConstants {
        doc /* Fixed advisory byte-range lock capacity matching AdvisoryLockTable.hpp. */
        attribute kMaxAdvisoryLocks : Integer = 64;
    }

    part def AccessQuotaConstants {
        doc /* Fixed subvolume quota table capacity matching SubvolumeQuotaTracker.hpp. */
        attribute kMaxQuotaSubvolumes : Integer = 32;
    }

    part def CasIndexConstants {
        doc /* Fixed CAS extent byte bounds and wire size matching CasDigestIndex.hpp. */
        attribute kMinCasBytes : Integer = 4096;
        attribute kMaxCasBytes : Integer = 65536;
        attribute kMaxCasBlocks : Integer = 16;
        attribute kCasEntryWireBytes : Integer = 56;
    }

    part def TensorAlignConstants {
        doc /* Fixed GGUF tensor alignment, count ceiling, and header prefix size matching TensorExtentAligner.hpp. */
        attribute kTensorAlignBytes : Integer = 4096;
        attribute kMaxAlignedTensors : Integer = 32;
        attribute kGgufHeaderPrefixBytes : Integer = 24;
    }

    part def TensorPinConstants {
        doc /* Fixed immutable tensor extent pin table capacity matching ImmutableExtentPin.hpp. */
        attribute kMaxPinnedExtents : Integer = 64;
    }

    part def TensorWindowConstants {
        doc /* Fixed shared tensor window byte, page, and slot limits matching TensorSharedWindow.hpp. */
        attribute kMaxWindowBytes : Integer = 4194304;
        attribute kMaxWindowPages : Integer = 1024;
        attribute kMaxActiveWindows : Integer = 32;
    }

    part def WorkspaceSubvolConstants {
        doc /* Fixed subvolume lifecycle, owned extent, and batch reclaim caps matching SubvolumeManager.hpp. */
        attribute kMaxManagedSubvolumes : Integer = 32;
        attribute kMaxSubvolOwnedExtents : Integer = 32;
        attribute kMaxDeleteReclaimBatch : Integer = 8;
    }

    part def WorkspaceSnapshotConstants {
        doc /* Fixed snapshot table capacity matching SnapshotEngine.hpp. */
        attribute kMaxSnapshots : Integer = 32;
    }

    part def WorkspaceDiffConstants {
        doc /* Fixed tree delta output capacity matching MerkleTreeDiff.hpp. */
        attribute kMaxTreeDeltas : Integer = 64;
    }

    part def WorkspaceSandboxConstants {
        doc /* Fixed agent branch and staged edit limits matching AgentWorkspaceSandbox.hpp. */
        attribute kMaxAgentBranches : Integer = 16;
        attribute kMaxBranchEdits : Integer = 32;
    }

    part def WorkspaceCommitConstants {
        doc /* Fixed merge conflict report capacity matching WorkspaceCommitter.hpp. */
        attribute kMaxMergeConflicts : Integer = 16;
    }

    part def WorkspaceStreamConstants {
        doc /* Fixed authenticated snapshot stream wire widths matching SnapshotSendReceive.hpp. */
        attribute kStreamHeaderWireBytes : Integer = 112;
        attribute kStreamDeltaWireBytes : Integer = 64;
        attribute kMaxStreamDeltas : Integer = 32;
    }

    part def MetaProvenanceWireConstants {
        doc /* Fixed provenance record wire width matching ProvenanceRecordWire.hpp. */
        attribute kProvenanceWireBytes : Integer = 200;
    }

    part def MetaProvenanceLedgerConstants {
        doc /* Fixed provenance ledger capacity matching ProvenanceLedger.hpp. */
        attribute kMaxProvenanceRecords : Integer = 64;
    }

    part def MetaAttrConstants {
        doc /* Fixed inline, spilled, and attribute name size bounds matching TypedAttributeCodec.hpp. */
        attribute kMaxInlineAttrBytes : Integer = 256;
        attribute kMaxSpilledAttrBytes : Integer = 65536;
        attribute kMaxAttrNameBytes : Integer = 128;
    }

    part def MetaVectorQuantConstants {
        doc /* Fixed Q15 vector dimension bounds matching VectorQuantiser.hpp. */
        attribute kMinVectorDims : Integer = 64;
        attribute kMaxVectorDims : Integer = 1536;
    }

    part def MetaVectorIndexConstants {
        doc /* Fixed centroid bucket, block wire size, and top-K result limits matching VectorSimilarityIndex.hpp. */
        attribute kMaxCentroidBuckets : Integer = 8;
        attribute kMaxVectorsPerBucket : Integer = 16;
        attribute kMaxTopKResults : Integer = 16;
        attribute kVectorBlockBytes : Integer = 4096;
    }

    part def IpcFrameConstants {
        doc /* Fixed 8192 B SharedIpcFrame layout constants matching SharedBufferCodec.hpp. */
        attribute kFrameBytes : Integer = 8192;
        attribute kPathBytes : Integer = 256;
        attribute kPayloadBytes : Integer = 7848;
        attribute kCredsTailBytes : Integer = 88;
    }

    part def IpcDispatcherConstants {
        doc /* Fixed SMP worker and queue bounds matching SmpServerDispatcher.hpp. */
        attribute kMaxWorkers : Integer = 4;
        attribute kMaxPendingRequests : Integer = 16;
    }

    part def CliDiagConstants {
        doc /* Fixed diagnostic message and output buffer bounds matching AccessibleDiagnostics.hpp. */
        attribute kMaxDiagMessageBytes : Integer = 128;
        attribute kMaxDiagOutputBytes : Integer = 512;
    }

    part def CliFormatConstants {
        doc /* Fixed TAR block and import entry limits matching VolumeFormatter.hpp. */
        attribute kTarBlockBytes : Integer = 512;
        attribute kMaxImportEntries : Integer = 32;
    }

    part def CliConformanceConstants {
        doc /* Fixed conformance check count matching FaultConformanceRunner.hpp. */
        attribute kConformanceCheckCount : Integer = 5;
    }

    part def IronDukeAbiBundle {
        doc /* Wired ABI container uniting opcodes, disk, security, RAID, CoW, POSIX, boot, access, CAS, and workspace constants. */
        part ops : IronDukeOps;
        part geometry : DiskGeometryConstants;
        part transport : SectorTransportConstants;
        part ring : SuperblockRingConstants;
        part superblock : SuperblockWireConstants;
        part blake3 : Blake3Constants;
        part aead : AeadConstants;
        part keyStore : KeyStoreConstants;
        part parity : ParityConstants;
        part vdev : VdevTopologyConstants;
        part resilver : ResilverConstants;
        part btree : BTreeNodeConstants;
        part arcCache : ArcCacheConstants;
        part posixInode : PosixInodeConstants;
        part posixDir : PosixDirConstants;
        part posixExtent : PosixExtentConstants;
        part posixPath : PosixPathConstants;
        part bootGpt : BootGptConstants;
        part bootUefi : BootUefiConstants;
        part bootHandoff : BootHandoffConstants;
        part accessBadge : AccessBadgeConstants;
        part accessDac : AccessDacConstants;
        part accessLock : AccessLockConstants;
        part accessQuota : AccessQuotaConstants;
        part casIndex : CasIndexConstants;
        part tensorAlign : TensorAlignConstants;
        part tensorPin : TensorPinConstants;
        part tensorWindow : TensorWindowConstants;
        part workspaceSubvol : WorkspaceSubvolConstants;
        part workspaceSnapshot : WorkspaceSnapshotConstants;
        part workspaceDiff : WorkspaceDiffConstants;
        part workspaceSandbox : WorkspaceSandboxConstants;
        part workspaceCommit : WorkspaceCommitConstants;
        part workspaceStream : WorkspaceStreamConstants;
        part metaProvenanceWire : MetaProvenanceWireConstants;
        part metaProvenanceLedger : MetaProvenanceLedgerConstants;
        part metaAttr : MetaAttrConstants;
        part metaVectorQuant : MetaVectorQuantConstants;
        part metaVectorIndex : MetaVectorIndexConstants;
        part ipcFrame : IpcFrameConstants;
        part ipcDispatcher : IpcDispatcherConstants;
        part cliDiag : CliDiagConstants;
        part cliFormat : CliFormatConstants;
        part cliConformance : CliConformanceConstants;
    }

    part ironDukeAbi : IronDukeAbiBundle;
}
