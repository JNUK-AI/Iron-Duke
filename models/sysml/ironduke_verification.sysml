package IronDukeVerification {
    doc /* Formal verification traces linking all twelve Iron Duke subsystems and normative requirements. */
    private import VanguardNormative::*;

    verification def VerifyAtomicDiskSubstrate {
        doc /* Parent trace covering geometry, sector transport, superblock ring, commits, and recovery. */
        @VerificationTrace {
            requirementId = "REQ-ID-001";
            subsystem = "Disk";
            status = "verified";
            targetPhase = "Phase 1";
            component = "include/ironduke/disk/DiskGeometry.hpp, include/ironduke/disk/BlockDeviceContract.hpp, include/ironduke/disk/SectorTransport.hpp, include/ironduke/disk/SuperblockWire.hpp, include/ironduke/disk/SuperblockRing.hpp, include/ironduke/disk/CheckpointCommitter.hpp, include/ironduke/disk/MountRecovery.hpp, include/ironduke/disk/CheckedArithmetic.hpp";
            tlaModel = "verification/tla/SuperblockCheckpoint.tla";
            runtimeTest = "tests/host/TestPhase001Disk.cpp";
            testCategories = "unit, integration, system, fuzz, security, resilience, coverage";
            testTargets = "unit_disk, integration_disk_checkpoint, system_disk_powerloss, fuzz_sanitisers, security_static, security_disk_bounds, resilience_disk_faults, coverage_gcov";
        }
    }

    verification def VerifyDiskGeometryValidation {
        doc /* Verifies little-endian 4096 B block addressing bounds from 1 MB to 256 TB. */
        @VerificationTrace {
            requirementId = "REQ-ID-001-01";
            parentRequirementId = "REQ-ID-001";
            subsystem = "Disk";
            status = "verified";
            targetPhase = "Phase 1";
            component = "include/ironduke/disk/DiskGeometry.hpp";
            smtProof = "verification/smt/REQ-ID-001-01.py";
            bmcProof = "verification/bmc/DiskSubstrateBmc.cpp";
            runtimeTest = "tests/host/TestPhase001Disk.cpp";
            testCategories = "unit, fuzz, coverage";
            testTargets = "unit_disk, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyBlockDeviceGeometryContract {
        doc /* Verifies fail-closed rejection of non-512 B sectors and sub-1 MB devices. */
        @VerificationTrace {
            requirementId = "REQ-ID-001-02";
            parentRequirementId = "REQ-ID-001";
            subsystem = "Disk";
            status = "verified";
            targetPhase = "Phase 1";
            component = "include/ironduke/disk/BlockDeviceContract.hpp";
            smtProof = "verification/smt/REQ-ID-001-02.py";
            runtimeTest = "tests/host/TestPhase001Disk.cpp";
            testCategories = "unit, resilience, security, coverage";
            testTargets = "unit_disk, resilience_disk_faults, security_static, security_disk_bounds, coverage_gcov";
        }
    }

    verification def VerifyContiguousSectorTransport {
        doc /* Verifies eight-sector 4096 B block transport within 7680 B limits and short-transfer rejection. */
        @VerificationTrace {
            requirementId = "REQ-ID-001-03";
            parentRequirementId = "REQ-ID-001";
            subsystem = "Disk";
            status = "verified";
            targetPhase = "Phase 1";
            component = "include/ironduke/disk/SectorTransport.hpp";
            bmcProof = "verification/bmc/DiskSubstrateBmc.cpp";
            runtimeTest = "tests/host/TestPhase001Disk.cpp";
            testCategories = "unit, integration, resilience, coverage";
            testTargets = "unit_disk, integration_disk_checkpoint, resilience_disk_faults, coverage_gcov";
        }
    }

    verification def VerifyFixedSuperblockWireCodec {
        doc /* Verifies fixed 4096 B superblock encoding, field bounds, and digest checks. */
        @VerificationTrace {
            requirementId = "REQ-ID-001-04";
            parentRequirementId = "REQ-ID-001";
            subsystem = "Disk";
            status = "verified";
            targetPhase = "Phase 1";
            component = "include/ironduke/disk/SuperblockWire.hpp";
            smtProof = "verification/smt/REQ-ID-001-04.py";
            bmcProof = "verification/bmc/DiskSubstrateBmc.cpp";
            runtimeTest = "tests/host/TestPhase001Disk.cpp";
            testCategories = "unit, fuzz, coverage";
            testTargets = "unit_disk, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyDualZoneSuperblockRing {
        doc /* Verifies reserved boot pad blocks 0 to 15 and rotating four-slot ring layout. */
        @VerificationTrace {
            requirementId = "REQ-ID-001-05";
            parentRequirementId = "REQ-ID-001";
            subsystem = "Disk";
            status = "verified";
            targetPhase = "Phase 1";
            component = "include/ironduke/disk/SuperblockRing.hpp";
            smtProof = "verification/smt/REQ-ID-001-05.py";
            tlaModel = "verification/tla/SuperblockCheckpoint.tla";
            runtimeTest = "tests/host/TestPhase001Disk.cpp";
            testCategories = "unit, resilience, coverage";
            testTargets = "unit_disk, resilience_disk_faults, coverage_gcov";
        }
    }

    verification def VerifyTwoBarrierCheckpointCommit {
        doc /* Verifies shadow writes, first flush barrier, rotating slot write, and second flush barrier. */
        @VerificationTrace {
            requirementId = "REQ-ID-001-06";
            parentRequirementId = "REQ-ID-001";
            subsystem = "Disk";
            status = "verified";
            targetPhase = "Phase 1";
            component = "include/ironduke/disk/CheckpointCommitter.hpp";
            tlaModel = "verification/tla/SuperblockCheckpoint.tla";
            runtimeTest = "tests/host/TestPhase001Disk.cpp";
            testCategories = "unit, integration, resilience, coverage";
            testTargets = "unit_disk, integration_disk_checkpoint, resilience_disk_faults, coverage_gcov";
        }
    }

    verification def VerifyHighestGenerationMountRecovery {
        doc /* Verifies selection of highest valid generation slot and fail-closed empty recovery. */
        @VerificationTrace {
            requirementId = "REQ-ID-001-07";
            parentRequirementId = "REQ-ID-001";
            subsystem = "Disk";
            status = "verified";
            targetPhase = "Phase 1";
            component = "include/ironduke/disk/MountRecovery.hpp";
            smtProof = "verification/smt/REQ-ID-001-07.py";
            tlaModel = "verification/tla/SuperblockCheckpoint.tla";
            runtimeTest = "tests/host/TestPhase001Disk.cpp";
            testCategories = "unit, resilience, system, coverage";
            testTargets = "unit_disk, resilience_disk_faults, system_disk_powerloss, coverage_gcov";
        }
    }

    verification def VerifyCheckedUnsignedArithmetic {
        doc /* Verifies overflow-free unsigned addition, multiplication, range, alignment, ceiling division, and inclusive span helpers. */
        @VerificationTrace {
            requirementId = "REQ-ID-001-08";
            parentRequirementId = "REQ-ID-001";
            subsystem = "Disk";
            status = "verified";
            targetPhase = "Phase 1";
            component = "include/ironduke/disk/CheckedArithmetic.hpp";
            smtProof = "verification/smt/REQ-ID-001-08.py";
            bmcProof = "verification/bmc/DiskSubstrateBmc.cpp";
            runtimeTest = "tests/host/TestStreamResourceAccounting.cpp";
            testCategories = "unit, fuzz, coverage";
            testTargets = "unit_stream_resources, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyCryptographicSecurityAndSelfHealing {
        doc /* Parent trace covering BLAKE3, Merkle verification, AEAD, key erasure, zeroing, parity, and scrubbing. */
        @VerificationTrace {
            requirementId = "REQ-ID-002";
            subsystem = "Security";
            status = "verified";
            targetPhase = "Phase 2";
            component = "include/ironduke/security/Blake3Hasher.hpp, include/ironduke/security/MerkleVerifier.hpp, include/ironduke/security/ChaChaPolyAead.hpp, include/ironduke/security/SubvolumeKeyStore.hpp, include/ironduke/security/VolatileZeroiser.hpp, include/ironduke/security/ReedSolomonParity.hpp, include/ironduke/security/OnlineScrubber.hpp";
            tlaModel = "verification/tla/KeyErasureAndScrub.tla";
            runtimeTest = "tests/host/TestPhase002Security.cpp";
            testCategories = "unit, integration, system, fuzz, performance, security, resilience, coverage";
            testTargets = "unit_security, integration_security_scrub, system_online_scrub, fuzz_sanitisers, perf_blake3_rs, security_static, security_crypto_tamper, resilience_rs_scrub, coverage_gcov";
        }
    }

    verification def VerifyBlake3CryptographicHasher {
        doc /* Verifies constant-time 256-bit BLAKE3 digests, keyed hashing, and domain-separated key derivation. */
        @VerificationTrace {
            requirementId = "REQ-ID-002-01";
            parentRequirementId = "REQ-ID-002";
            subsystem = "Security";
            status = "verified";
            targetPhase = "Phase 2";
            component = "include/ironduke/security/Blake3Hasher.hpp";
            bmcProof = "verification/bmc/SecurityCryptoBmc.cpp";
            runtimeTest = "tests/host/TestPhase002Security.cpp";
            testCategories = "unit, fuzz, security, performance, coverage";
            testTargets = "unit_security, fuzz_sanitisers, security_static, security_crypto_tamper, perf_blake3_rs, coverage_gcov";
        }
    }

    verification def VerifyParentMerkleBlockVerifier {
        doc /* Verifies parent-stored 256-bit BLAKE3 digests and exact block identity before returning data. */
        @VerificationTrace {
            requirementId = "REQ-ID-002-02";
            parentRequirementId = "REQ-ID-002";
            subsystem = "Security";
            status = "verified";
            targetPhase = "Phase 2";
            component = "include/ironduke/security/MerkleVerifier.hpp";
            smtProof = "verification/smt/REQ-ID-002-02.py";
            bmcProof = "verification/bmc/SecurityCryptoBmc.cpp";
            runtimeTest = "tests/host/TestPhase002Security.cpp";
            testCategories = "unit, security, resilience, coverage";
            testTargets = "unit_security, security_static, security_crypto_tamper, resilience_rs_scrub, coverage_gcov";
        }
    }

    verification def VerifyChaChaPolyBlockAead {
        doc /* Verifies ChaCha20-Poly1305 sealing, unique nonces, and fail-closed 128-bit tag rejection. */
        @VerificationTrace {
            requirementId = "REQ-ID-002-03";
            parentRequirementId = "REQ-ID-002";
            subsystem = "Security";
            status = "verified";
            targetPhase = "Phase 2";
            component = "include/ironduke/security/ChaChaPolyAead.hpp";
            smtProof = "verification/smt/REQ-ID-002-03.py";
            bmcProof = "verification/bmc/SecurityCryptoBmc.cpp";
            runtimeTest = "tests/host/TestPhase002Security.cpp";
            testCategories = "unit, security, fuzz, coverage";
            testTargets = "unit_security, security_static, security_crypto_tamper, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifySubvolumeKeyWrapAndShred {
        doc /* Verifies wrapped 256-bit subvolume key slots and irreversible cryptographic erasure on shred. */
        @VerificationTrace {
            requirementId = "REQ-ID-002-04";
            parentRequirementId = "REQ-ID-002";
            subsystem = "Security";
            status = "verified";
            targetPhase = "Phase 2";
            component = "include/ironduke/security/SubvolumeKeyStore.hpp";
            smtProof = "verification/smt/REQ-ID-002-04.py";
            tlaModel = "verification/tla/KeyErasureAndScrub.tla";
            runtimeTest = "tests/host/TestPhase002Security.cpp";
            testCategories = "unit, security, integration, coverage";
            testTargets = "unit_security, security_static, security_crypto_tamper, integration_security_scrub, coverage_gcov";
        }
    }

    verification def VerifyVolatileMemoryZeroiser {
        doc /* Verifies volatile zero overwriting for secret keys and plaintext scratch buffers. */
        @VerificationTrace {
            requirementId = "REQ-ID-002-05";
            parentRequirementId = "REQ-ID-002";
            subsystem = "Security";
            status = "verified";
            targetPhase = "Phase 2";
            component = "include/ironduke/security/VolatileZeroiser.hpp";
            bmcProof = "verification/bmc/SecurityCryptoBmc.cpp";
            runtimeTest = "tests/host/TestPhase002Security.cpp";
            testCategories = "unit, security, coverage";
            testTargets = "unit_security, security_static, security_crypto_tamper, coverage_gcov";
        }
    }

    verification def VerifyReedSolomonStripeCodec {
        doc /* Verifies Cauchy GF(256) encoding and reconstruction across one to three parity shards. */
        @VerificationTrace {
            requirementId = "REQ-ID-002-06";
            parentRequirementId = "REQ-ID-002";
            subsystem = "Security";
            status = "verified";
            targetPhase = "Phase 2";
            component = "include/ironduke/security/ReedSolomonParity.hpp";
            smtProof = "verification/smt/REQ-ID-002-06.py";
            bmcProof = "verification/bmc/SecurityCryptoBmc.cpp";
            runtimeTest = "tests/host/TestPhase002Security.cpp";
            testCategories = "unit, resilience, fuzz, performance, coverage";
            testTargets = "unit_security, resilience_rs_scrub, fuzz_sanitisers, perf_blake3_rs, coverage_gcov";
        }
    }

    verification def VerifyBoundedOnlineScrubber {
        doc /* Verifies bounded online scrub batches, safe stripe healing, and fail-closed failure isolation. */
        @VerificationTrace {
            requirementId = "REQ-ID-002-07";
            parentRequirementId = "REQ-ID-002";
            subsystem = "Security";
            status = "verified";
            targetPhase = "Phase 2";
            component = "include/ironduke/security/OnlineScrubber.hpp";
            tlaModel = "verification/tla/KeyErasureAndScrub.tla";
            runtimeTest = "tests/host/TestPhase002Security.cpp";
            testCategories = "unit, resilience, integration, system, coverage";
            testTargets = "unit_security, resilience_rs_scrub, integration_security_scrub, system_online_scrub, coverage_gcov";
        }
    }

    verification def VerifyScrubberProtectedMetadataGuard {
        doc /* Verifies online scrubber rejection of physical block addresses inside boot pad and superblock ring regions. */
        @VerificationTrace {
            requirementId = "REQ-ID-002-08";
            parentRequirementId = "REQ-ID-002";
            subsystem = "Security";
            status = "verified";
            targetPhase = "Phase 2";
            component = "include/ironduke/security/OnlineScrubber.hpp";
            smtProof = "verification/smt/REQ-ID-002-08.py";
            runtimeTest = "tests/host/TestPhase002Security.cpp";
            testCategories = "unit, security, resilience, coverage";
            testTargets = "unit_security, security_crypto_tamper, resilience_rs_scrub, coverage_gcov";
        }
    }

    verification def VerifyMultiDevicePoolsAndSelfHealingRaid {
        doc /* Parent trace covering VDEV pools, split profiles, mirror routing, RAID-Z3 parity, degraded quorum, and live resilvering. */
        @VerificationTrace {
            requirementId = "REQ-ID-012";
            subsystem = "Raid";
            status = "verified";
            targetPhase = "Phase 3";
            component = "include/ironduke/raid/VdevPoolTopology.hpp, include/ironduke/raid/RaidProfilePolicy.hpp, include/ironduke/raid/MirrorStripeRouter.hpp, include/ironduke/raid/RaidZParityEngine.hpp, include/ironduke/raid/DegradedPoolController.hpp, include/ironduke/raid/LiveResilverEngine.hpp";
            tlaModel = "verification/tla/RaidPoolResilver.tla";
            runtimeTest = "tests/host/TestPhase003Raid.cpp";
            testCategories = "unit, integration, system, fuzz, performance, resilience, coverage";
            testTargets = "unit_raid, integration_raid_pool, system_raid_degraded, fuzz_sanitisers, perf_raid_resilver, resilience_raid_faults, coverage_gcov";
        }
    }

    verification def VerifyOrderIndependentVdevPoolTopology {
        doc /* Verifies order-independent assembly of up to 16 drives using verified VDEV UUID labels. */
        @VerificationTrace {
            requirementId = "REQ-ID-012-01";
            parentRequirementId = "REQ-ID-012";
            subsystem = "Raid";
            status = "verified";
            targetPhase = "Phase 3";
            component = "include/ironduke/raid/VdevPoolTopology.hpp";
            smtProof = "verification/smt/REQ-ID-012-01.py";
            tlaModel = "verification/tla/RaidPoolResilver.tla";
            runtimeTest = "tests/host/TestPhase003Raid.cpp";
            testCategories = "unit, integration, resilience, fuzz, coverage";
            testTargets = "unit_raid, integration_raid_pool, resilience_raid_faults, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifySplitMetadataDataProfilePolicy {
        doc /* Verifies decoupled metadata and data redundancy policy across all eight RAID profiles. */
        @VerificationTrace {
            requirementId = "REQ-ID-012-02";
            parentRequirementId = "REQ-ID-012";
            subsystem = "Raid";
            status = "verified";
            targetPhase = "Phase 3";
            component = "include/ironduke/raid/RaidProfilePolicy.hpp";
            smtProof = "verification/smt/REQ-ID-012-02.py";
            bmcProof = "verification/bmc/RaidParityBmc.cpp";
            runtimeTest = "tests/host/TestPhase003Raid.cpp";
            testCategories = "unit, integration, coverage";
            testTargets = "unit_raid, integration_raid_pool, coverage_gcov";
        }
    }

    verification def VerifySelfHealingMirrorStripeRouter {
        doc /* Verifies extent routing and BLAKE3 peer healing across Single, JBOD, RAID-0, RAID-1, and RAID-10. */
        @VerificationTrace {
            requirementId = "REQ-ID-012-03";
            parentRequirementId = "REQ-ID-012";
            subsystem = "Raid";
            status = "verified";
            targetPhase = "Phase 3";
            component = "include/ironduke/raid/MirrorStripeRouter.hpp";
            smtProof = "verification/smt/REQ-ID-012-03.py";
            bmcProof = "verification/bmc/RaidParityBmc.cpp";
            runtimeTest = "tests/host/TestPhase003Raid.cpp";
            testCategories = "unit, resilience, performance, coverage";
            testTargets = "unit_raid, resilience_raid_faults, perf_raid_resilver, coverage_gcov";
        }
    }

    verification def VerifyFullStripeRaidZParityEngine {
        doc /* Verifies full-stripe copy-on-write RAID-Z1, RAID-Z2, and RAID-Z3 writes and shard recovery. */
        @VerificationTrace {
            requirementId = "REQ-ID-012-04";
            parentRequirementId = "REQ-ID-012";
            subsystem = "Raid";
            status = "verified";
            targetPhase = "Phase 3";
            component = "include/ironduke/raid/RaidZParityEngine.hpp";
            smtProof = "verification/smt/REQ-ID-012-04.py";
            bmcProof = "verification/bmc/RaidParityBmc.cpp";
            runtimeTest = "tests/host/TestPhase003Raid.cpp";
            testCategories = "unit, resilience, fuzz, performance, coverage";
            testTargets = "unit_raid, resilience_raid_faults, fuzz_sanitisers, perf_raid_resilver, coverage_gcov";
        }
    }

    verification def VerifyDegradedQuorumPoolController {
        doc /* Verifies degraded pool quorum for online I/O and UEFI boot with fail-closed limits. */
        @VerificationTrace {
            requirementId = "REQ-ID-012-05";
            parentRequirementId = "REQ-ID-012";
            subsystem = "Raid";
            status = "verified";
            targetPhase = "Phase 3";
            component = "include/ironduke/raid/DegradedPoolController.hpp";
            smtProof = "verification/smt/REQ-ID-012-05.py";
            tlaModel = "verification/tla/RaidPoolResilver.tla";
            runtimeTest = "tests/host/TestPhase003Raid.cpp";
            testCategories = "unit, resilience, system, coverage";
            testTargets = "unit_raid, resilience_raid_faults, system_raid_degraded, coverage_gcov";
        }
    }

    verification def VerifyMerkleGuidedLiveResilverEngine {
        doc /* Verifies bounded live resilvering that rebuilds allocated extents while skipping free stripes. */
        @VerificationTrace {
            requirementId = "REQ-ID-012-06";
            parentRequirementId = "REQ-ID-012";
            subsystem = "Raid";
            status = "verified";
            targetPhase = "Phase 3";
            component = "include/ironduke/raid/LiveResilverEngine.hpp";
            tlaModel = "verification/tla/RaidPoolResilver.tla";
            runtimeTest = "tests/host/TestPhase003Raid.cpp";
            testCategories = "unit, resilience, integration, system, performance, coverage";
            testTargets = "unit_raid, resilience_raid_faults, integration_raid_pool, system_raid_degraded, perf_raid_resilver, coverage_gcov";
        }
    }

    verification def VerifyCopyOnWriteStorageEngine {
        doc /* Parent trace covering B+tree wire nodes, shadow trees, extents, batches, cache, and subvolume roots. */
        @VerificationTrace {
            requirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/BTreeNodeWire.hpp, include/ironduke/cow/ShadowBTree.hpp, include/ironduke/cow/ExtentAllocator.hpp, include/ironduke/cow/TransactionBatch.hpp, include/ironduke/cow/ArcBlockCache.hpp, include/ironduke/cow/SubvolumeRootTree.hpp";
            tlaModel = "verification/tla/CowQuarantineBatch.tla";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, integration, fuzz, performance, resilience, coverage";
            testTargets = "unit_cow, integration_cow_enospc, fuzz_sanitisers, perf_cow_arc, resilience_cow_quarantine, coverage_gcov";
        }
    }

    verification def VerifyFixedBTreeNodeWireCodec {
        doc /* Verifies fixed 4096 B B+tree node encoding, sorted keys, and embedded BLAKE3 digests. */
        @VerificationTrace {
            requirementId = "REQ-ID-003-01";
            parentRequirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/BTreeNodeWire.hpp";
            smtProof = "verification/smt/REQ-ID-003-01.py";
            bmcProof = "verification/bmc/CowEngineBmc.cpp";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, fuzz, coverage";
            testTargets = "unit_cow, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyBoundedDepthShadowBTree {
        doc /* Verifies bounded depth-8 shadow B+tree lookups, splits, removals, and immutable commits. */
        @VerificationTrace {
            requirementId = "REQ-ID-003-02";
            parentRequirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/ShadowBTree.hpp";
            smtProof = "verification/smt/REQ-ID-003-02.py";
            bmcProof = "verification/bmc/CowEngineBmc.cpp";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, integration, performance, coverage";
            testTargets = "unit_cow, integration_cow_enospc, perf_cow_arc, coverage_gcov";
        }
    }

    verification def VerifyQuarantinedExtentAllocator {
        doc /* Verifies free ranges, checked reference counts, and checkpoint generation quarantine. */
        @VerificationTrace {
            requirementId = "REQ-ID-003-03";
            parentRequirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/ExtentAllocator.hpp";
            smtProof = "verification/smt/REQ-ID-003-03.py";
            tlaModel = "verification/tla/CowQuarantineBatch.tla";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, resilience, performance, coverage";
            testTargets = "unit_cow, resilience_cow_quarantine, perf_cow_arc, coverage_gcov";
        }
    }

    verification def VerifyRollbackSafeTransactionBatch {
        doc /* Verifies atomic transaction batching and zero-leak rollback on space exhaustion. */
        @VerificationTrace {
            requirementId = "REQ-ID-003-04";
            parentRequirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/TransactionBatch.hpp";
            smtProof = "verification/smt/REQ-ID-003-04.py";
            tlaModel = "verification/tla/CowQuarantineBatch.tla";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, resilience, integration, coverage";
            testTargets = "unit_cow, resilience_cow_quarantine, integration_cow_enospc, coverage_gcov";
        }
    }

    verification def VerifyPinnedArcBlockCache {
        doc /* Verifies the 4 MB ARC block cache ceiling and dirty shadow block pinning. */
        @VerificationTrace {
            requirementId = "REQ-ID-003-05";
            parentRequirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/ArcBlockCache.hpp";
            smtProof = "verification/smt/REQ-ID-003-05.py";
            bmcProof = "verification/bmc/CowEngineBmc.cpp";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, performance, resilience, coverage";
            testTargets = "unit_cow, perf_cow_arc, resilience_cow_quarantine, coverage_gcov";
        }
    }

    verification def VerifySubvolumeRootDirectoryTree {
        doc /* Verifies mapping 64-bit subvolume identifiers to independent root pointers, generations, and read-only flags. */
        @VerificationTrace {
            requirementId = "REQ-ID-003-06";
            parentRequirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/SubvolumeRootTree.hpp";
            smtProof = "verification/smt/REQ-ID-003-06.py";
            bmcProof = "verification/bmc/CowEngineBmc.cpp";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, integration, coverage";
            testTargets = "unit_cow, integration_cow_enospc, coverage_gcov";
        }
    }

    verification def VerifyUncommittedExtentRollback {
        doc /* Verifies encapsulated rollback reclamation of uncommitted single-reference extents without leaking table entries. */
        @VerificationTrace {
            requirementId = "REQ-ID-003-07";
            parentRequirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/ExtentAllocator.hpp";
            smtProof = "verification/smt/REQ-ID-003-07.py";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, resilience, coverage";
            testTargets = "unit_cow, resilience_cow_quarantine, coverage_gcov";
        }
    }

    verification def VerifyShadowBTreeAbortAndRollbackCleanup {
        doc /* Verifies reclamation of aborted shadow RAM slots and uncommitted shadow blocks on mutation failure or batch abort. */
        @VerificationTrace {
            requirementId = "REQ-ID-003-08";
            parentRequirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/ShadowBTree.hpp";
            smtProof = "verification/smt/REQ-ID-003-08.py";
            bmcProof = "verification/bmc/CowEngineBmc.cpp";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, resilience, coverage";
            testTargets = "unit_cow, resilience_cow_quarantine, coverage_gcov";
        }
    }

    verification def VerifyUncommittedArcDirtyEviction {
        doc /* Verifies eviction of uncommitted dirty shadow blocks from the ARC cache when a batch aborts. */
        @VerificationTrace {
            requirementId = "REQ-ID-003-09";
            parentRequirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/ArcBlockCache.hpp";
            smtProof = "verification/smt/REQ-ID-003-09.py";
            bmcProof = "verification/bmc/CowEngineBmc.cpp";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, resilience, coverage";
            testTargets = "unit_cow, resilience_cow_quarantine, coverage_gcov";
        }
    }

    verification def VerifyShadowSnapshotRootRemoval {
        doc /* Verifies removal of deleted snapshot roots from shadow B+tree-backed subvolume root storage. */
        @VerificationTrace {
            requirementId = "REQ-ID-003-10";
            parentRequirementId = "REQ-ID-003";
            subsystem = "Cow";
            status = "verified";
            targetPhase = "Phase 4";
            component = "include/ironduke/cow/SubvolumeRootTree.hpp";
            smtProof = "verification/smt/REQ-ID-003-10.py";
            bmcProof = "verification/bmc/CowEngineBmc.cpp";
            runtimeTest = "tests/host/TestPhase004Cow.cpp";
            testCategories = "unit, integration, coverage";
            testTargets = "unit_cow, integration_cow_enospc, coverage_gcov";
        }
    }

    verification def VerifyPosixNamespaceAndFiles {
        doc /* Parent trace covering POSIX inodes, directories, sparse files, path resolution, mutations, portals, and reflinks. */
        @VerificationTrace {
            requirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/InodeRecord.hpp, include/ironduke/posix/DirectoryBTree.hpp, include/ironduke/posix/FileExtentMap.hpp, include/ironduke/posix/FileStreamIo.hpp, include/ironduke/posix/PathResolver.hpp, include/ironduke/posix/NamespaceMutations.hpp, include/ironduke/posix/SubvolumePortal.hpp, include/ironduke/posix/ReflinkCloner.hpp";
            tlaModel = "verification/tla/PosixRenameAndOrphan.tla";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, integration, system, fuzz, performance, security, resilience, coverage";
            testTargets = "unit_posix, integration_posix_reflink, system_posix_unlinked, fuzz_sanitisers, perf_posix_reflink, security_static, security_posix_chroot, resilience_posix_rename, coverage_gcov";
        }
    }

    verification def VerifyPosixInodeRecordCodec {
        doc /* Verifies fixed 416 B POSIX inode wire encoding, mode masks, and nanosecond timestamps. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-01";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/InodeRecord.hpp";
            smtProof = "verification/smt/REQ-ID-004-01.py";
            bmcProof = "verification/bmc/PosixNamespaceBmc.cpp";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, fuzz, coverage";
            testTargets = "unit_posix, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyHashIndexedDirectoryBTree {
        doc /* Verifies 255 B directory names, BLAKE3 prefix indexing, collision safety, and slash or null rejection. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-02";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/DirectoryBTree.hpp";
            smtProof = "verification/smt/REQ-ID-004-02.py";
            bmcProof = "verification/bmc/PosixNamespaceBmc.cpp";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, fuzz, performance, coverage";
            testTargets = "unit_posix, fuzz_sanitisers, perf_posix_reflink, coverage_gcov";
        }
    }

    verification def VerifyDirectoryShadowMirrorConsistency {
        doc /* Verifies mirrored raw filename slot cleanup when a shadow-backed directory entry is removed. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-10";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/DirectoryBTree.hpp";
            smtProof = "verification/smt/REQ-ID-004-10.py";
            bmcProof = "verification/bmc/PosixNamespaceBmc.cpp";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, fuzz, coverage";
            testTargets = "unit_posix, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyInlineAndSparseFileExtentMap {
        doc /* Verifies inline storage up to 256 B and zero-filled reads across unallocated sparse holes. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-03";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/FileExtentMap.hpp";
            smtProof = "verification/smt/REQ-ID-004-03.py";
            bmcProof = "verification/bmc/PosixNamespaceBmc.cpp";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, integration, fuzz, coverage";
            testTargets = "unit_posix, integration_posix_reflink, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyAtomicCowFileStreamIo {
        doc /* Verifies positional reads, CoW writes, appends, truncations, rollback atomicity, error translation, and stack budgets. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-04";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/FileStreamIo.hpp";
            smtProof = "verification/smt/REQ-ID-004-04.py";
            tlaModel = "verification/tla/StreamTransaction.tla";
            bmcProof = "verification/bmc/StreamRollbackBmc.cpp";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, integration, system, fuzz, performance, resilience, coverage";
            testTargets = "unit_posix, integration_posix_reflink, system_posix_unlinked, unit_stream_error_translation, unit_stream_inline_promotion, resilience_stream_rollback, resilience_stream_mutation, perf_stream_stack_budget, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyChrootBoundedPathResolver {
        doc /* Verifies chroot path normalisation and symlink expansion capped at 40 hops returning ELOOP. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-05";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/PathResolver.hpp";
            smtProof = "verification/smt/REQ-ID-004-05.py";
            bmcProof = "verification/bmc/PosixNamespaceBmc.cpp";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, security, fuzz, coverage";
            testTargets = "unit_posix, security_static, security_posix_chroot, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyAtomicAcyclicNamespaceMutations {
        doc /* Verifies cycle-free renames and deferred reclamation of zero-link inodes after descriptor closure. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-06";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/NamespaceMutations.hpp";
            smtProof = "verification/smt/REQ-ID-004-06.py";
            tlaModel = "verification/tla/PosixRenameAndOrphan.tla";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, integration, resilience, system, coverage";
            testTargets = "unit_posix, integration_posix_reflink, resilience_posix_rename, system_posix_unlinked, coverage_gcov";
        }
    }

    verification def VerifyNestedSubvolumePortalResolver {
        doc /* Verifies nested subvolume traversal, distinct device IDs, and cross-subvolume EXDEV rejection. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-07";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/SubvolumePortal.hpp";
            smtProof = "verification/smt/REQ-ID-004-07.py";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, integration, security, coverage";
            testTargets = "unit_posix, integration_posix_reflink, security_static, security_posix_chroot, coverage_gcov";
        }
    }

    verification def VerifyZeroCopyReflinkCloner {
        doc /* Verifies zero-copy file reflink cloning within or across subvolumes via shared reference counts. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-08";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/ReflinkCloner.hpp";
            smtProof = "verification/smt/REQ-ID-004-08.py";
            bmcProof = "verification/bmc/PosixNamespaceBmc.cpp";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, integration, performance, coverage";
            testTargets = "unit_posix, integration_posix_reflink, perf_posix_reflink, coverage_gcov";
        }
    }

    verification def VerifyStreamTransactionAndErrorTranslation {
        doc /* Verifies exhaustive allocator status translation, staged inline promotion, and centralised pool rollback helpers. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-09";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/FileStreamIo.hpp";
            smtProof = "verification/smt/REQ-ID-004-09.py";
            tlaModel = "verification/tla/StreamTransaction.tla";
            bmcProof = "verification/bmc/StreamRollbackBmc.cpp";
            runtimeTest = "tests/host/TestStreamErrorTranslation.cpp";
            testCategories = "unit, resilience, coverage";
            testTargets = "unit_stream_error_translation, unit_stream_inline_promotion, resilience_stream_rollback, coverage_gcov";
        }
    }

    verification def VerifyPortalParentSubvolumeRestoration {
        doc /* Verifies portal subvolume stack restoration across parent directory steps and portal cycle rejection. */
        @VerificationTrace {
            requirementId = "REQ-ID-004-11";
            parentRequirementId = "REQ-ID-004";
            subsystem = "Posix";
            status = "verified";
            targetPhase = "Phase 5";
            component = "include/ironduke/posix/PathResolver.hpp";
            smtProof = "verification/smt/REQ-ID-004-11.py";
            bmcProof = "verification/bmc/PosixNamespaceBmc.cpp";
            runtimeTest = "tests/host/TestPhase005Posix.cpp";
            testCategories = "unit, security, coverage";
            testTargets = "unit_posix, security_posix_chroot, coverage_gcov";
        }
    }

    verification def VerifyBootablePartitionAndUefiLoader {
        doc /* Parent trace covering GPT discovery, read-only UEFI translation, Boot Environment fallback, verified load, and handoff. */
        @VerificationTrace {
            requirementId = "REQ-ID-011";
            subsystem = "Boot";
            status = "verified";
            targetPhase = "Phase 6";
            component = "include/ironduke/boot/GptPartitionLocator.hpp, include/ironduke/boot/UefiBlockAdapter.hpp, include/ironduke/boot/BootEnvironmentSelector.hpp, include/ironduke/boot/VerifiedBootLoader.hpp, include/ironduke/boot/RootfsHandoffWire.hpp";
            tlaModel = "verification/tla/BootEnvFallback.tla";
            runtimeTest = "tests/host/TestPhase006Boot.cpp";
            testCategories = "unit, integration, system, fuzz, security, resilience, coverage";
            testTargets = "unit_boot, integration_boot_raid, system_boot_fallback, fuzz_sanitisers, security_static, security_boot_tamper, resilience_boot_exhausted, coverage_gcov";
        }
    }

    verification def VerifyGptPartitionDiscoveryAndCrc32 {
        doc /* Verifies GPT header and entry array CRC32 validation before Iron Duke GUID matching. */
        @VerificationTrace {
            requirementId = "REQ-ID-011-01";
            parentRequirementId = "REQ-ID-011";
            subsystem = "Boot";
            status = "verified";
            targetPhase = "Phase 6";
            component = "include/ironduke/boot/GptPartitionLocator.hpp";
            smtProof = "verification/smt/REQ-ID-011-01.py";
            bmcProof = "verification/bmc/BootLoaderBmc.cpp";
            runtimeTest = "tests/host/TestPhase006Boot.cpp";
            testCategories = "unit, fuzz, security, coverage";
            testTargets = "unit_boot, fuzz_sanitisers, security_static, security_boot_tamper, coverage_gcov";
        }
    }

    verification def VerifyReadOnlyUefiBlockTranslator {
        doc /* Verifies read-only 512 B and 4096 B UEFI reads bounded by GPT partition spans. */
        @VerificationTrace {
            requirementId = "REQ-ID-011-02";
            parentRequirementId = "REQ-ID-011";
            subsystem = "Boot";
            status = "verified";
            targetPhase = "Phase 6";
            component = "include/ironduke/boot/UefiBlockAdapter.hpp";
            bmcProof = "verification/bmc/BootLoaderBmc.cpp";
            runtimeTest = "tests/host/TestPhase006Boot.cpp";
            testCategories = "unit, integration, resilience, security, coverage";
            testTargets = "unit_boot, integration_boot_raid, resilience_boot_exhausted, security_static, security_boot_tamper, coverage_gcov";
        }
    }

    verification def VerifyAutomaticFallbackBootSelector {
        doc /* Verifies one-shot trial, active, and fallback boot subvolume selection order. */
        @VerificationTrace {
            requirementId = "REQ-ID-011-03";
            parentRequirementId = "REQ-ID-011";
            subsystem = "Boot";
            status = "verified";
            targetPhase = "Phase 6";
            component = "include/ironduke/boot/BootEnvironmentSelector.hpp";
            smtProof = "verification/smt/REQ-ID-011-03.py";
            tlaModel = "verification/tla/BootEnvFallback.tla";
            runtimeTest = "tests/host/TestPhase006Boot.cpp";
            testCategories = "unit, resilience, system, coverage";
            testTargets = "unit_boot, resilience_boot_exhausted, system_boot_fallback, coverage_gcov";
        }
    }

    verification def VerifyMerkleVerifiedBootArtefactLoader {
        doc /* Verifies Merkle block and full-image BLAKE3 validation before marking artefacts executable. */
        @VerificationTrace {
            requirementId = "REQ-ID-011-04";
            parentRequirementId = "REQ-ID-011";
            subsystem = "Boot";
            status = "verified";
            targetPhase = "Phase 6";
            component = "include/ironduke/boot/VerifiedBootLoader.hpp";
            smtProof = "verification/smt/REQ-ID-011-04.py";
            bmcProof = "verification/bmc/BootLoaderBmc.cpp";
            runtimeTest = "tests/host/TestPhase006Boot.cpp";
            testCategories = "unit, security, resilience, system, coverage";
            testTargets = "unit_boot, security_static, security_boot_tamper, resilience_boot_exhausted, system_boot_fallback, coverage_gcov";
        }
    }

    verification def VerifyFixedBootModuleRootfsHandoff {
        doc /* Verifies fixed 4096 B BootModule encoding of GUID, subvolume ID, generation, and root digest. */
        @VerificationTrace {
            requirementId = "REQ-ID-011-05";
            parentRequirementId = "REQ-ID-011";
            subsystem = "Boot";
            status = "verified";
            targetPhase = "Phase 6";
            component = "include/ironduke/boot/RootfsHandoffWire.hpp";
            smtProof = "verification/smt/REQ-ID-011-05.py";
            bmcProof = "verification/bmc/BootLoaderBmc.cpp";
            runtimeTest = "tests/host/TestPhase006Boot.cpp";
            testCategories = "unit, fuzz, security, system, coverage";
            testTargets = "unit_boot, fuzz_sanitisers, security_static, security_boot_tamper, system_boot_fallback, coverage_gcov";
        }
    }

    verification def VerifyBootRaidZ1ShardIdentityVerification {
        doc /* Verifies boot RAID-Z1 shard Merkle checks use stripe-derived block identities and positive generations. */
        @VerificationTrace {
            requirementId = "REQ-ID-011-06";
            parentRequirementId = "REQ-ID-011";
            subsystem = "Boot";
            status = "verified";
            targetPhase = "Phase 6";
            component = "include/ironduke/boot/UefiBlockAdapter.hpp";
            smtProof = "verification/smt/REQ-ID-011-06.py";
            bmcProof = "verification/bmc/BootLoaderBmc.cpp";
            runtimeTest = "tests/host/TestPhase006Boot.cpp";
            testCategories = "unit, integration, security, coverage";
            testTargets = "unit_boot, integration_boot_raid, security_boot_tamper, coverage_gcov";
        }
    }

    verification def VerifyAccessControlLocksAndQuotas {
        doc /* Parent trace covering capability badges, POSIX DAC, dual authority gate, locks, quotas, and reservations. */
        @VerificationTrace {
            requirementId = "REQ-ID-005";
            subsystem = "Access";
            status = "verified";
            targetPhase = "Phase 7";
            component = "include/ironduke/access/CapabilityBadge.hpp, include/ironduke/access/PosixDacEvaluator.hpp, include/ironduke/access/AuthorityGate.hpp, include/ironduke/access/AdvisoryLockTable.hpp, include/ironduke/access/SubvolumeQuotaTracker.hpp, include/ironduke/access/SpaceReservationGuard.hpp";
            tlaModel = "verification/tla/AuthorityAndReservation.tla";
            runtimeTest = "tests/host/TestPhase007Access.cpp";
            testCategories = "unit, integration, fuzz, security, resilience, coverage";
            testTargets = "unit_access, integration_access_locks, fuzz_sanitisers, security_static, security_access_no_escalation, resilience_access_reservation, coverage_gcov";
        }
    }

    verification def VerifyKeyedCapabilityBadgeVerifier {
        doc /* Verifies keyed BLAKE3 badge authentication and monotonic rights attenuation on delegation. */
        @VerificationTrace {
            requirementId = "REQ-ID-005-01";
            parentRequirementId = "REQ-ID-005";
            subsystem = "Access";
            status = "verified";
            targetPhase = "Phase 7";
            component = "include/ironduke/access/CapabilityBadge.hpp";
            smtProof = "verification/smt/REQ-ID-005-01.py";
            bmcProof = "verification/bmc/AccessControlBmc.cpp";
            runtimeTest = "tests/host/TestPhase007Access.cpp";
            testCategories = "unit, security, fuzz, coverage";
            testTargets = "unit_access, security_static, security_access_no_escalation, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyPosixDiscretionaryAccessEvaluator {
        doc /* Verifies POSIX user, group, supplementary-group, sticky-bit, and special-bit clearing rules. */
        @VerificationTrace {
            requirementId = "REQ-ID-005-02";
            parentRequirementId = "REQ-ID-005";
            subsystem = "Access";
            status = "verified";
            targetPhase = "Phase 7";
            component = "include/ironduke/access/PosixDacEvaluator.hpp";
            smtProof = "verification/smt/REQ-ID-005-02.py";
            bmcProof = "verification/bmc/AccessControlBmc.cpp";
            runtimeTest = "tests/host/TestPhase007Access.cpp";
            testCategories = "unit, security, integration, coverage";
            testTargets = "unit_access, security_static, security_access_no_escalation, integration_access_locks, coverage_gcov";
        }
    }

    verification def VerifyDualIntersectionAuthorityGate {
        doc /* Verifies authorisation requires both capability badge and POSIX DAC checks to pass. */
        @VerificationTrace {
            requirementId = "REQ-ID-005-03";
            parentRequirementId = "REQ-ID-005";
            subsystem = "Access";
            status = "verified";
            targetPhase = "Phase 7";
            component = "include/ironduke/access/AuthorityGate.hpp";
            smtProof = "verification/smt/REQ-ID-005-03.py";
            tlaModel = "verification/tla/AuthorityAndReservation.tla";
            runtimeTest = "tests/host/TestPhase007Access.cpp";
            testCategories = "unit, security, resilience, coverage";
            testTargets = "unit_access, security_static, security_access_no_escalation, resilience_access_reservation, coverage_gcov";
        }
    }

    verification def VerifySubvolumeByteRangeLockTable {
        doc /* Verifies advisory byte-range lock splitting, coalescing, conflict rejection, and close cleanup. */
        @VerificationTrace {
            requirementId = "REQ-ID-005-04";
            parentRequirementId = "REQ-ID-005";
            subsystem = "Access";
            status = "verified";
            targetPhase = "Phase 7";
            component = "include/ironduke/access/AdvisoryLockTable.hpp";
            smtProof = "verification/smt/REQ-ID-005-04.py";
            bmcProof = "verification/bmc/AccessControlBmc.cpp";
            runtimeTest = "tests/host/TestPhase007Access.cpp";
            testCategories = "unit, integration, resilience, coverage";
            testTargets = "unit_access, integration_access_locks, resilience_access_reservation, coverage_gcov";
        }
    }

    verification def VerifyDualSubvolumeQuotaTracker {
        doc /* Verifies referenced byte, inode, and exclusive block quota caps returning EDQUOT. */
        @VerificationTrace {
            requirementId = "REQ-ID-005-05";
            parentRequirementId = "REQ-ID-005";
            subsystem = "Access";
            status = "verified";
            targetPhase = "Phase 7";
            component = "include/ironduke/access/SubvolumeQuotaTracker.hpp";
            smtProof = "verification/smt/REQ-ID-005-05.py";
            bmcProof = "verification/bmc/AccessControlBmc.cpp";
            runtimeTest = "tests/host/TestPhase007Access.cpp";
            testCategories = "unit, security, resilience, coverage";
            testTargets = "unit_access, security_static, security_access_no_escalation, resilience_access_reservation, coverage_gcov";
        }
    }

    verification def VerifyGuaranteedSpaceReservationGuard {
        doc /* Verifies minimum block reservations shield subvolumes from encroaching sibling writes. */
        @VerificationTrace {
            requirementId = "REQ-ID-005-06";
            parentRequirementId = "REQ-ID-005";
            subsystem = "Access";
            status = "verified";
            targetPhase = "Phase 7";
            component = "include/ironduke/access/SpaceReservationGuard.hpp";
            smtProof = "verification/smt/REQ-ID-005-06.py";
            tlaModel = "verification/tla/AuthorityAndReservation.tla";
            runtimeTest = "tests/host/TestPhase007Access.cpp";
            testCategories = "unit, resilience, security, coverage";
            testTargets = "unit_access, resilience_access_reservation, security_static, security_access_no_escalation, coverage_gcov";
        }
    }

    verification def VerifyFailClosedSubtreeConfinementOrder {
        doc /* Verifies badge authentication precedes subtree checks and ancestor walks fail closed on cycles or subvolume mismatches. */
        @VerificationTrace {
            requirementId = "REQ-ID-005-07";
            parentRequirementId = "REQ-ID-005";
            subsystem = "Access";
            status = "verified";
            targetPhase = "Phase 7";
            component = "include/ironduke/access/AuthorityGate.hpp";
            smtProof = "verification/smt/REQ-ID-005-07.py";
            tlaModel = "verification/tla/AuthorityAndReservation.tla";
            runtimeTest = "tests/host/TestPhase007Access.cpp";
            testCategories = "unit, security, coverage";
            testTargets = "unit_access, security_access_no_escalation, coverage_gcov";
        }
    }

    verification def VerifyCasDeduplicationAndZeroCopyTensors {
        doc /* Parent trace covering CAS indexing, opt-in deduplication, GGUF alignment, immutable pins, and shared windows. */
        @VerificationTrace {
            requirementId = "REQ-ID-006";
            subsystem = "Cas";
            status = "verified";
            targetPhase = "Phase 8";
            component = "include/ironduke/cas/CasDigestIndex.hpp, include/ironduke/cas/CasDeduplicator.hpp, include/ironduke/cas/TensorExtentAligner.hpp, include/ironduke/cas/ImmutableExtentPin.hpp, include/ironduke/cas/TensorSharedWindow.hpp";
            tlaModel = "verification/tla/CasPinAndDedup.tla";
            runtimeTest = "tests/host/TestPhase008Cas.cpp";
            testCategories = "unit, integration, fuzz, performance, security, resilience, coverage";
            testTargets = "unit_cas, integration_cas_tensor, fuzz_sanitisers, perf_cas_bypass, security_static, security_cas_wx_pin, resilience_cas_cow_fork, coverage_gcov";
        }
    }

    verification def VerifyCasBlake3DigestBTreeIndex {
        doc /* Verifies mapping 256-bit BLAKE3 digests to 4096 B through 64 kB extents inside a CoW B+tree. */
        @VerificationTrace {
            requirementId = "REQ-ID-006-01";
            parentRequirementId = "REQ-ID-006";
            subsystem = "Cas";
            status = "verified";
            targetPhase = "Phase 8";
            component = "include/ironduke/cas/CasDigestIndex.hpp";
            smtProof = "verification/smt/REQ-ID-006-01.py";
            bmcProof = "verification/bmc/CasTensorBmc.cpp";
            runtimeTest = "tests/host/TestPhase008Cas.cpp";
            testCategories = "unit, fuzz, performance, coverage";
            testTargets = "unit_cas, fuzz_sanitisers, perf_cas_bypass, coverage_gcov";
        }
    }

    verification def VerifyOptInCasExtentDeduplicator {
        doc /* Verifies refcounted extent sharing on opted-in writes and zero index lookups on standard writes. */
        @VerificationTrace {
            requirementId = "REQ-ID-006-02";
            parentRequirementId = "REQ-ID-006";
            subsystem = "Cas";
            status = "verified";
            targetPhase = "Phase 8";
            component = "include/ironduke/cas/CasDeduplicator.hpp";
            smtProof = "verification/smt/REQ-ID-006-02.py";
            tlaModel = "verification/tla/CasPinAndDedup.tla";
            runtimeTest = "tests/host/TestPhase008Cas.cpp";
            testCategories = "unit, integration, performance, coverage";
            testTargets = "unit_cas, integration_cas_tensor, perf_cas_bypass, coverage_gcov";
        }
    }

    verification def VerifyGgufBlockBoundaryTensorAligner {
        doc /* Verifies GGUF and model tensor placement aligned cleanly onto 4096 B block boundaries. */
        @VerificationTrace {
            requirementId = "REQ-ID-006-03";
            parentRequirementId = "REQ-ID-006";
            subsystem = "Cas";
            status = "verified";
            targetPhase = "Phase 8";
            component = "include/ironduke/cas/TensorExtentAligner.hpp";
            smtProof = "verification/smt/REQ-ID-006-03.py";
            bmcProof = "verification/bmc/CasTensorBmc.cpp";
            runtimeTest = "tests/host/TestPhase008Cas.cpp";
            testCategories = "unit, integration, fuzz, coverage";
            testTargets = "unit_cas, integration_cas_tensor, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyImmutableTensorExtentPinTracker {
        doc /* Verifies pinned tensor extents deny in-place edits and redirect concurrent writes to shadow blocks. */
        @VerificationTrace {
            requirementId = "REQ-ID-006-04";
            parentRequirementId = "REQ-ID-006";
            subsystem = "Cas";
            status = "verified";
            targetPhase = "Phase 8";
            component = "include/ironduke/cas/ImmutableExtentPin.hpp";
            smtProof = "verification/smt/REQ-ID-006-04.py";
            tlaModel = "verification/tla/CasPinAndDedup.tla";
            runtimeTest = "tests/host/TestPhase008Cas.cpp";
            testCategories = "unit, security, resilience, coverage";
            testTargets = "unit_cas, security_static, security_cas_wx_pin, resilience_cas_cow_fork, coverage_gcov";
        }
    }

    verification def VerifyReadOnlyTensorSharedWindowMapper {
        doc /* Verifies read-only non-executable shared tensor windows capped at 4194304 B within bounded quotas. */
        @VerificationTrace {
            requirementId = "REQ-ID-006-05";
            parentRequirementId = "REQ-ID-006";
            subsystem = "Cas";
            status = "verified";
            targetPhase = "Phase 8";
            component = "include/ironduke/cas/TensorSharedWindow.hpp";
            smtProof = "verification/smt/REQ-ID-006-05.py";
            bmcProof = "verification/bmc/CasTensorBmc.cpp";
            runtimeTest = "tests/host/TestPhase008Cas.cpp";
            testCategories = "unit, security, performance, integration, coverage";
            testTargets = "unit_cas, security_static, security_cas_wx_pin, perf_cas_bypass, integration_cas_tensor, coverage_gcov";
        }
    }

    verification def VerifySubvolumesSnapshotsAndAgentWorkspaces {
        doc /* Parent trace covering subvolumes, snapshots, rollback, Merkle diffs, agent branches, commits, and replication streams. */
        @VerificationTrace {
            requirementId = "REQ-ID-007";
            subsystem = "Workspace";
            status = "verified";
            targetPhase = "Phase 9";
            component = "include/ironduke/workspace/SubvolumeManager.hpp, include/ironduke/workspace/SnapshotEngine.hpp, include/ironduke/workspace/SubvolumeRollback.hpp, include/ironduke/workspace/MerkleTreeDiff.hpp, include/ironduke/workspace/AgentWorkspaceSandbox.hpp, include/ironduke/workspace/WorkspaceCommitter.hpp, include/ironduke/workspace/SnapshotSendReceive.hpp";
            tlaModel = "verification/tla/SnapshotAndWorkspaceCommit.tla";
            runtimeTest = "tests/host/TestPhase009Workspace.cpp";
            testCategories = "unit, integration, system, fuzz, performance, security, resilience, coverage";
            testTargets = "unit_workspace, integration_workspace_merge, system_workspace_send_recv, fuzz_sanitisers, perf_workspace_diff, security_static, security_workspace_sandbox, resilience_workspace_conflicts, coverage_gcov";
        }
    }

    verification def VerifySubvolumeLifecycleAndClonePromoter {
        doc /* Verifies subvolume creation, clone promotion, and bounded batch extent reclamation on deletion. */
        @VerificationTrace {
            requirementId = "REQ-ID-007-01";
            parentRequirementId = "REQ-ID-007";
            subsystem = "Workspace";
            status = "verified";
            targetPhase = "Phase 9";
            component = "include/ironduke/workspace/SubvolumeManager.hpp";
            smtProof = "verification/smt/REQ-ID-007-01.py";
            tlaModel = "verification/tla/SnapshotAndWorkspaceCommit.tla";
            runtimeTest = "tests/host/TestPhase009Workspace.cpp";
            testCategories = "unit, integration, resilience, coverage";
            testTargets = "unit_workspace, integration_workspace_merge, resilience_workspace_conflicts, coverage_gcov";
        }
    }

    verification def VerifyAtomicSnapshotAndCloneGuard {
        doc /* Verifies read-only snapshot capture, writable clones, and dependent-clone deletion blocking. */
        @VerificationTrace {
            requirementId = "REQ-ID-007-02";
            parentRequirementId = "REQ-ID-007";
            subsystem = "Workspace";
            status = "verified";
            targetPhase = "Phase 9";
            component = "include/ironduke/workspace/SnapshotEngine.hpp";
            smtProof = "verification/smt/REQ-ID-007-02.py";
            tlaModel = "verification/tla/SnapshotAndWorkspaceCommit.tla";
            runtimeTest = "tests/host/TestPhase009Workspace.cpp";
            testCategories = "unit, integration, security, resilience, coverage";
            testTargets = "unit_workspace, integration_workspace_merge, security_static, security_workspace_sandbox, resilience_workspace_conflicts, coverage_gcov";
        }
    }

    verification def VerifyAtomicAncestorSubvolumeRollback {
        doc /* Verifies atomic rollback to an ancestor snapshot root and release of unshared newer extents. */
        @VerificationTrace {
            requirementId = "REQ-ID-007-03";
            parentRequirementId = "REQ-ID-007";
            subsystem = "Workspace";
            status = "verified";
            targetPhase = "Phase 9";
            component = "include/ironduke/workspace/SubvolumeRollback.hpp";
            smtProof = "verification/smt/REQ-ID-007-03.py";
            tlaModel = "verification/tla/SnapshotAndWorkspaceCommit.tla";
            runtimeTest = "tests/host/TestPhase009Workspace.cpp";
            testCategories = "unit, resilience, system, coverage";
            testTargets = "unit_workspace, resilience_workspace_conflicts, system_workspace_send_recv, coverage_gcov";
        }
    }

    verification def VerifyMerklePrunedSubvolumeTreeDiff {
        doc /* Verifies deterministic path deltas while skipping subtrees sharing identical 256-bit BLAKE3 digests. */
        @VerificationTrace {
            requirementId = "REQ-ID-007-04";
            parentRequirementId = "REQ-ID-007";
            subsystem = "Workspace";
            status = "verified";
            targetPhase = "Phase 9";
            component = "include/ironduke/workspace/MerkleTreeDiff.hpp";
            smtProof = "verification/smt/REQ-ID-007-04.py";
            bmcProof = "verification/bmc/WorkspaceStreamBmc.cpp";
            runtimeTest = "tests/host/TestPhase009Workspace.cpp";
            testCategories = "unit, performance, integration, coverage";
            testTargets = "unit_workspace, perf_workspace_diff, integration_workspace_merge, coverage_gcov";
        }
    }

    verification def VerifyCapabilityScopedAgentWorkspaceSandbox {
        doc /* Verifies capability-scoped writable agent branches and clean discard preserving base subvolumes. */
        @VerificationTrace {
            requirementId = "REQ-ID-007-05";
            parentRequirementId = "REQ-ID-007";
            subsystem = "Workspace";
            status = "verified";
            targetPhase = "Phase 9";
            component = "include/ironduke/workspace/AgentWorkspaceSandbox.hpp";
            smtProof = "verification/smt/REQ-ID-007-05.py";
            tlaModel = "verification/tla/SnapshotAndWorkspaceCommit.tla";
            runtimeTest = "tests/host/TestPhase009Workspace.cpp";
            testCategories = "unit, security, integration, resilience, coverage";
            testTargets = "unit_workspace, security_static, security_workspace_sandbox, integration_workspace_merge, resilience_workspace_conflicts, coverage_gcov";
        }
    }

    verification def VerifyConflictCheckedWorkspaceCommitter {
        doc /* Verifies atomic commit when target paths match base digests and fail-closed conflict reporting. */
        @VerificationTrace {
            requirementId = "REQ-ID-007-06";
            parentRequirementId = "REQ-ID-007";
            subsystem = "Workspace";
            status = "verified";
            targetPhase = "Phase 9";
            component = "include/ironduke/workspace/WorkspaceCommitter.hpp";
            smtProof = "verification/smt/REQ-ID-007-06.py";
            tlaModel = "verification/tla/SnapshotAndWorkspaceCommit.tla";
            runtimeTest = "tests/host/TestPhase009Workspace.cpp";
            testCategories = "unit, integration, resilience, system, coverage";
            testTargets = "unit_workspace, integration_workspace_merge, resilience_workspace_conflicts, system_workspace_send_recv, coverage_gcov";
        }
    }

    verification def VerifyAuthenticatedSnapshotSendReceive {
        doc /* Verifies BLAKE3-authenticated full or incremental streams and atomic staged receive publication. */
        @VerificationTrace {
            requirementId = "REQ-ID-007-07";
            parentRequirementId = "REQ-ID-007";
            subsystem = "Workspace";
            status = "verified";
            targetPhase = "Phase 9";
            component = "include/ironduke/workspace/SnapshotSendReceive.hpp";
            smtProof = "verification/smt/REQ-ID-007-07.py";
            bmcProof = "verification/bmc/WorkspaceStreamBmc.cpp";
            runtimeTest = "tests/host/TestPhase009Workspace.cpp";
            testCategories = "unit, fuzz, resilience, system, coverage";
            testTargets = "unit_workspace, fuzz_sanitisers, resilience_workspace_conflicts, system_workspace_send_recv, coverage_gcov";
        }
    }

    verification def VerifyBranchEditVerificationKeyBinding {
        doc /* Verifies agent branch edit staging binds caller badges to stored branch verification keys. */
        @VerificationTrace {
            requirementId = "REQ-ID-007-08";
            parentRequirementId = "REQ-ID-007";
            subsystem = "Workspace";
            status = "verified";
            targetPhase = "Phase 9";
            component = "include/ironduke/workspace/AgentWorkspaceSandbox.hpp";
            smtProof = "verification/smt/REQ-ID-007-08.py";
            tlaModel = "verification/tla/SnapshotAndWorkspaceCommit.tla";
            runtimeTest = "tests/host/TestPhase009Workspace.cpp";
            testCategories = "unit, security, coverage";
            testTargets = "unit_workspace, security_workspace_sandbox, coverage_gcov";
        }
    }

    verification def VerifyProvenanceAttributesAndVectorIndex {
        doc /* Parent trace covering hash-chained provenance ledgers, typed attributes, namespace guards, and Q15 vector search. */
        @VerificationTrace {
            requirementId = "REQ-ID-008";
            subsystem = "Meta";
            status = "verified";
            targetPhase = "Phase 10";
            component = "include/ironduke/meta/ProvenanceRecordWire.hpp, include/ironduke/meta/ProvenanceLedger.hpp, include/ironduke/meta/TypedAttributeCodec.hpp, include/ironduke/meta/AttributeNamespaceGuard.hpp, include/ironduke/meta/VectorQuantiser.hpp, include/ironduke/meta/VectorSimilarityIndex.hpp";
            tlaModel = "verification/tla/ProvenanceChain.tla";
            runtimeTest = "tests/host/TestPhase010Meta.cpp";
            testCategories = "unit, integration, system, fuzz, performance, security, resilience, coverage";
            testTargets = "unit_meta, integration_meta_lineage, system_meta_retrieval, fuzz_sanitisers, perf_meta_topk, security_static, security_meta_acl, resilience_meta_chain, coverage_gcov";
        }
    }

    verification def VerifyProvenanceRecordWireCodec {
        doc /* Verifies 200 B provenance record encoding binding prev digest, actor badge, model, inputs, run ID, and output digest. */
        @VerificationTrace {
            requirementId = "REQ-ID-008-01";
            parentRequirementId = "REQ-ID-008";
            subsystem = "Meta";
            status = "verified";
            targetPhase = "Phase 10";
            component = "include/ironduke/meta/ProvenanceRecordWire.hpp";
            smtProof = "verification/smt/REQ-ID-008-01.py";
            bmcProof = "verification/bmc/MetaIndexBmc.cpp";
            runtimeTest = "tests/host/TestPhase010Meta.cpp";
            testCategories = "unit, fuzz, security, coverage";
            testTargets = "unit_meta, fuzz_sanitisers, security_static, security_meta_acl, coverage_gcov";
        }
    }

    verification def VerifyMonotonicProvenanceLedger {
        doc /* Verifies monotonic append-only provenance sequencing and unbroken BLAKE3 hash chain verification from genesis. */
        @VerificationTrace {
            requirementId = "REQ-ID-008-02";
            parentRequirementId = "REQ-ID-008";
            subsystem = "Meta";
            status = "verified";
            targetPhase = "Phase 10";
            component = "include/ironduke/meta/ProvenanceLedger.hpp";
            smtProof = "verification/smt/REQ-ID-008-02.py";
            tlaModel = "verification/tla/ProvenanceChain.tla";
            runtimeTest = "tests/host/TestPhase010Meta.cpp";
            testCategories = "unit, security, resilience, integration, coverage";
            testTargets = "unit_meta, security_static, security_meta_acl, resilience_meta_chain, integration_meta_lineage, coverage_gcov";
        }
    }

    verification def VerifySchemaTypedAttributeCodec {
        doc /* Verifies typed bytes, UTF-8, integer, finite float, and digest validation up to 256 B inline or 64 kB spilled. */
        @VerificationTrace {
            requirementId = "REQ-ID-008-03";
            parentRequirementId = "REQ-ID-008";
            subsystem = "Meta";
            status = "verified";
            targetPhase = "Phase 10";
            component = "include/ironduke/meta/TypedAttributeCodec.hpp";
            smtProof = "verification/smt/REQ-ID-008-03.py";
            bmcProof = "verification/bmc/MetaIndexBmc.cpp";
            runtimeTest = "tests/host/TestPhase010Meta.cpp";
            testCategories = "unit, fuzz, coverage";
            testTargets = "unit_meta, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyAttributeNamespaceGuardPolicy {
        doc /* Verifies user, AI, and security attribute prefix separation and denial of unprivileged security writes. */
        @VerificationTrace {
            requirementId = "REQ-ID-008-04";
            parentRequirementId = "REQ-ID-008";
            subsystem = "Meta";
            status = "verified";
            targetPhase = "Phase 10";
            component = "include/ironduke/meta/AttributeNamespaceGuard.hpp";
            smtProof = "verification/smt/REQ-ID-008-04.py";
            runtimeTest = "tests/host/TestPhase010Meta.cpp";
            testCategories = "unit, security, integration, coverage";
            testTargets = "unit_meta, security_static, security_meta_acl, integration_meta_lineage, coverage_gcov";
        }
    }

    verification def VerifyNormalisedQ15VectorQuantiser {
        doc /* Verifies 64 to 1536 dimension finite embedding normalisation into Q15 fixed-point vectors. */
        @VerificationTrace {
            requirementId = "REQ-ID-008-05";
            parentRequirementId = "REQ-ID-008";
            subsystem = "Meta";
            status = "verified";
            targetPhase = "Phase 10";
            component = "include/ironduke/meta/VectorQuantiser.hpp";
            smtProof = "verification/smt/REQ-ID-008-05.py";
            bmcProof = "verification/bmc/MetaIndexBmc.cpp";
            runtimeTest = "tests/host/TestPhase010Meta.cpp";
            testCategories = "unit, fuzz, coverage";
            testTargets = "unit_meta, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyCentroidVectorSimilarityIndex {
        doc /* Verifies centroid-partitioned vector storage and deterministic top-K integer dot-product ranking. */
        @VerificationTrace {
            requirementId = "REQ-ID-008-06";
            parentRequirementId = "REQ-ID-008";
            subsystem = "Meta";
            status = "verified";
            targetPhase = "Phase 10";
            component = "include/ironduke/meta/VectorSimilarityIndex.hpp";
            smtProof = "verification/smt/REQ-ID-008-06.py";
            bmcProof = "verification/bmc/MetaIndexBmc.cpp";
            runtimeTest = "tests/host/TestPhase010Meta.cpp";
            testCategories = "unit, integration, performance, system, coverage";
            testTargets = "unit_meta, integration_meta_lineage, perf_meta_topk, system_meta_retrieval, coverage_gcov";
        }
    }

    verification def VerifyRing3ServerAndIpcProtocol {
        doc /* Parent trace covering IronDukeOp bindings, 8192 B framing, blk.elf adapters, 4-worker SMP dispatch, and lifecycle recovery. */
        @VerificationTrace {
            requirementId = "REQ-ID-009";
            subsystem = "Ipc";
            status = "verified";
            targetPhase = "Phase 11";
            component = "include/ironduke/ipc/IronDukeProtocol.hpp, include/ironduke/ipc/SharedBufferCodec.hpp, include/ironduke/ipc/BlkIpcAdapter.hpp, include/ironduke/ipc/SmpServerDispatcher.hpp, include/ironduke/ipc/ServerLifecycle.hpp";
            tlaModel = "verification/tla/SmpServerLifecycle.tla";
            runtimeTest = "tests/host/TestPhase011Ipc.cpp";
            testCategories = "unit, integration, system, fuzz, performance, security, resilience, coverage";
            testTargets = "unit_ipc, integration_ipc_loopback, system_ipc_restart, fuzz_sanitisers, perf_ipc_smp4, security_static, security_ipc_creds, resilience_ipc_blk_fault, coverage_gcov";
        }
    }

    verification def VerifyIronDukeOpcodeWireProtocol {
        doc /* Verifies IronDukeOp wire opcodes stay strictly within 0x701 to 0x7FF across all server operations. */
        @VerificationTrace {
            requirementId = "REQ-ID-009-01";
            parentRequirementId = "REQ-ID-009";
            subsystem = "Ipc";
            status = "verified";
            targetPhase = "Phase 11";
            component = "include/ironduke/ipc/IronDukeProtocol.hpp";
            smtProof = "verification/smt/REQ-ID-009-01.py";
            bmcProof = "verification/bmc/IpcProtocolBmc.cpp";
            runtimeTest = "tests/host/TestPhase011Ipc.cpp";
            testCategories = "unit, integration, fuzz, coverage";
            testTargets = "unit_ipc, integration_ipc_loopback, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifySharedIpcBufferFrameCodec {
        doc /* Verifies 8192 B SharedIpcFrame encoding and decoding with 256 B paths, 7848 B payloads, and 88 B credential tails. */
        @VerificationTrace {
            requirementId = "REQ-ID-009-02";
            parentRequirementId = "REQ-ID-009";
            subsystem = "Ipc";
            status = "verified";
            targetPhase = "Phase 11";
            component = "include/ironduke/ipc/SharedBufferCodec.hpp";
            smtProof = "verification/smt/REQ-ID-009-02.py";
            bmcProof = "verification/bmc/IpcProtocolBmc.cpp";
            runtimeTest = "tests/host/TestPhase011Ipc.cpp";
            testCategories = "unit, fuzz, security, coverage";
            testTargets = "unit_ipc, fuzz_sanitisers, security_static, security_ipc_creds, coverage_gcov";
        }
    }

    verification def VerifyBlockIpcSectorAdapter {
        doc /* Verifies eight-sector 4096 B blk.elf transfers within 7680 B limits and explicit flush barrier propagation. */
        @VerificationTrace {
            requirementId = "REQ-ID-009-03";
            parentRequirementId = "REQ-ID-009";
            subsystem = "Ipc";
            status = "verified";
            targetPhase = "Phase 11";
            component = "include/ironduke/ipc/BlkIpcAdapter.hpp";
            bmcProof = "verification/bmc/IpcProtocolBmc.cpp";
            runtimeTest = "tests/host/TestPhase011Ipc.cpp";
            testCategories = "unit, integration, resilience, coverage";
            testTargets = "unit_ipc, integration_ipc_loopback, resilience_ipc_blk_fault, coverage_gcov";
        }
    }

    verification def VerifySmpLockOrderedServerDispatcher {
        doc /* Verifies 4-worker SMP dispatch with concurrent verified reads and strict monotonic lock-ordered commits. */
        @VerificationTrace {
            requirementId = "REQ-ID-009-04";
            parentRequirementId = "REQ-ID-009";
            subsystem = "Ipc";
            status = "verified";
            targetPhase = "Phase 11";
            component = "include/ironduke/ipc/SmpServerDispatcher.hpp";
            smtProof = "verification/smt/REQ-ID-009-04.py";
            tlaModel = "verification/tla/SmpServerLifecycle.tla";
            runtimeTest = "tests/host/TestPhase011Ipc.cpp";
            testCategories = "unit, integration, performance, coverage";
            testTargets = "unit_ipc, integration_ipc_loopback, perf_ipc_smp4, coverage_gcov";
        }
    }

    verification def VerifySupervisedServerLifecycle {
        doc /* Verifies final checkpoint commit on clean shutdown and highest-generation recovery after restarts. */
        @VerificationTrace {
            requirementId = "REQ-ID-009-05";
            parentRequirementId = "REQ-ID-009";
            subsystem = "Ipc";
            status = "verified";
            targetPhase = "Phase 11";
            component = "include/ironduke/ipc/ServerLifecycle.hpp";
            tlaModel = "verification/tla/SmpServerLifecycle.tla";
            runtimeTest = "tests/host/TestPhase011Ipc.cpp";
            testCategories = "unit, resilience, system, security, coverage";
            testTargets = "unit_ipc, resilience_ipc_blk_fault, system_ipc_restart, security_static, security_ipc_creds, coverage_gcov";
        }
    }

    verification def VerifyOperatorToolingAccessibilityAndConformance {
        doc /* Parent trace covering irondukectl routing, rootless formatting, accessible diagnostics, exit codes, and fault conformance. */
        @VerificationTrace {
            requirementId = "REQ-ID-010";
            subsystem = "Cli";
            status = "verified";
            targetPhase = "Phase 12";
            component = "include/ironduke/cli/CommandRouter.hpp, include/ironduke/cli/VolumeFormatter.hpp, include/ironduke/cli/AccessibleDiagnostics.hpp, include/ironduke/cli/ExitCodeClassifier.hpp, include/ironduke/cli/FaultConformanceRunner.hpp";
            bmcProof = "verification/bmc/CliRouterBmc.cpp";
            runtimeTest = "tests/host/TestPhase012Cli.cpp";
            testCategories = "unit, smoke, usability, accessibility, integration, system, performance, security, resilience, fuzz, coverage";
            testTargets = "unit_cli, smoke_cli_help_version, usability_cli_ux, accessibility_cli_monochrome, integration_cli_tar_image, system_cli_conformance, perf_cli_conformance_rss, security_static, security_cli_tamper, resilience_cli_faults, fuzz_sanitisers, coverage_gcov";
        }
    }

    verification def VerifyIronDukeCliCommandRouter {
        doc /* Verifies irondukectl subcommand parsing, help output, and MIT licence version notice. */
        @VerificationTrace {
            requirementId = "REQ-ID-010-01";
            parentRequirementId = "REQ-ID-010";
            subsystem = "Cli";
            status = "verified";
            targetPhase = "Phase 12";
            component = "include/ironduke/cli/CommandRouter.hpp";
            bmcProof = "verification/bmc/CliRouterBmc.cpp";
            runtimeTest = "tests/host/TestPhase012Cli.cpp";
            testCategories = "usability, smoke, unit, coverage";
            testTargets = "usability_cli_ux, smoke_cli_help_version, unit_cli, coverage_gcov";
        }
    }

    verification def VerifyRootlessVolumeImageFormatter {
        doc /* Verifies rootless volume formatting and TAR or directory import into bootable root subvolumes. */
        @VerificationTrace {
            requirementId = "REQ-ID-010-02";
            parentRequirementId = "REQ-ID-010";
            subsystem = "Cli";
            status = "verified";
            targetPhase = "Phase 12";
            component = "include/ironduke/cli/VolumeFormatter.hpp";
            bmcProof = "verification/bmc/CliRouterBmc.cpp";
            runtimeTest = "tests/host/TestPhase012Cli.cpp";
            testCategories = "system, integration, smoke, unit, coverage";
            testTargets = "system_cli_conformance, integration_cli_tar_image, smoke_cli_help_version, unit_cli, coverage_gcov";
        }
    }

    verification def VerifyTarArchiveHeaderValidation {
        doc /* Verifies strict TAR header parsing, octal size checks, relative path enforcement, and inline bounds. */
        @VerificationTrace {
            requirementId = "REQ-ID-010-06";
            parentRequirementId = "REQ-ID-010";
            subsystem = "Cli";
            status = "verified";
            targetPhase = "Phase 12";
            component = "include/ironduke/cli/VolumeFormatter.hpp";
            smtProof = "verification/smt/REQ-ID-010-06.py";
            runtimeTest = "tests/host/TestPhase012Cli.cpp";
            testCategories = "unit, integration, coverage";
            testTargets = "unit_cli, integration_cli_tar_image, coverage_gcov";
        }
    }

    verification def VerifyExtentBackedTarPayloadImport {
        doc /* Verifies persistence of TAR file payloads exceeding 256 B into allocated 4096 B device extents. */
        @VerificationTrace {
            requirementId = "REQ-ID-010-07";
            parentRequirementId = "REQ-ID-010";
            subsystem = "Cli";
            status = "verified";
            targetPhase = "Phase 12";
            component = "include/ironduke/cli/VolumeFormatter.hpp";
            smtProof = "verification/smt/REQ-ID-010-07.py";
            runtimeTest = "tests/host/TestPhase012Cli.cpp";
            testCategories = "unit, integration, coverage";
            testTargets = "unit_cli, integration_cli_tar_image, coverage_gcov";
        }
    }

    verification def VerifyAccessibleMonochromeDiagnostics {
        doc /* Verifies monochrome plain-text British English SI diagnostics and deterministic JSON output. */
        @VerificationTrace {
            requirementId = "REQ-ID-010-03";
            parentRequirementId = "REQ-ID-010";
            subsystem = "Cli";
            status = "verified";
            targetPhase = "Phase 12";
            component = "include/ironduke/cli/AccessibleDiagnostics.hpp";
            smtProof = "verification/smt/REQ-ID-010-03.py";
            runtimeTest = "tests/host/TestPhase012Cli.cpp";
            testCategories = "accessibility, usability, unit, coverage";
            testTargets = "accessibility_cli_monochrome, usability_cli_ux, unit_cli, coverage_gcov";
        }
    }

    verification def VerifyDeterministicExitCodeClassifier {
        doc /* Verifies deterministic mapping of command outcomes onto exit codes 0 through 4. */
        @VerificationTrace {
            requirementId = "REQ-ID-010-04";
            parentRequirementId = "REQ-ID-010";
            subsystem = "Cli";
            status = "verified";
            targetPhase = "Phase 12";
            component = "include/ironduke/cli/ExitCodeClassifier.hpp";
            smtProof = "verification/smt/REQ-ID-010-04.py";
            runtimeTest = "tests/host/TestPhase012Cli.cpp";
            testCategories = "usability, smoke, unit, coverage";
            testTargets = "usability_cli_ux, smoke_cli_help_version, unit_cli, coverage_gcov";
        }
    }

    verification def VerifyBoundedFaultConformanceRunner {
        doc /* Verifies torn-write, Reed-Solomon, tamper, replication, and boot fallback checks within 64 MB RSS. */
        @VerificationTrace {
            requirementId = "REQ-ID-010-05";
            parentRequirementId = "REQ-ID-010";
            subsystem = "Cli";
            status = "verified";
            targetPhase = "Phase 12";
            component = "include/ironduke/cli/FaultConformanceRunner.hpp";
            bmcProof = "verification/bmc/CliRouterBmc.cpp";
            runtimeTest = "tests/host/TestPhase012Cli.cpp";
            testCategories = "system, resilience, security, performance, integration, coverage";
            testTargets = "system_cli_conformance, resilience_cli_faults, security_static, security_cli_tamper, perf_cli_conformance_rss, integration_cli_tar_image, coverage_gcov";
        }
    }
}
