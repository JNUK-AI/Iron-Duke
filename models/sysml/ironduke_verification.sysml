package IronDukeVerification {
    doc /* Formal verification traces linking Phase 001 disk requirements to headers, proofs, and tests. */
    private import VanguardNormative::*;

    verification def VerifyAtomicDiskSubstrate {
        doc /* Parent trace covering geometry, sector transport, superblock ring, commits, and recovery. */
        @VerificationTrace {
            requirementId = "REQ-ID-001";
            subsystem = "Disk";
            status = "verified";
            targetPhase = "Phase 1";
            component = "include/ironduke/disk/DiskGeometry.hpp, include/ironduke/disk/BlockDeviceContract.hpp, include/ironduke/disk/SectorTransport.hpp, include/ironduke/disk/SuperblockWire.hpp, include/ironduke/disk/SuperblockRing.hpp, include/ironduke/disk/CheckpointCommitter.hpp, include/ironduke/disk/MountRecovery.hpp";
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
}
