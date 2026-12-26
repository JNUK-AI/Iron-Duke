package IronDukeRequirements {
    doc /* Normative Phase 001 requirements for the Iron Duke disk substrate. */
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
}
