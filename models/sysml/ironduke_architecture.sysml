package IronDukeArchitecture {
    doc /* Acyclic module DAG and structural architecture for Iron Duke Phase 001 and Phase 002. */
    private import ScalarValues::*;

    part def ModuleDagSpec {
        doc /* Allowed direct dependency edges for all twelve Iron Duke modules. */
        attribute diskDeps : String = "";
        attribute securityDeps : String = "disk";
        attribute raidDeps : String = "disk, security";
        attribute cowDeps : String = "disk, security, raid";
        attribute posixDeps : String = "disk, security, raid, cow";
        attribute bootDeps : String = "disk, security, raid, cow, posix";
        attribute accessDeps : String = "disk, security, raid, cow, posix";
        attribute casDeps : String = "disk, security, raid, cow, posix, access";
        attribute workspaceDeps : String = "disk, security, raid, cow, posix, access";
        attribute metaDeps : String = "disk, security, raid, cow, posix, access";
        attribute ipcDeps : String = "disk, security, raid, cow, posix, boot, access, cas, workspace, meta";
        attribute cliDeps : String = "disk, security, raid, cow, posix, boot, access, cas, workspace, meta, ipc";
    }

    part def DiskModule {
        doc /* Block geometry, sector transport, superblock ring, checkpoint commits, and mount recovery. */
    }

    port def VerifiedBlockPort {
        doc /* Port carrying verified 4096 B blocks and Merkle parent identities. */
    }

    port def KeySlotPort {
        doc /* Port managing wrapped 256-bit subvolume encryption keys and erasure requests. */
    }

    part def SecurityModule {
        doc /* BLAKE3 Merkle verifier, ChaCha20-Poly1305 AEAD, key store, zeroiser, Reed-Solomon parity, and scrubber. */
        port blockPort : VerifiedBlockPort;
        port keyPort : KeySlotPort;
    }

    part def IronDukePhase001System {
        doc /* Top-level composition wiring the architecture DAG, disk module, and security module. */
        part dag : ModuleDagSpec;
        part disk : DiskModule;
        part security : SecurityModule;
    }

    part ironDukePhase001 : IronDukePhase001System;
}
