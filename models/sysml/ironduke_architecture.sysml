package IronDukeArchitecture {
    doc /* Acyclic module DAG and Phase 001 structural architecture for Iron Duke. */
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

    part def IronDukePhase001System {
        doc /* Top-level composition wiring the architecture DAG and Phase 001 disk module. */
        part dag : ModuleDagSpec;
        part disk : DiskModule;
    }

    part ironDukePhase001 : IronDukePhase001System;
}
