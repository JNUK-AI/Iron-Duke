# Phase 009: Subvolumes, `O(1)` Snapshots, Incremental Send/Receive Streams, and `AI` Agent Workspaces

[Back to Plan Index](../PLAN.md) | Previous: [Phase 008](./phase-008.MD) | Next: [Phase 010](./phase-010.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `009` |
| Title | Subvolumes, `O(1)` Snapshots, Incremental Send/Receive Streams, and `AI` Agent Workspaces |
| Covered Regions | `R6` |
| Module | `workspace` (`include/ironduke/workspace/`) |
| Prerequisite Phases | `005`, `007` |
| Assigned Leaf Requirements | `REQ-ID-007-01`, `REQ-ID-007-02`, `REQ-ID-007-03`, `REQ-ID-007-04`, `REQ-ID-007-05`, `REQ-ID-007-06`, `REQ-ID-007-07`, `REQ-ID-007-08` |
| Status | `COMPLETED` |

## Objective

This phase builds the lifecycle and sandboxing module `ironduke::workspace`. It delivers Btrfs/ZFS-style subvolumes, clone promotion, `O(1)` snapshots, atomic rollback, Merkle-pruned tree diffs, isolated `AI` agent branches with conflict detection, and `BLAKE3`-verified incremental send/receive streams.

## Entry Criteria

- Phases `005` and `007` pass `sysml-verify`, `dag`, and proof gates.
- `SubvolumeRootTree.hpp`, `SubvolumePortal.hpp`, and `AuthorityGate.hpp` are verified.
- `ironduke::workspace` includes headers only from earlier modules in the `DAG` (`ARCH-001`).

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-007-01` | `REQ-ID-007` | `R6` | The subvolume manager shall create independent subvolumes, support clone promotion, and reclaim unshared extents in bounded reference-counted batches on deletion. | `include/ironduke/workspace/SubvolumeManager.hpp` | `unit`, `integration`, `resilience`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-007-02` | `REQ-ID-007` | `R6` | The snapshot engine shall capture atomic read-only snapshots and writable clones while rejecting deletion of snapshots referenced by dependent clones. | `include/ironduke/workspace/SnapshotEngine.hpp` | `unit`, `integration`, `security`, `resilience`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-007-03` | `REQ-ID-007` | `R6` | The rollback controller shall restore a target subvolume atomically to a chosen ancestor snapshot root and release unshared newer extents. | `include/ironduke/workspace/SubvolumeRollback.hpp` | `unit`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-007-04` | `REQ-ID-007` | `R6` | The tree differencer shall compute deterministic path deltas between two subvolume roots while skipping subtrees sharing identical 256-bit BLAKE3 digests. | `include/ironduke/workspace/MerkleTreeDiff.hpp` | `unit`, `performance`, `integration`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-007-05` | `REQ-ID-007` | `R6` | The workspace sandbox shall provision capability-scoped writable agent branches over frozen snapshots and discard aborted branches without modifying base subvolumes. | `include/ironduke/workspace/AgentWorkspaceSandbox.hpp` | `unit`, `security`, `integration`, `resilience`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-007-06` | `REQ-ID-007` | `R6` | The workspace committer shall commit agent deltas atomically when target paths remain unchanged since base generation or fail closed reporting conflicts. | `include/ironduke/workspace/WorkspaceCommitter.hpp` | `unit`, `integration`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-007-07` | `REQ-ID-007` | `R6` | The replication engine shall emit BLAKE3-authenticated full or incremental snapshot streams and publish received temporary subvolumes atomically after digest verification. | `include/ironduke/workspace/SnapshotSendReceive.hpp` | `unit`, `fuzz`, `resilience`, `system`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-007-08` | `REQ-ID-007` | `R6` | Agent branch edit staging shall verify caller badges against the stored branch verification key. | `include/ironduke/workspace/AgentWorkspaceSandbox.hpp` | `unit`, `security`, `coverage`, `Z3`, `TLA+` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::workspace` headers:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-007` and `REQ-ID-007-01`..`07` with `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Add `workspace` parts, stream ports, and allowed `DAG` edges.
- `models/sysml/ironduke_verification.sysml`: Trace all seven leaves to headers, proofs, and tests.

## Implementation Work Packages

Keep every header inside namespace `ironduke::workspace` (`MISRA-M23-022`), within `<= 800` lines, and within Clean Code limits.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-009-01` | `REQ-ID-007-01` | `include/ironduke/workspace/SubvolumeManager.hpp` | `SubvolumeDescriptor`, `SubvolumeManager`, `createSubvolume`, `promoteClone`, `deleteBatch` | Manage clone promotion and bounded batch extent freeing. Add `@satisfies REQ-ID-007-01`. |
| `WP-009-02` | `REQ-ID-007-02` | `include/ironduke/workspace/SnapshotEngine.hpp` | `SnapshotMeta`, `SnapshotEngine`, `takeSnapshot`, `cloneSnapshot`, `deleteSnapshot` | Reject deletion while clones or Boot Environments depend on snapshot. Add `@satisfies REQ-ID-007-02`. |
| `WP-009-03` | `REQ-ID-007-03` | `include/ironduke/workspace/SubvolumeRollback.hpp` | `RollbackResult`, `SubvolumeRollback`, `rollbackToAncestor` | Atomically swap root pointer to ancestor and schedule newer release. Add `@satisfies REQ-ID-007-03`. |
| `WP-009-04` | `REQ-ID-007-04` | `include/ironduke/workspace/MerkleTreeDiff.hpp` | `TreeDeltaRecord`, `TreeDiffResult`, `MerkleTreeDiff`, `diffRoots` | Skip subtrees matching `Digest256` in `O(changed)` time. Add `@satisfies REQ-ID-007-04`. |
| `WP-009-05` | `REQ-ID-007-05` | `include/ironduke/workspace/AgentWorkspaceSandbox.hpp` | `AgentBranchHandle`, `AgentWorkspaceSandbox`, `spawnBranch`, `discardBranch` | Provision badge-scoped writable branch leaving base untouched. Add `@satisfies REQ-ID-007-05`. |
| `WP-009-06` | `REQ-ID-007-06` | `include/ironduke/workspace/WorkspaceCommitter.hpp` | `MergeConflict`, `CommitOutcome`, `WorkspaceCommitter`, `commitBranch` | Fail closed with conflict list when base paths diverged. Add `@satisfies REQ-ID-007-06`. |
| `WP-009-07` | `REQ-ID-007-07` | `include/ironduke/workspace/SnapshotSendReceive.hpp` | `StreamHeader`, `StreamStatus`, `SnapshotSendReceive`, `emitStream`, `receiveStaged` | Stage stream into hidden subvolume; publish after `BLAKE3` check. Add `@satisfies REQ-ID-007-07`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_workspace_tests` | `REQ-ID-007-01`..`07` | Subvolume, snapshot, rollback, diff, sandbox, and stream tests pass. |
| `integration` | `test_workspace_clone_and_merge` | `REQ-ID-007-01`, `02`, `04`, `05`, `06` | Clone promotion and non-conflicting agent commit succeed atomically. |
| `system` | `test_workspace_send_recv_rollback` | `REQ-ID-007-03`, `06`, `07` | Incremental send/receive replicates snapshot identically across volumes. |
| `fuzz` | `fuzz_snapshot_stream` (`libFuzzer` + `ASan`/`UBSan`) | `REQ-ID-007-07` | Zero crashes or partial publishes across truncated streams. |
| `performance` | `bench_merkle_tree_diff` | `REQ-ID-007-04` | Single-file edit skips unchanged subtrees during diffing. |
| `security` | `test_workspace_sandbox_isolation` | `REQ-ID-007-02`, `05` | Agent branch cannot alter base subvolume or unpin snapshots. |
| `resilience` | `test_workspace_conflicts_and_abort` | `REQ-ID-007-01`, `02`, `03`, `05`, `06`, `07` | Conflicting commits and corrupt streams fail closed cleanly. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/workspace/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-007-{01..07}.py` | `REQ-ID-007-01`..`07` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/SnapshotAndWorkspaceCommit.tla` | `REQ-ID-007-01`..`03`, `05`, `06` | `TLC` proves snapshot dependency safety and atomic merge. |
| Formal Proof (`ESBMC`) | `verification/bmc/WorkspaceStreamBmc.cpp` | `REQ-ID-007-04`, `07` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid and zero orphan code. |
| Commit Report | `docs/reports/commits/YYYY-MM-DD-phase-009-workspace.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Deleting a snapshot strands dependent clones or Boot Environments. | High | Track explicit dependency refcounts and prove block in `SnapshotAndWorkspaceCommit.tla`. |
| Interrupted `receive` exposes half-written subvolume state. | High | Stage into a hidden temporary subvolume and swap atomically after `BLAKE3` check. |
| Concurrent edits silently overwrite each other on merge. | High | Compare base generation digests for every touched path before commit. |

## Exit Criteria Checklist

- [x] `SysML` v2 models updated and valid for `REQ-ID-007-01`..`07`.
- [x] All seven headers under `include/ironduke/workspace/` carry `@satisfies` tags.
- [x] Unit, integration, system, fuzz, performance, security, resilience, and coverage gates pass.
- [x] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass.
- [x] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [x] Phase commit report saved at `docs/reports/commits/2026-12-26-phase-009-workspace.md`.
