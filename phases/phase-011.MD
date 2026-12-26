# Phase 011: Dedicated `Ring-3` Server (`ironduke.elf`), `IronDukeOp` Wire Bindings, and `SMP` `VictoriOS` `IPC`

[Back to Plan Index](../PLAN.md) | Previous: [Phase 010](./phase-010.MD) | Next: [Phase 012](./phase-012.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `011` |
| Title | Dedicated `Ring-3` Server (`ironduke.elf`), `IronDukeOp` Wire Bindings, and `SMP` `VictoriOS` `IPC` |
| Covered Regions | `R8` |
| Module | `ipc` (`include/ironduke/ipc/`) |
| Prerequisite Phases | `006`, `008`, `009`, `010` |
| Assigned Leaf Requirements | `REQ-ID-009-01`, `REQ-ID-009-02`, `REQ-ID-009-03`, `REQ-ID-009-04`, `REQ-ID-009-05` |
| Status | `COMPLETED` |

## Objective

This phase builds the `VictoriOS` `Ring-3` protocol and server orchestration module `ironduke::ipc`. It defines `IronDukeOp` (`0x701..0x7FF`), `8192 B` `SharedIpcBuffer` framing, `blk.elf` `8`-sector adapters, `4`-worker `SMP` dispatch with lock-ordered commits, and supervised restart recovery.

## Entry Criteria

- Phases `006`, `008`, `009`, and `010` pass `sysml-verify`, `dag`, and proof gates.
- `models/sysml/abi/ironduke_protocol.sysml` aligns with `VictoriOS` `ServiceProtocol.hpp` without overlap.
- `ironduke.elf` builds as static `PIE` with sealed `PT_GNU_RELRO` and zero host `STL`.

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-009-01` | `REQ-ID-009` | `R8` | The wire protocol shall assign IronDukeOp opcodes within 0x701 to 0x7FF covering POSIX, subvolume, snapshot, reflink, tensor, provenance, and vector operations. | `include/ironduke/ipc/IronDukeProtocol.hpp` | `unit`, `integration`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-009-02` | `REQ-ID-009` | `R8` | The shared buffer codec shall validate 8192 B frames containing 256 B paths, 7848 B payloads, and 88 B credential tails. | `include/ironduke/ipc/SharedBufferCodec.hpp` | `unit`, `fuzz`, `security`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-009-03` | `REQ-ID-009` | `R8` | The block adapter shall issue eight-sector 4096 B transfers within 7680 B limits and propagate explicit flush barriers to blk.elf. | `include/ironduke/ipc/BlkIpcAdapter.hpp` | `unit`, `integration`, `resilience`, `coverage`, `ESBMC` |
| `REQ-ID-009-04` | `REQ-ID-009` | `R8` | The server dispatcher shall serve up to four SMP worker endpoints with concurrent verified reads and lock-ordered copy-on-write transaction commits. | `include/ironduke/ipc/SmpServerDispatcher.hpp` | `unit`, `integration`, `performance`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-009-05` | `REQ-ID-009` | `R8` | The lifecycle controller shall commit a final checkpoint on shutdown and remount the highest valid superblock generation after supervised restarts. | `include/ironduke/ipc/ServerLifecycle.hpp` | `unit`, `resilience`, `system`, `security`, `coverage`, `TLA+` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::ipc` headers:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-009` and `REQ-ID-009-01`..`05` with `@NormativeRef` tags.
- `models/sysml/abi/ironduke_protocol.sysml`: Bind `IronDukeOp` (`0x701..0x7FF`) and `8192 B` wire sizes for `[[abi.enums]]` and `[[abi.constants]]`.
- `models/sysml/ironduke_architecture.sysml`: Add `ipc` parts, `vfs.elf`/`blk.elf` ports, and `DAG` edges.
- `models/sysml/ironduke_verification.sysml`: Trace all five leaves to headers, proofs, and tests.

## Implementation Work Packages

Keep every header inside namespace `ironduke::ipc` (`MISRA-M23-022`), within `<= 800` lines, and within Clean Code limits.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-011-01` | `REQ-ID-009-01` | `include/ironduke/ipc/IronDukeProtocol.hpp` | `IronDukeOp`, `kIronDukeOpMin`, `kIronDukeOpMax`, `isValidIronDukeOp` | Reserve non-overlapping `0x701ULL..0x7FFULL` wire opcodes. Add `@satisfies REQ-ID-009-01`. |
| `WP-011-02` | `REQ-ID-009-02` | `include/ironduke/ipc/SharedBufferCodec.hpp` | `kFrameBytes`, `kPathBytes`, `kPayloadBytes`, `kCredsTailBytes`, `SharedFrameCodec`, `decodeFrame` | Reject oversized paths or truncated `8192 B` `SharedIpcBuffer` frames. Add `@satisfies REQ-ID-009-02`. |
| `WP-011-03` | `REQ-ID-009-03` | `include/ironduke/ipc/BlkIpcAdapter.hpp` | `BlkTransportPort`, `BlkIpcAdapter`, `readBlockIpc`, `writeBlockIpc`, `flushIpc` | Send `8`-sector `4096 B` calls within `7680 B` and forward flushes. Add `@satisfies REQ-ID-009-03`. |
| `WP-011-04` | `REQ-ID-009-04` | `include/ironduke/ipc/SmpServerDispatcher.hpp` | `kMaxWorkers`, `WorkerSlot`, `LockOrder`, `SmpServerDispatcher`, `dispatchRequest` | Permit parallel verified reads and strict lock-ordered commits. Add `@satisfies REQ-ID-009-04`. |
| `WP-011-05` | `REQ-ID-009-05` | `include/ironduke/ipc/ServerLifecycle.hpp` | `ServerState`, `ServerLifecycle`, `startAndRecover`, `shutdownCleanly` | Commit final checkpoint on shutdown and remount latest generation. Add `@satisfies REQ-ID-009-05`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_ipc_tests` | `REQ-ID-009-01`..`05` | Opcode, framing, block adapter, dispatcher, and lifecycle tests pass. |
| `integration` | `test_ipc_vfs_blk_loopback` | `REQ-ID-009-01`, `03`, `04` | Simulated `vfs.elf -> ironduke.elf -> blk.elf` round-trip succeeds. |
| `system` | `test_ipc_supervised_restart` | `REQ-ID-009-05` | Killed server remounts latest checkpoint cleanly without data loss. |
| `fuzz` | `fuzz_ipc_frames` (`libFuzzer` + `ASan`/`UBSan`) | `REQ-ID-009-01`, `02` | Zero crashes across hostile opcodes and malformed `8192 B` buffers. |
| `performance` | `bench_ipc_smp4_reads` | `REQ-ID-009-04` | Four concurrent workers scale verified reads without lock deadlock. |
| `security` | `test_ipc_creds_and_pie` | `REQ-ID-009-02`, `05` | Tampered credential tails fail closed; `PT_GNU_RELRO` seals cleanly. |
| `resilience` | `test_ipc_blk_disconnect_fault` | `REQ-ID-009-03`, `05` | Failed `blk.elf` flush aborts commit and preserves previous root. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/ipc/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-009-{01,02,04}.py` | `REQ-ID-009-01`, `02`, `04` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/SmpServerLifecycle.tla` | `REQ-ID-009-04`, `05` | `TLC` proves deadlock freedom across `4` workers and restarts. |
| Formal Proof (`ESBMC`) | `verification/bmc/IpcProtocolBmc.cpp` | `REQ-ID-009-01`..`03` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid and `ABI` refinement checks green. |
| Commit Report | `docs/reports/commits/YYYY-MM-DD-phase-011-ipc.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| `IronDukeOp` collides with future `VictoriOS` server opcodes. | Medium | Keep opcodes strictly within `0x701ULL..0x7FFULL` verified by `[[abi.enums]]`. |
| Lock inversion deadlocks `4` concurrent `SMP` workers. | High | Enforce strict monotonic lock order inside `SmpServerLifecycle.tla`. |
| `vfs.elf` supplies non-terminated strings inside `SharedIpcBuffer::path`. | High | Bound reads strictly by `kPathBytes - 1` inside `SharedBufferCodec.hpp`. |

## Exit Criteria Checklist

- [ ] `SysML` v2 models and `abi/ironduke_protocol.sysml` are valid for `REQ-ID-009-01`..`05`.
- [ ] All five headers under `include/ironduke/ipc/` carry `@satisfies` tags.
- [ ] Unit, integration, system, fuzz, performance, security, resilience, and coverage gates pass.
- [ ] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass.
- [ ] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [ ] Phase commit report saved at `docs/reports/commits/YYYY-MM-DD-phase-011-ipc.md`.
