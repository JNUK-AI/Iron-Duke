# Phase 001: Foundation, `MIT` Licence, `SysML` Models, On-Disk Geometry, and Checkpoint Superblocks

[Back to Plan Index](../PLAN.md) | Previous: None | Next: [Phase 002](./phase-002.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `001` |
| Title | Foundation, `MIT` Licence, `SysML` Models, On-Disk Geometry, and Checkpoint Superblocks |
| Covered Regions | `R1` |
| Module | `disk` (`include/ironduke/disk/`) |
| Prerequisite Phases | None |
| Assigned Leaf Requirements | `REQ-ID-001-01`, `REQ-ID-001-02`, `REQ-ID-001-03`, `REQ-ID-001-04`, `REQ-ID-001-05`, `REQ-ID-001-06`, `REQ-ID-001-07`, `REQ-ID-001-08` |
| Status | `COMPLETED` |

## Objective

This phase establishes the `MIT`-licensed repository foundation, `SysML` v2 baseline models, and `ironduke::disk` module. It delivers fixed `4096 B` geometry, `512 B` sector transport, the dual-zone `4`-slot superblock ring, and two-barrier crash-atomic mount recovery.

## Entry Criteria

- `PLAN.md` is locked with all `73` leaf requirements approved.
- `LICENSE` (`MIT License`, `Copyright (c) 2026 Jonathan Noble`) and `tools/vanguard` from `https://github.com/JNUK-AI/Vanguard.git` are ready.
- `syster`, `python3`, `clang-format`, `doxygen`, `z3`, `java`, `esbmc`, and `g++` exist on the host.
- `VictoriOS` remains unchanged with `BlkOp` ending at `0x5FFULL` and `DisplayOp` ending at `0x6FFULL`.

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-001-01` | `REQ-ID-001` | `R1` | The geometry validator shall encode 64-bit little-endian 4096 B block indices for volumes from 1 MB to 256 TB and reject out-of-range addresses. | `include/ironduke/disk/DiskGeometry.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-001-02` | `REQ-ID-001` | `R1` | The block device contract shall reject storage devices whose logical sector size differs from 512 B or whose capacity falls below 1 MB. | `include/ironduke/disk/BlockDeviceContract.hpp` | `unit`, `resilience`, `security`, `coverage`, `Z3` |
| `REQ-ID-001-03` | `REQ-ID-001` | `R1` | The sector transport shall map each 4096 B block onto eight contiguous 512 B sectors within 7680 B calls and reject partial transfers. | `include/ironduke/disk/SectorTransport.hpp` | `unit`, `integration`, `resilience`, `coverage`, `ESBMC` |
| `REQ-ID-001-04` | `REQ-ID-001` | `R1` | The superblock codec shall serialise the magic number, format version, 64-bit generation, root pointers, and digest inside one fixed 4096 B block. | `include/ironduke/disk/SuperblockWire.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-001-05` | `REQ-ID-001` | `R1` | The superblock ring shall reserve blocks 0 to 15 and place primary slots at blocks 16 and 17 plus two trailing mirror slots. | `include/ironduke/disk/SuperblockRing.hpp` | `unit`, `resilience`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-001-06` | `REQ-ID-001` | `R1` | The checkpoint committer shall flush written shadow blocks before writing the next superblock slot and execute a second flush barrier before commit completion. | `include/ironduke/disk/CheckpointCommitter.hpp` | `unit`, `integration`, `resilience`, `coverage`, `TLA+` |
| `REQ-ID-001-07` | `REQ-ID-001` | `R1` | The mount recovery selector shall mount the valid superblock slot bearing the highest 64-bit generation and fail closed when zero valid slots exist. | `include/ironduke/disk/MountRecovery.hpp` | `unit`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-001-08` | `REQ-ID-001` | `R1` | The checked arithmetic module shall validate unsigned additions, multiplications, ranges, alignments, ceiling divisions, and inclusive spans without wraparound. | `include/ironduke/disk/CheckedArithmetic.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models and baseline governance documents before writing `C++23` headers:

- `LICENSE`: Commit the `MIT` licence text with `Copyright (c) 2026 Jonathan Noble`.
- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-001` and all assigned leaves with direct `doc /* ... */` text and `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Declare `ModuleDagSpec` for all `12` modules and wire `disk` parts, ports, and usages.
- `models/sysml/ironduke_verification.sysml`: Bind each `REQ-ID-001-*` leaf to one header, proof path, and test target.
- `models/sysml/abi/ironduke_protocol.sysml`: Reserve `IronDukeOp` (`0x701ULL..0x7FFULL`) and fixed `4096 B` superblock layout constants.
- `docs/ironduke-standard.md`: Publish the normative specification `URI` target referenced by `@NormativeRef`.
- `docs/acronym-allowlist.json`: Add approved storage, cryptography, `RAID`, and `AI` acronyms for `ste100`.
- `verification/TCB.md`: Record freestanding assumptions and confirm `0 B` `Ring-0` `TCB` growth.

## Implementation Work Packages

Each leaf requirement maps to one header inside namespace `ironduke::disk` (`MISRA-M23-022`) and at most ten symbols. Keep files within `<= 800` lines, functions within `<= 50` body lines, `<= 5` parameters, `<= 4` nesting levels, and `<= 12` cyclomatic complexity.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-001-01` | `REQ-ID-001-01` | `include/ironduke/disk/DiskGeometry.hpp` | `BlockIndex`, `VolumeGeometry`, `kBlockBytes`, `kMinVolumeBlocks`, `kMaxVolumeBlocks`, `validateBlockIndex` | Enforce little-endian `4096 B` geometry from `1 MB` to `256 TB`. Add `@satisfies REQ-ID-001-01`. |
| `WP-001-02` | `REQ-ID-001-02` | `include/ironduke/disk/BlockDeviceContract.hpp` | `BlockDevice`, `DeviceGeometry`, `DeviceStatus`, `kSectorBytes`, `validateDeviceGeometry` | Define freestanding concept rejecting non-`512 B` sectors or tiny disks. Add `@satisfies REQ-ID-001-02`. |
| `WP-001-03` | `REQ-ID-001-03` | `include/ironduke/disk/SectorTransport.hpp` | `SectorTransport`, `TransferResult`, `kSectorsPerBlock`, `kMaxIpcTransferBytes`, `readBlock`, `writeBlock` | Frame `8` contiguous `512 B` sectors within `7680 B` limits. Add `@satisfies REQ-ID-001-03`. |
| `WP-001-04` | `REQ-ID-001-04` | `include/ironduke/disk/SuperblockWire.hpp` | `Superblock`, `kSuperblockMagic`, `kFormatVersion`, `encodeSuperblock`, `decodeSuperblock` | Pack fixed `4096 B` wire header with `64`-bit generation and digest. Add `@satisfies REQ-ID-001-04`. |
| `WP-001-05` | `REQ-ID-001-05` | `include/ironduke/disk/SuperblockRing.hpp` | `SuperblockRing`, `kBootPadBlocks`, `kPrimarySlotBase`, `kRingSlotCount`, `slotBlockIndex`, `nextSlotIndex` | Reserve blocks `0..15`, place primary slots `16..17`, mirror trailing two blocks. Add `@satisfies REQ-ID-001-05`. |
| `WP-001-06` | `REQ-ID-001-06` | `include/ironduke/disk/CheckpointCommitter.hpp` | `CheckpointCommitter`, `CommitPhase`, `CommitResult`, `commitCheckpoint` | Flush shadow blocks, write next superblock slot, and flush again. Add `@satisfies REQ-ID-001-06`. |
| `WP-001-07` | `REQ-ID-001-07` | `include/ironduke/disk/MountRecovery.hpp` | `MountRecovery`, `RecoveryChoice`, `RecoveryStatus`, `selectLatestValidSuperblock` | Pick highest valid `64`-bit generation or fail closed on zero matches. Add `@satisfies REQ-ID-001-07`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_disk_tests` | `REQ-ID-001-01`..`07` | Non-zero executed tests and zero failures. |
| `integration` | `test_disk_checkpoint_roundtrip` | `REQ-ID-001-03`, `06` | Multi-block writes commit across simulated `512 B` sector device. |
| `system` | `test_disk_powerloss_recovery` | `REQ-ID-001-07` | Simulated torn superblock slot falls back to previous committed generation. |
| `fuzz` | `fuzz_superblock_wire` (`libFuzzer` + `ASan`/`UBSan`) | `REQ-ID-001-01`, `04` | Zero crashes or undefined behaviour across mutated `4096 B` images. |
| `security` | `security_static` + `TCB` boundary audit | `REQ-ID-001-02` | Zero host `STL` headers and zero `Ring-0` edits. |
| `resilience` | `test_disk_fault_injection` | `REQ-ID-001-02`, `03`, `05`, `06`, `07` | Short transfers, bad geometry, and corrupt slots fail closed. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/disk/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-001-{01,02,04,05,07}.py` | `REQ-ID-001-01`, `02`, `04`, `05`, `07` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/SuperblockCheckpoint.tla` | `REQ-ID-001-05`, `06`, `07` | `TLC` passes torn-write crash invariants with zero violations. |
| Formal Proof (`ESBMC`) | `verification/bmc/DiskSubstrateBmc.cpp` | `REQ-ID-001-01`, `03`, `04` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid, zero orphan code, and `ABI` checks green. |
| Commit Report | `docs/reports/commits/2026-12-26-phase-001-disk.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `performance`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Leading boot reserve overlaps primary superblock slot. | High | Prove `kPrimarySlotBase == 16` and `kBootPadBlocks == 16` in `Z3` and `ABI` checks. |
| Firmware or disk reorders checkpoint writes before flush. | High | Enforce two explicit flush barriers in `SuperblockCheckpoint.tla` and fault tests. |
| `64`-bit byte-offset multiplication overflows `uint64_t`. | Medium | Check `blockIdx <= (UINT64_MAX / kBlockBytes)` inside `DiskGeometry.hpp` and `ESBMC`. |

## Exit Criteria Checklist

- [x] `LICENSE`, `SysML` v2 models, `docs/ironduke-standard.md`, and `verification/TCB.md` are valid.
- [x] Every header and top-level symbol under `include/ironduke/disk/` carries `@satisfies REQ-ID-001-*`.
- [x] Unit, integration, system, fuzz, resilience, security, and coverage gates pass.
- [x] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass with exit code `0`.
- [x] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [x] Phase commit report saved at `docs/reports/commits/2026-12-26-phase-001-disk.md`.
