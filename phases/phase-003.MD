# Phase 003: Multi-Device Storage Pools (`VDEV`), Split Profiles, Self-Healing `RAID-Z3`, and Live Resilvering

[Back to Plan Index](../PLAN.md) | Previous: [Phase 002](./phase-002.MD) | Next: [Phase 004](./phase-004.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `003` |
| Title | Multi-Device Storage Pools (`VDEV`), Split Profiles, Self-Healing `RAID-Z3`, and Live Resilvering |
| Covered Regions | `R11` |
| Module | `raid` (`include/ironduke/raid/`) |
| Prerequisite Phases | `001`, `002` |
| Assigned Leaf Requirements | `REQ-ID-012-01`, `REQ-ID-012-02`, `REQ-ID-012-03`, `REQ-ID-012-04`, `REQ-ID-012-05`, `REQ-ID-012-06` |
| Status | `COMPLETED` |

## Objective

This phase delivers the multi-device storage pool engine `ironduke::raid` supporting up to `16` member drives. It implements order-independent `VDEV` label discovery, independent metadata and data profiles through `RAID-Z3`, degraded operation, and Merkle-guided live resilvering.

## Entry Criteria

- Phases `001` and `002` pass `sysml-verify`, `dag`, and all proof gates.
- `ReedSolomonParity.hpp` supports `1` to `3` `GF(256)` parity shards.
- `ironduke::raid` includes headers only from `disk` and `security` (`ARCH-001`).

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-012-01` | `REQ-ID-012` | `R11` | The pool topology assembler shall discover and bind up to 16 member devices in any connection order using per-device VDEV UUID labels. | `include/ironduke/raid/VdevPoolTopology.hpp` | `unit`, `integration`, `resilience`, `fuzz`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-012-02` | `REQ-ID-012` | `R11` | The profile policy shall assign independent metadata and data redundancy profiles across Single, JBOD, RAID-0, RAID-1, RAID-10, RAID-Z1, RAID-Z2, and RAID-Z3. | `include/ironduke/raid/RaidProfilePolicy.hpp` | `unit`, `integration`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-012-03` | `REQ-ID-012` | `R11` | The mirror-stripe router shall distribute extents across Single, JBOD, RAID-0, RAID-1, and RAID-10 members while healing corrupt replicas from BLAKE3-verified peers. | `include/ironduke/raid/MirrorStripeRouter.hpp` | `unit`, `resilience`, `performance`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-012-04` | `REQ-ID-012` | `R11` | The RAID-Z engine shall write full-stripe copy-on-write RAID-Z1, RAID-Z2, and RAID-Z3 parity groups without write holes and reconstruct up to three failed shards. | `include/ironduke/raid/RaidZParityEngine.hpp` | `unit`, `resilience`, `fuzz`, `performance`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-012-05` | `REQ-ID-012` | `R11` | The degraded pool controller shall sustain online I/O and UEFI boot across surviving members within parity limits and fail closed beyond tolerance. | `include/ironduke/raid/DegradedPoolController.hpp` | `unit`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-012-06` | `REQ-ID-012` | `R11` | The resilver engine shall rebuild replacement or hot-spare devices online by reconstructing only allocated Merkle-verified extents while skipping free pool blocks. | `include/ironduke/raid/LiveResilverEngine.hpp` | `unit`, `resilience`, `integration`, `system`, `performance`, `coverage`, `TLA+` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::raid` headers:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-012` and `REQ-ID-012-01`..`06` with `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Add `raid` parts, `VDEV` ports, and dependency edges from `disk` and `security`.
- `models/sysml/ironduke_verification.sysml`: Trace all six leaves to headers, proofs, and tests.

## Implementation Work Packages

Keep every header inside namespace `ironduke::raid` (`MISRA-M23-022`) and respect Clean Code limits (`<= 50` body lines, `<= 5` parameters, `<= 4` nesting levels, `<= 12` cyclomatic complexity).

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-003-01` | `REQ-ID-012-01` | `include/ironduke/raid/VdevPoolTopology.hpp` | `VdevUuidLabel`, `PoolTopology`, `kMaxPoolDevices`, `assemblePool` | Match pool and member `UUID` labels regardless of port order. Add `@satisfies REQ-ID-012-01`. |
| `WP-003-02` | `REQ-ID-012-02` | `include/ironduke/raid/RaidProfilePolicy.hpp` | `RaidProfile`, `PoolRedundancyPolicy`, `validatePolicy`, `minDevicesForProfile` | Decouple metadata redundancy from data redundancy profiles. Add `@satisfies REQ-ID-012-02`. |
| `WP-003-03` | `REQ-ID-012-03` | `include/ironduke/raid/MirrorStripeRouter.hpp` | `ExtentRoute`, `MirrorStripeRouter`, `writeMirrored`, `readWithHeal` | Heal silent bit-rot from `BLAKE3`-verified peer replicas. Add `@satisfies REQ-ID-012-03`. |
| `WP-003-04` | `REQ-ID-012-04` | `include/ironduke/raid/RaidZParityEngine.hpp` | `RaidZStripe`, `RaidZParityEngine`, `writeFullStripe`, `readReconstructed` | Full-stripe `CoW` `RAID-Z1`/`Z2`/`Z3` eliminating write holes. Add `@satisfies REQ-ID-012-04`. |
| `WP-003-05` | `REQ-ID-012-05` | `include/ironduke/raid/DegradedPoolController.hpp` | `MemberHealth`, `PoolHealthState`, `DegradedPoolController`, `canServeProfile` | Track surviving quorum and expose degraded `UEFI` read mode. Add `@satisfies REQ-ID-012-05`. |
| `WP-003-06` | `REQ-ID-012-06` | `include/ironduke/raid/LiveResilverEngine.hpp` | `ResilverCursor`, `ResilverReport`, `LiveResilverEngine`, `resilverBatch` | Reconstruct allocated Merkle-verified extents only; skip free ranges. Add `@satisfies REQ-ID-012-06`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_raid_tests` | `REQ-ID-012-01`..`06` | All `8` topology profiles encode, decode, and verify cleanly. |
| `integration` | `test_raid_pool_reassembly` | `REQ-ID-012-01`, `02`, `06` | Shuffled `16`-drive pool mounts identically and resilvers hot spare. |
| `system` | `test_raid_degraded_and_resilver` | `REQ-ID-012-05`, `06` | `RAID-Z3` survives `3` dropped drives and completes live rebuild. |
| `fuzz` | `fuzz_raid_labels_and_stripes` (`libFuzzer`) | `REQ-ID-012-01`, `04` | Zero crashes on malformed `VDEV` labels or missing shards. |
| `performance` | `bench_raid_resilver_skip` | `REQ-ID-012-03`, `04`, `06` | Sparse `10%`-full pool resilver skips `90%` free blocks. |
| `resilience` | `test_raid_fault_matrix` | `REQ-ID-012-01`, `03`, `04`, `05`, `06` | Exceeding parity limit fails closed with zero silent corruption. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/raid/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-012-{01..05}.py` | `REQ-ID-012-01`..`05` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/RaidPoolResilver.tla` | `REQ-ID-012-01`, `05`, `06` | `TLC` verifies degraded quorum and crash-safe resilver progress. |
| Formal Proof (`ESBMC`) | `verification/bmc/RaidParityBmc.cpp` | `REQ-ID-012-02`, `03`, `04` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid and zero orphan code. |
| Commit Report | `docs/reports/commits/2026-12-26-phase-003-raid.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `security`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Drive replacement starts before stale labels clear. | High | Require matching pool `UUID` and monotonic member generation in `VdevPoolTopology.hpp`. |
| Split metadata/data profile miscomputes failure tolerance. | High | Verify `RAID` minimum device counts and parity bounds with `Z3`. |
| Resilver starves live foreground reads under contention. | Medium | Execute resilvering in bounded stripe batches with explicit progress cursors. |

## Exit Criteria Checklist

- [x] `SysML` v2 models updated and valid for `REQ-ID-012-01`..`06`.
- [x] All six headers under `include/ironduke/raid/` carry `@satisfies` tags.
- [x] Unit, integration, system, fuzz, performance, resilience, and coverage gates pass.
- [x] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass.
- [x] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [x] Phase commit report saved at `docs/reports/commits/2026-12-26-phase-003-raid.md`.
