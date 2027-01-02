# Phase 007: Object-Capability Badges, `POSIX.1-2024` `DAC`, Byte-Range Advisory Locks, and Dual Quotas

[Back to Plan Index](../PLAN.md) | Previous: [Phase 006](./phase-006.MD) | Next: [Phase 008](./phase-008.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `007` |
| Title | Object-Capability Badges, `POSIX.1-2024` `DAC`, Byte-Range Advisory Locks, and Dual Quotas |
| Covered Regions | `R4` |
| Module | `access` (`include/ironduke/access/`) |
| Prerequisite Phases | `005` |
| Assigned Leaf Requirements | `REQ-ID-005-01`, `REQ-ID-005-02`, `REQ-ID-005-03`, `REQ-ID-005-04`, `REQ-ID-005-05`, `REQ-ID-005-06`, `REQ-ID-005-07` |
| Status | `COMPLETED` |

## Objective

This phase builds the security and resource-governance module `ironduke::access`. It enforces attenuated `BLAKE3` capability badges intersected with `POSIX.1-2024` `DAC` rules, subvolume-scoped byte-range advisory locks, dual `refquota`/exclusive quotas, and protected space reservations.

## Entry Criteria

- Phase `005` passes `sysml-verify`, `dag`, and `posix` proof gates.
- `Blake3Hasher.hpp` provides keyed `BLAKE3` authentication primitives.
- `ironduke::access` includes headers only from earlier modules in the `DAG` (`ARCH-001`).

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-005-01` | `REQ-ID-005` | `R4` | The capability verifier shall authenticate keyed BLAKE3 badges scoped to subvolume, subtree inode, and rights mask while rejecting rights escalation on delegation. | `include/ironduke/access/CapabilityBadge.hpp` | `unit`, `security`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-005-02` | `REQ-ID-005` | `R4` | The discretionary evaluator shall enforce POSIX user, group, supplementary-group, and sticky-bit rules while clearing setuid and setgid bits on unprivileged writes. | `include/ironduke/access/PosixDacEvaluator.hpp` | `unit`, `security`, `integration`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-005-03` | `REQ-ID-005` | `R4` | The authority gate shall authorise an operation only when both the capability badge check and the POSIX discretionary check pass. | `include/ironduke/access/AuthorityGate.hpp` | `unit`, `security`, `resilience`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-005-04` | `REQ-ID-005` | `R4` | The advisory lock table shall split and coalesce byte-range locks per subvolume inode and release process locks upon descriptor closure. | `include/ironduke/access/AdvisoryLockTable.hpp` | `unit`, `integration`, `resilience`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-005-05` | `REQ-ID-005` | `R4` | The quota tracker shall enforce per-subvolume referenced logical byte, inode, and exclusive physical block limits while rejecting excess allocations with EDQUOT. | `include/ironduke/access/SubvolumeQuotaTracker.hpp` | `unit`, `security`, `resilience`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-005-06` | `REQ-ID-005` | `R4` | The reservation guard shall protect guaranteed per-subvolume minimum block reservations and deny unreserved peer writes that encroach upon reserved blocks. | `include/ironduke/access/SpaceReservationGuard.hpp` | `unit`, `resilience`, `security`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-005-07` | `REQ-ID-005` | `R4` | Subtree confinement shall authenticate capability badges first and reject ancestor cycles or subvolume mismatches. | `include/ironduke/access/AuthorityGate.hpp` | `unit`, `security`, `coverage`, `Z3`, `TLA+` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::access` headers:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-005` and `REQ-ID-005-01`..`06` with `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Add `access` parts, dual-gate ports, and `posix -> access` `DAG` edges.
- `models/sysml/ironduke_verification.sysml`: Trace all six leaves to headers, proofs, and tests.

## Implementation Work Packages

Keep every header inside namespace `ironduke::access` (`MISRA-M23-022`), within `<= 800` lines, and with functions within Clean Code limits.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-007-01` | `REQ-ID-005-01` | `include/ironduke/access/CapabilityBadge.hpp` | `RightsMask`, `CapabilityBadge`, `delegateBadge`, `verifyBadge` | Keyed `BLAKE3` mac plus monotonic rights narrowing on delegation. Add `@satisfies REQ-ID-005-01`. |
| `WP-007-02` | `REQ-ID-005-02` | `include/ironduke/access/PosixDacEvaluator.hpp` | `CallerCreds`, `DacRequest`, `PosixDacEvaluator`, `checkAccess`, `clearSpecialBitsOnWrite` | Check `euid`, `egid`, supplementary groups, and sticky bit. Add `@satisfies REQ-ID-005-02`. |
| `WP-007-03` | `REQ-ID-005-03` | `include/ironduke/access/AuthorityGate.hpp` | `AuthorityDecision`, `AuthorityGate`, `authoriseOperation` | Require both badge pass and `POSIX` `DAC` pass. Add `@satisfies REQ-ID-005-03`. |
| `WP-007-04` | `REQ-ID-005-04` | `include/ironduke/access/AdvisoryLockTable.hpp` | `ByteRangeLock`, `LockTableEntry`, `AdvisoryLockTable`, `applyLock`, `releaseProcessLocks` | Split and coalesce intervals keyed by `(subvolumeId, inodeId)`. Add `@satisfies REQ-ID-005-04`. |
| `WP-007-05` | `REQ-ID-005-05` | `include/ironduke/access/SubvolumeQuotaTracker.hpp` | `QuotaLimits`, `QuotaUsage`, `SubvolumeQuotaTracker`, `reserveQuota`, `releaseQuota` | Enforce `refquota` and exclusive `quota`; reject excess with `EDQUOT`. Add `@satisfies REQ-ID-005-05`. |
| `WP-007-06` | `REQ-ID-005-06` | `include/ironduke/access/SpaceReservationGuard.hpp` | `ReservationEntry`, `SpaceReservationGuard`, `canAllocateForSubvolume`, `setReservation` | Shield reserved blocks from unreserved sibling allocations. Add `@satisfies REQ-ID-005-06`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_access_tests` | `REQ-ID-005-01`..`06` | Badge, `DAC`, lock interval, quota, and reservation tests pass. |
| `integration` | `test_access_dac_and_locks` | `REQ-ID-005-02`, `04` | Multi-process advisory lock conflicts clear cleanly on close. |
| `fuzz` | `fuzz_capability_badges` (`libFuzzer` + `ASan`/`UBSan`) | `REQ-ID-005-01` | Zero crashes or bypasses across forged capability badges. |
| `security` | `test_access_no_escalation` | `REQ-ID-005-01`, `02`, `03`, `05`, `06` | Forged badges, `DAC` violations, and quota overflows fail closed. |
| `resilience` | `test_access_reservation_isolation` | `REQ-ID-005-03`, `04`, `05`, `06` | Runaway peer workspace stops at `EDQUOT` preserving reserved space. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/access/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-005-{01..06}.py` | `REQ-ID-005-01`..`06` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/AuthorityAndReservation.tla` | `REQ-ID-005-03`, `06` | `TLC` proves zero unauthorised grants and reservation invariance. |
| Formal Proof (`ESBMC`) | `verification/bmc/AccessControlBmc.cpp` | `REQ-ID-005-01`, `02`, `04`, `05` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid and zero orphan code. |
| Commit Report | `docs/reports/commits/YYYY-MM-DD-phase-007-access.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `system`, `performance`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Badge delegation silently widens subtree rights. | High | Prove `delegated.rights <= parent.rights` in `Z3` and `ESBMC`. |
| Lock splitting overflows fixed advisory lock capacity. | Medium | Check available split slots before mutating any existing interval. |
| Quota counters drift across shared extent clones. | Medium | Track logical referenced bytes separately from exclusive physical blocks. |

## Exit Criteria Checklist

- [x] `SysML` v2 models updated and valid for `REQ-ID-005-01`..`06`.
- [x] All six headers under `include/ironduke/access/` carry `@satisfies` tags.
- [x] Unit, integration, fuzz, security, resilience, and coverage gates pass.
- [x] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass.
- [x] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [x] Phase commit report saved at `docs/reports/commits/2026-12-26-phase-007-access.md`.
