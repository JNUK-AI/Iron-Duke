# Phase 006: Bootable `GPT` Partition, `UEFI` Pre-Kernel Reader, Boot Environments, and `/` Rootfs Handoff

[Back to Plan Index](../PLAN.md) | Previous: [Phase 005](./phase-005.MD) | Next: [Phase 007](./phase-007.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `006` |
| Title | Bootable `GPT` Partition, `UEFI` Pre-Kernel Reader, Boot Environments, and `/` Rootfs Handoff |
| Covered Regions | `R10` |
| Module | `boot` (`include/ironduke/boot/`) |
| Prerequisite Phases | `003`, `005` |
| Assigned Leaf Requirements | `REQ-ID-011-01`, `REQ-ID-011-02`, `REQ-ID-011-03`, `REQ-ID-011-04`, `REQ-ID-011-05`, `REQ-ID-011-06` |
| Status | `COMPLETED` |

## Objective

This phase builds the freestanding read-only pre-kernel boot module `ironduke::boot`. It discovers `CRC32`-validated `Iron Duke` `GPT` partitions and reads `RAID`-resilient `4096 B` blocks through `UEFI`. It selects Boot Environments with automatic fallback, Merkle-verifies kernel artefacts, and packs the `4096 B` `"ironduke.boot"` handoff module.

## Entry Criteria

- Phases `003` and `005` pass `sysml-verify`, `dag`, and all proof gates.
- `DegradedPoolController.hpp` supports read-only degraded access across surviving `RAID` members.
- `VictoriOS` `BootInfo::modules[]` stays untouched at `16` slots (`0 B` `Ring-0` `TCB` growth).

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-011-01` | `REQ-ID-011` | `R10` | The partition locator shall validate GPT header and entry CRC32 checksums before matching the Iron Duke partition type or unique GUID. | `include/ironduke/boot/GptPartitionLocator.hpp` | `unit`, `fuzz`, `security`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-011-02` | `REQ-ID-011` | `R10` | The UEFI block adapter shall translate 512 B or 4096 B firmware block reads into partition-bounded read-only 4096 B filesystem blocks. | `include/ironduke/boot/UefiBlockAdapter.hpp` | `unit`, `integration`, `resilience`, `security`, `coverage`, `ESBMC` |
| `REQ-ID-011-03` | `REQ-ID-011` | `R10` | The boot environment selector shall try the trial or active boot subvolume first and switch automatically to the fallback subvolume on failure. | `include/ironduke/boot/BootEnvironmentSelector.hpp` | `unit`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-011-04` | `REQ-ID-011` | `R10` | The verified boot loader shall load kernel and Ring-3 server images only after every read block passes BLAKE3 Merkle verification. | `include/ironduke/boot/VerifiedBootLoader.hpp` | `unit`, `security`, `resilience`, `system`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-011-05` | `REQ-ID-011` | `R10` | The rootfs handoff codec shall pack the partition GUID, selected subvolume identifier, generation, and BLAKE3 root digest inside one 4096 B BootModule. | `include/ironduke/boot/RootfsHandoffWire.hpp` | `unit`, `fuzz`, `security`, `system`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-011-06` | `REQ-ID-011` | `R10` | Boot RAID-Z1 shard reads shall verify Merkle digests using stripe-derived block identities and positive generations. | `include/ironduke/boot/UefiBlockAdapter.hpp` | `unit`, `integration`, `security`, `coverage`, `Z3`, `ESBMC` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::boot` headers:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-011` and `REQ-ID-011-01`..`05` with `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Add `boot` parts, `UEFI` port contracts, and allowed edges from `raid` and `posix`.
- `models/sysml/ironduke_verification.sysml`: Trace all five leaves to headers, proofs, and tests.

## Implementation Work Packages

Keep every header inside namespace `ironduke::boot` (`MISRA-M23-022`), freestanding with zero host `STL`, and sized within Clean Code limits.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-006-01` | `REQ-ID-011-01` | `include/ironduke/boot/GptPartitionLocator.hpp` | `kIronDukeGptTypeGuid`, `GptPartitionSpan`, `GptLocatorStatus`, `computeCrc32`, `locatePartition` | Validate `GPT` header and array `CRC32` before matching `GUID`. Add `@satisfies REQ-ID-011-01`. |
| `WP-006-02` | `REQ-ID-011-02` | `include/ironduke/boot/UefiBlockAdapter.hpp` | `FirmwareBlockReader`, `UefiBlockAdapter`, `readPartitionBlock` | Translate `512 B` or `4096 B` reads bounded by partition `LBA` span. Add `@satisfies REQ-ID-011-02`. |
| `WP-006-03` | `REQ-ID-011-03` | `include/ironduke/boot/BootEnvironmentSelector.hpp` | `BootEnvPins`, `BootSelection`, `BootEnvironmentSelector`, `selectBootSubvolume` | Prefer one-shot trial, then active, then fallback subvolume. Add `@satisfies REQ-ID-011-03`. |
| `WP-006-04` | `REQ-ID-011-04` | `include/ironduke/boot/VerifiedBootLoader.hpp` | `BootArtefactSpec`, `BootLoadStatus`, `VerifiedBootLoader`, `loadVerifiedArtefact` | Refuse unverified bytes before `kernel.elf` or server execution. Add `@satisfies REQ-ID-011-04`. |
| `WP-006-05` | `REQ-ID-011-05` | `include/ironduke/boot/RootfsHandoffWire.hpp` | `kBootHandoffMagic`, `kBootModuleBytes`, `RootfsHandoffWire`, `encodeHandoff`, `decodeHandoff` | Pack `GUID`, subvolume ID, generation, and root digest in `4096 B`. Add `@satisfies REQ-ID-011-05`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_boot_tests` | `REQ-ID-011-01`..`05` | `GPT`, `UEFI` adapter, `BE` selection, and handoff codec tests pass. |
| `integration` | `test_boot_degraded_raid_read` | `REQ-ID-011-02`, `03`, `04` | Loader reads verified `kernel.elf` from degraded `RAID-1` and `RAID-Z1`. |
| `system` | `test_boot_trial_fallback` | `REQ-ID-011-03`, `04`, `05` | Corrupt trial snapshot triggers automatic fallback and valid handoff. |
| `fuzz` | `fuzz_gpt_and_handoff` (`libFuzzer` + `ASan`/`UBSan`) | `REQ-ID-011-01`, `05` | Zero crashes across hostile `GPT` tables and handoff payloads. |
| `security` | `test_boot_tamper_rejection` | `REQ-ID-011-01`, `02`, `04`, `05` | Single flipped bit in `kernel.elf` rejects boot before jump. |
| `resilience` | `test_boot_missing_fallback_fails_closed` | `REQ-ID-011-02`, `03`, `04` | Exhausted boot environments halt cleanly with explicit status. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/boot/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-011-{01,03,04,05}.py` | `REQ-ID-011-01`, `03`, `04`, `05` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/BootEnvFallback.tla` | `REQ-ID-011-03` | `TLC` proves trial-to-active-to-fallback state progression. |
| Formal Proof (`ESBMC`) | `verification/bmc/BootLoaderBmc.cpp` | `REQ-ID-011-01`, `02`, `04`, `05` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid and zero orphan code. |
| Commit Report | `docs/reports/commits/YYYY-MM-DD-phase-006-boot.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `performance`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Malformed `GPT` entry array overflows partition bounds. | High | Validate `CRC32` and checked `LBA` span arithmetic inside `ESBMC`. |
| Pre-kernel loader writes accidentally to boot media. | High | Expose strictly `const` read-only methods in `UefiBlockAdapter.hpp`. |
| Trial boot loop repeats forever after upgrade failure. | Medium | Model bounded selection order in `BootEnvFallback.tla`. |

## Exit Criteria Checklist

- [x] `SysML` v2 models updated and valid for `REQ-ID-011-01`..`05`.
- [x] All five headers under `include/ironduke/boot/` carry `@satisfies` tags.
- [x] Unit, integration, system, fuzz, security, resilience, and coverage gates pass.
- [x] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass.
- [x] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [x] Phase commit report saved at `docs/reports/commits/2026-12-26-phase-006-boot.md`.
