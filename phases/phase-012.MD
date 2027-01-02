# Phase 012: Operator Tooling (`irondukectl`), Accessibility, Fault-Injection Conformance, and Zero-Waiver Release

[Back to Plan Index](../PLAN.md) | Previous: [Phase 011](./phase-011.MD) | Next: None

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `012` |
| Title | Operator Tooling (`irondukectl`), Accessibility, Fault-Injection Conformance, and Zero-Waiver Release |
| Covered Regions | `R9` |
| Module | `cli` (`include/ironduke/cli/`) |
| Prerequisite Phases | `011` |
| Assigned Leaf Requirements | `REQ-ID-010-01`, `REQ-ID-010-02`, `REQ-ID-010-03`, `REQ-ID-010-04`, `REQ-ID-010-05`, `REQ-ID-010-06`, `REQ-ID-010-07` |
| Status | `COMPLETED` |

## Objective

This final phase delivers the unified operator tool `irondukectl` (`ironduke::cli`), rootless boot-image formatting, accessible plain-text British English diagnostics, deterministic exit codes, and end-to-end fault-injection conformance. It closes all `11` `Vanguard` testing disciplines with zero waivers and verifies `QEMU` `OVMF` boot on `VictoriOS`.

## Entry Criteria

- Phases `001` through `011` pass `sysml-verify`, `dag`, `code-standards`, and formal proofs.
- `ironduke.elf` and `ironduke::boot` integrate cleanly with `VictoriOS` image build scripts.
- All `68` preceding leaf requirements are implemented and verified.

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-010-01` | `REQ-ID-010` | `R9` | The command router shall dispatch irondukectl administration subcommands alongside help and version flags printing the MIT licence notice. | `include/ironduke/cli/CommandRouter.hpp` | `usability`, `smoke`, `unit`, `coverage`, `ESBMC` |
| `REQ-ID-010-02` | `REQ-ID-010` | `R9` | The volume formatter shall initialise new Iron Duke images and populate bootable root subvolumes offline from directories or TAR archives without root privileges. | `include/ironduke/cli/VolumeFormatter.hpp` | `system`, `integration`, `smoke`, `unit`, `coverage` |
| `REQ-ID-010-03` | `REQ-ID-010` | `R9` | The diagnostic formatter shall emit plain-text British English metric SI messages respecting NO_COLOR and --no-colour flags alongside deterministic JSON output. | `include/ironduke/cli/AccessibleDiagnostics.hpp` | `accessibility`, `usability`, `unit`, `coverage`, `Z3` |
| `REQ-ID-010-04` | `REQ-ID-010` | `R9` | The exit classifier shall map success, usage, integrity, conflict, and storage fault outcomes deterministically onto exit codes 0 through 4. | `include/ironduke/cli/ExitCodeClassifier.hpp` | `usability`, `smoke`, `unit`, `coverage`, `Z3` |
| `REQ-ID-010-05` | `REQ-ID-010` | `R9` | The conformance runner shall verify torn-write recovery, Reed-Solomon repair, tamper rejection, snapshot replication, and boot fallback within 64 MB RSS. | `include/ironduke/cli/FaultConformanceRunner.hpp` | `system`, `resilience`, `security`, `performance`, `integration`, `coverage` |
| `REQ-ID-010-06` | `REQ-ID-010` | `R9` | The volume formatter shall parse TAR headers strictly, rejecting invalid octal sizes, absolute paths, and oversized inline payloads. | `include/ironduke/cli/VolumeFormatter.hpp` | `unit`, `integration`, `coverage`, `Z3` |
| `REQ-ID-010-07` | `REQ-ID-010` | `R9` | The volume formatter shall persist TAR file payloads exceeding 256 B into allocated 4096 B device extents. | `include/ironduke/cli/VolumeFormatter.hpp` | `unit`, `integration`, `coverage`, `Z3` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::cli` headers:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-010` and `REQ-ID-010-01`..`05` with `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Complete `cli` parts and close the full `12`-module `DAG`.
- `models/sysml/ironduke_verification.sysml`: Complete all `73` leaf traces with zero temporary waivers.

## Implementation Work Packages

Keep every header inside namespace `ironduke::cli` (`MISRA-M23-022`), within `<= 800` lines, and within Clean Code limits.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-012-01` | `REQ-ID-010-01` | `include/ironduke/cli/CommandRouter.hpp` | `CliCommand`, `ParsedArgs`, `CommandRouter`, `parseArgs`, `dispatchCommand` | Route `mkfs`, `subvol`, `snapshot`, `send`/`recv`, `scrub`, `workspace`, `provenance`, `vector`, `bootenv`. Add `@satisfies REQ-ID-010-01`. |
| `WP-012-02` | `REQ-ID-010-02` | `include/ironduke/cli/VolumeFormatter.hpp` | `FormatOptions`, `VolumeFormatter`, `formatImage`, `populateFromTar`, `populateFromDirectory` | Create bootable images rootlessly with `GPT` and Boot Environments. Add `@satisfies REQ-ID-010-02`. |
| `WP-012-03` | `REQ-ID-010-03` | `include/ironduke/cli/AccessibleDiagnostics.hpp` | `OutputMode`, `DiagnosticRecord`, `AccessibleDiagnostics`, `renderPlainText`, `renderJson` | Honour `NO_COLOR` and `--no-colour`; format British English `SI` text. Add `@satisfies REQ-ID-010-03`. |
| `WP-012-04` | `REQ-ID-010-04` | `include/ironduke/cli/ExitCodeClassifier.hpp` | `IronDukeExitCode`, `classifyOutcome`, `exitCodeLabel` | Map outcomes strictly onto exit codes `0`, `1`, `2`, `3`, and `4`. Add `@satisfies REQ-ID-010-04`. |
| `WP-012-05` | `REQ-ID-010-05` | `include/ironduke/cli/FaultConformanceRunner.hpp` | `ConformanceSuite`, `ConformanceReport`, `FaultConformanceRunner`, `runAllChecks` | Execute power-loss, bit-rot, tamper, stream, and fallback tests within `64 MB`. Add `@satisfies REQ-ID-010-05`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_cli_tests` | `REQ-ID-010-01`..`05` | Router, formatter, diagnostics, exit classifier, and runner tests pass. |
| `smoke` | `irondukectl --help`, `--version`, `mkfs` | `REQ-ID-010-01`, `02`, `04` | Prints `MIT` licence notice and returns exit code `0`. |
| `integration` | `test_cli_tar_to_boot_image` | `REQ-ID-010-02`, `05` | Rootless `TAR` import yields valid bootable `GPT` `Iron Duke` image. |
| `system` | `test_qemu_ovmf_ironduke_boot` | `REQ-ID-010-02`, `05` | `QEMU` + `OVMF` boots `VictoriOS` directly off `Iron Duke` `/` rootfs. |
| `fuzz` | Full `libFuzzer` regression suite | Phases `001`..`012` | Zero crashes across all wire, path, `GPT`, crypto, and `IPC` fuzzers. |
| `performance` | `FaultConformanceRunner` `RSS` budget check | `REQ-ID-010-05` | Peak `RSS` stays at or below `64 MB` throughout suite execution. |
| `security` | `FaultConformanceRunner` tamper suite | `REQ-ID-010-05` | Modified blocks, tags, badges, and chain records fail closed cleanly. |
| `resilience` | `FaultConformanceRunner` power-loss and `RAID` suite | `REQ-ID-010-05` | Torn writes, `RAID-Z3` drops, and boot fallbacks pass cleanly. |
| `usability` | `cli_ux_a11y` usability probe | `REQ-ID-010-01`, `03`, `04` | Help text, errors, and exit codes `0..4` stay consistent. |
| `accessibility` | `cli_ux_a11y` monochrome probe | `REQ-ID-010-03` | `NO_COLOR=1` and `--no-colour` emit zero escape sequences. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All `73` leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | All docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | Entire codebase | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-010-{03,04}.py` | `REQ-ID-010-03`, `04` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`ESBMC`) | `verification/bmc/CliRouterBmc.cpp` | `REQ-ID-010-01` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All `73` leaves | Zero orphan code, zero waivers, `11/11` disciplines green. |
| Commit Report | `docs/reports/commits/YYYY-MM-DD-phase-012-release.md` | Release commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Phase `012` retires every temporary phase-progression note and closes all `11` `Vanguard` testing disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Host image builder drifts from `VictoriOS` runtime layout. | High | Share the exact `include/ironduke/` headers across both host and `Ring-3`. |
| Monochrome output leaks terminal escape sequences to screen readers. | Medium | Test `NO_COLOR=1` and `--no-colour` inside automated `cli_ux_a11y` checks. |
| Conformance runner exceeds `64 MB` `RSS` on large `RAID-Z3` images. | Medium | Stream test blocks through bounded `4 MB` buffers and sparse image files. |

## Exit Criteria Checklist

- [ ] `SysML` v2 models validate all `12` parents and `73` leaves with zero orphans.
- [ ] Every header under `include/ironduke/cli/` carries `@satisfies` tags.
- [ ] `irondukectl --version` prints the `MIT License` (`Copyright (c) 2026 Jonathan Noble`).
- [ ] All `11` `Vanguard` testing disciplines pass with zero waivers.
- [ ] `QEMU` + `OVMF` boots `VictoriOS` directly off an `Iron Duke` `GPT` partition.
- [ ] `dag`, `ste100`, `code-standards`, `test-matrix`, and `sysml-verify` pass with exit code `0`.
- [ ] Release commit report saved at `docs/reports/commits/YYYY-MM-DD-phase-012-release.md`.
