# Verification Integrity Review and Vanguard Hardening Record

- **Project:** `ironduke`
- **Environment:** `native-linux-x86_64`
- **Linked escapes:** `ESC-ID-2026-001` through `ESC-ID-2026-015` (all `15` closed)
- **Review date:** `2026-12-28`

## 1. Verification Integrity Review

### `verdict`

**`PASS`** — All `12` audit findings (`FIND-ID-2026-001` through `FIND-ID-2026-012`) and all `15` escape records (`ESC-ID-2026-001` through `ESC-ID-2026-015`) are remediated, regression-tested, formally verified, and closed. Four Vanguard detectors were hardened with paired positive and negative unit tests.

### `vacuity_risks` (Resolved)

- **Dead formal enum domains (`ESC-ID-2026-015`):** Removed `18` dead unreferenced `SMT` enum tuples and `2` unused `TLA+` listings. All `71` active `Z3` `SMT` scripts constrain their enum domains inside solver assertions (`unsat`, `sat`, mutant `sat`).
- **Divergent formal models (`ESC-ID-2026-003`, `ESC-ID-2026-015`):** Fixed `verification/smt/REQ-ID-009-04.py` (`other_readers = active_readers - If(self_holds_read, 1, 0)`), `verification/smt/REQ-ID-012-01.py` (`max_gen` filtering), and all `4` `TLA+` models (`RaidPoolResilver.tla`, `SnapshotAndWorkspaceCommit.tla`, `SuperblockCheckpoint.tla`, `SmpServerLifecycle.tla`).
- **Leaf requirement fan-out (`ESC-ID-2026-015`):** Added `7` model-first leaf requirements (`REQ-ID-002-08`, `REQ-ID-003-08`, `REQ-ID-003-09`, `REQ-ID-003-10`, `REQ-ID-004-10`, `REQ-ID-010-06`, `REQ-ID-010-07`) with dedicated non-vacuous `Z3` `SMT` scripts. Every requirement stays within `max_symbols_per_leaf = 10` (`95` traced requirements, `0` orphans, `0` component mismatches).
- **Architectural port binding (`ESC-ID-2026-005`):** Restored full `ipcDeps` and `cliDeps` in `models/sysml/ironduke_architecture.sysml`, added `IronDukeCtlApp`, and wired all `22` port pairs with matching conjugated `~PortType` connections.

### `masked_failures` (Resolved)

- **Suppression cap eliminated (`ESC-ID-2026-001`, `ESC-ID-2026-004`):** Removed every `MISRA-M23-039` void-cast suppression across `include/` and `src/` and lowered `max_clean_allow_per_rule = { "MISRA-M23-039" = 0 }` in `vanguard.toml` and `verification/assurance_debt.json`.
- **Retired `BMC` symbol waivers (`ESC-ID-2026-001`, `ESC-ID-2026-015`):** Retired `14` `bmc_mutator_symbol_waivers` (`64 -> 50`) in lockstep with `verification/assurance_debt.json` and exercised their symbols inside `AccessControlBmc.cpp`, `CasTensorBmc.cpp`, `CliRouterBmc.cpp`, `CowEngineBmc.cpp`, `IpcProtocolBmc.cpp`, and `PosixNamespaceBmc.cpp`.
- **Expanded mutation coverage (`ESC-ID-2026-004`, `ESC-ID-2026-006`, `ESC-ID-2026-007`, `ESC-ID-2026-011`, `ESC-ID-2026-013`):** Added `resilience_audit_mutation` (`5` strict source mutants targeting `OnlineScrubber`, `VdevPoolTopology`, `TransactionBatch`, `VerifiedBootLoader`, and `MerkleTreeDiff`) alongside `resilience_stream_mutation` (`8` strict mutants).
- **Live backends and `src/` coverage (`ESC-ID-2026-005`):** Wired `src/irondukectl/main.cpp` and `SmpServerDispatcher` to live storage backends and added `src/` to `code_standards.cpp_roots`, `format.targets`, `ste100.comment_targets`, and `doxygen.project_roots`.

### `missing_controls` (Resolved)

- **Root digests and boot identity checks (`ESC-ID-2026-006`, `ESC-ID-2026-012`):** Extended `SuperblockHeader` to `160 B` (`3 x 32 B` `BLAKE3` root digests), enforced `totalBlocks`, `nodeBlockIdx`, `generation`, and digest equality in `VerifiedBootLoader`, bound kernel subvolume and kind in `BootEnvironmentSelector`, and aligned `UefiBlockAdapter` `RAID-Z1` rotation and Merkle verification.
- **Scrubber metadata protection (`ESC-ID-2026-007`):** Enforced upfront `deriveVolumeGeometry` and `isMetadataProtectedBlock` checks in `OnlineScrubber::scrubBatchOnDevice`.
- **Stateful differential fuzzing (`ESC-ID-2026-008`, `ESC-ID-2026-009`, `ESC-ID-2026-010`, `ESC-ID-2026-011`, `ESC-ID-2026-013`, `ESC-ID-2026-014`):** Added `FuzzCowStatefulDiff.cpp` and strengthened `FuzzIpcStatefulDiff.cpp`, `FuzzCliArgsAndTar.cpp`, `FuzzWorkspaceStatefulDiff.cpp`, `FuzzPosixStatefulDiff.cpp`, `FuzzSecurityStatefulDiff.cpp`, and `FuzzRaidStatefulDiff.cpp` (`19/19` `libFuzzer` targets at `5000` runs each with `ASan`, `UBSan`, and `unsigned-integer-overflow`).

### `limitations`

- Fifty `bmc_mutator_symbol_waivers` and one `bmc_mutator_waivers` entry (`include/ironduke/security/MerkleVerifier.hpp`) remain explicitly tracked with owner `ironduke-maintainers` and review date `2027-06-30` in `verification/assurance_debt.json`. Each remaining waiver covers full-block `4096 B` cryptographic or multi-level `B+tree` loops that exceed the `180 s` `ESBMC` timeout.
- `DiskSubstrateBmc.cpp` keeps `validateBlockIndex`, `encodeBlockIndexLe64`/`decodeBlockIndexLe64`, `validateSuperblockFields` (all `7` fields), and all `checked*` arithmetic fully symbolic, while using a concrete `160 B` header round-trip fixture to avoid quadratic `Z3` `QF_ABV` array-store blow-up.
- `CliRouterBmc.cpp` uses `// @esbmc-no-irep2-adjust` to avoid an `ESBMC 8.9` `--clang-cpp-irep2-adjust-only` false positive on `DiagnosticRecord`'s implicit struct padding.
- All `15` escape records are classified `pre_release` (`state = "closed"`, `disposition = "fixed"`).

---

## 2. Hardened Vanguard Detectors (`tools/vanguard`)

- **`tools/vanguard/vanguard/proof_hygiene.py`:** `_extract_active_py_text` and `_extract_active_tla_text` strip Python docstrings, comments, dead literal/container assignments, and unreferenced `TLA+` comments/operators before formal enum coverage auditing (preserving unreferenced constraint expressions).
- **`tools/vanguard/vanguard/dag_check.py`:** `_validate_port_bindings` and `_check_composition_bindings` validate single-line and multi-line `part def` blocks, enforce that every composed port is bound, reject portless specs with zero bindings, and verify base port type compatibility modulo conjugation (`~`).
- **`tools/vanguard/vanguard/sanitisers_check.py`:** `_check_target_module_calls` requires active calls to functions declared in `<mod>/` headers and flags unused project `#include` directives in stateful differential fuzzers.
- **`tools/vanguard/vanguard/code_standards.py`:** `_missing_src_gate_names` verifies that `src/` entrypoints are configured across `code_standards.cpp_roots`, `format.targets`, `ste100.comment_targets`, and `doxygen.project_roots`.
