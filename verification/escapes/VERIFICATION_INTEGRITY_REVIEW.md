# Verification Integrity Review and Vanguard Hardening Record

- **Project:** `ironduke`
- **Environment:** `native-linux-x86_64` and offline OCI `ghcr.io/jnuk-ai/victorios-ci@sha256:ac475aa119d146a9db7df2de11e41e13cce82f4e142c2bb46a71947ec5129009`
- **Linked escapes:** `ESC-ID-2026-001` through `ESC-ID-2026-015` and `ESC-ID-2027-001` through `ESC-ID-2027-006` (all `21` closed)
- **Review date:** `2027-01-02`

## 1. Verification Integrity Review

### `verdict`

**`PASS`** — All `12` 2026 audit findings (`FIND-ID-2026-001` through `FIND-ID-2026-012`), all `7` 2027 audit findings (`FIND-ID-2027-001` through `FIND-ID-2027-007`), and all `21` escape records (`ESC-ID-2026-001`..`015` and `ESC-ID-2027-001`..`006`) are remediated, regression-tested, formally verified, and closed. Four Vanguard detectors were hardened with paired positive and negative unit tests.

### `vacuity_risks` (Resolved)

- **Dead formal enum domains (`ESC-ID-2026-015`):** Removed `18` dead unreferenced `SMT` enum tuples and `2` unused `TLA+` listings. All `75` active `Z3` `SMT` scripts constrain their enum domains inside solver assertions (`unsat`, `sat`, mutant `sat`), including full `PathStatus` and `UefiReadStatus` coverage in `REQ-ID-004-11.py` and `REQ-ID-011-06.py`.
- **Divergent formal models (`ESC-ID-2026-003`, `ESC-ID-2026-015`):** Fixed `verification/smt/REQ-ID-009-04.py` (`other_readers = active_readers - If(self_holds_read, 1, 0)`), `verification/smt/REQ-ID-012-01.py` (`max_gen` filtering), `verification/smt/REQ-ID-012-04.py` (constant-divisor linear integer arithmetic over pool widths `2..16`), and all `4` `TLA+` models (`RaidPoolResilver.tla`, `SnapshotAndWorkspaceCommit.tla`, `SuperblockCheckpoint.tla`, `SmpServerLifecycle.tla`).
- **Leaf requirement fan-out (`ESC-ID-2026-015`, `ESC-ID-2027-001..003`, `ESC-ID-2026-012`):** Added `11` model-first audit leaf requirements (`REQ-ID-002-08`, `REQ-ID-003-08`, `REQ-ID-003-09`, `REQ-ID-003-10`, `REQ-ID-004-10`, `REQ-ID-004-11`, `REQ-ID-005-07`, `REQ-ID-007-08`, `REQ-ID-010-06`, `REQ-ID-010-07`, `REQ-ID-011-06`) alongside earlier R5/R5.1 leaves (`REQ-ID-001-08`, `REQ-ID-003-07`, `REQ-ID-004-09`). Every requirement stays within `max_symbols_per_leaf = 10` (`99` traced requirements, `658` symbols, `0` orphans, `0` component mismatches).
- **Architectural port binding (`ESC-ID-2026-005`):** Restored full `ipcDeps` and `cliDeps` in `models/sysml/ironduke_architecture.sysml`, added `IronDukeCtlApp`, and wired all `22` port pairs with matching conjugated `~PortType` connections.

### `masked_failures` (Resolved)

- **Suppression cap eliminated (`ESC-ID-2026-001`, `ESC-ID-2026-004`):** Removed every `MISRA-M23-039` void-cast suppression across `include/` and `src/` and lowered `max_clean_allow_per_rule = { "MISRA-M23-039" = 0 }` in `vanguard.toml` and `verification/assurance_debt.json`.
- **Retired `BMC` symbol waivers (`ESC-ID-2026-001`, `ESC-ID-2026-015`):** Retired `14` `bmc_mutator_symbol_waivers` (`64 -> 50`) in lockstep with `verification/assurance_debt.json` and exercised their symbols inside `AccessControlBmc.cpp`, `CasTensorBmc.cpp`, `CliRouterBmc.cpp`, `CowEngineBmc.cpp`, `IpcProtocolBmc.cpp`, `PosixNamespaceBmc.cpp`, and `WorkspaceStreamBmc.cpp`.
- **Expanded mutation coverage (`ESC-ID-2026-004..013`, `ESC-ID-2027-001..004`):** Expanded `resilience_audit_mutation` from `5` to `10` strict source mutants (`sandbox_skip_stored_key_check`, `authority_fail_open_on_cycle`, `path_drop_subvol_stack_restore`, `boot_raidz1_wrong_shard_block_id`, `cli_allow_cmd_after_parse_error`, `scrubber_skip_metadata_guard`, `raid_skip_stale_gen_filter`, `batch_skip_abort_callback`, `boot_skip_root_digest_check`, `merkle_diff_skip_gen_check`) alongside `resilience_stream_mutation` (`8` strict mutants).
- **Live backends and `src/` coverage (`ESC-ID-2026-005`, `ESC-ID-2027-004`):** Wired `src/irondukectl/main.cpp` and `SmpServerDispatcher` to live storage backends, guarded `openImageAdapter` behind `parseError` checks with `64`-bit `fseeko`/`ftello` and `fsync` barriers, and added `src/` to `code_standards.cpp_roots`, `format.targets`, `ste100.comment_targets`, and `doxygen.project_roots`.

### `missing_controls` (Resolved)

- **Root digests and boot identity checks (`ESC-ID-2026-006`, `ESC-ID-2026-012`):** Extended `SuperblockHeader` to `160 B` (`3 x 32 B` `BLAKE3` root digests), enforced `totalBlocks`, `nodeBlockIdx`, `generation`, and digest equality in `VerifiedBootLoader`, bound kernel subvolume and kind in `BootEnvironmentSelector`, and aligned `UefiBlockAdapter::verifyRaidZ1TargetShard` with stripe-derived `shardBlockId = stripeIndex * 2 + targetDataShard` and `generation > 0`.
- **Capability, confinement, and portal guards (`ESC-ID-2027-001`, `ESC-ID-2027-002`, `ESC-ID-2027-003`):** Enforced stored `badgeVerifyKey` authentication in `AgentWorkspaceSandbox::stageBranchEdit`, ordered MAC authentication ahead of subtree checks with fail-closed cycle/missing/orphan guards in `AuthorityGate`, added parallel `subvolStack` restoration on `".."` walks in `PathResolver`, and returned `PortalCycle` on depth exhaustion in `SubvolumePortal`.
- **Scrubber metadata protection (`ESC-ID-2026-007`):** Enforced upfront `deriveVolumeGeometry`, `validateParityConfig`, aliased physical block rejection, and `isMetadataProtectedBlock` checks in `OnlineScrubber::scrubBatchOnDevice`.
- **Stateful differential fuzzing (`ESC-ID-2026-008..014`, `ESC-ID-2027-005..006`):** Hardened all `19/19` `libFuzzer` targets (`5000` runs each with `ASan`, `UBSan`, and `unsigned-integer-overflow`, including `7` stateful differential targets).

### `limitations`

- Fifty `bmc_mutator_symbol_waivers` and one `bmc_mutator_waivers` entry (`include/ironduke/security/MerkleVerifier.hpp`) remain explicitly tracked with owner `ironduke-maintainers` and review date `2027-06-30` in `verification/assurance_debt.json` (`57` total debt items, `0` blockers). Each remaining waiver covers full-block `4096 B` cryptographic or multi-level `B+tree` loops that exceed the `180 s` `ESBMC` timeout.
- `DiskSubstrateBmc.cpp` keeps `validateBlockIndex`, `encodeBlockIndexLe64`/`decodeBlockIndexLe64`, `validateSuperblockFields` (all `7` fields), and all `checked*` arithmetic fully symbolic, while using a concrete `160 B` header round-trip fixture to avoid quadratic `Z3` `QF_ABV` array-store blow-up.
- `CliRouterBmc.cpp` uses `// @esbmc-no-irep2-adjust` to avoid an `ESBMC 8.9` `--clang-cpp-irep2-adjust-only` false positive on `DiagnosticRecord`'s implicit struct padding.
- All `21` escape records are classified `pre_release` (`state = "closed"`, `disposition = "fixed"`).

---

## 2. Hardened Vanguard Detectors (`tools/vanguard`)

- **`tools/vanguard/vanguard/proof_hygiene.py`:** `_extract_active_py_text` and `_extract_active_tla_text` strip Python docstrings, comments, dead literal/container assignments, and unreferenced `TLA+` comments/operators before formal enum coverage auditing (preserving unreferenced constraint expressions).
- **`tools/vanguard/vanguard/dag_check.py`:** `_validate_port_bindings` and `_check_composition_bindings` validate single-line and multi-line `part def` blocks, enforce that every composed port is bound, reject portless specs with zero bindings, and verify base port type compatibility modulo conjugation (`~`).
- **`tools/vanguard/vanguard/sanitisers_check.py`:** `_check_target_module_calls` requires active calls to functions declared in `<mod>/` headers and flags unused project `#include` directives in stateful differential fuzzers.
- **`tools/vanguard/vanguard/code_standards.py`:** `_missing_src_gate_names` verifies that `src/` entrypoints are configured across `code_standards.cpp_roots`, `format.targets`, `ste100.comment_targets`, and `doxygen.project_roots`.

---

## 3. 2027-01-02 Audit Coordinated Finding Register

| `finding_id` | `severity` | `evidence_status` | `violated_obligation` | `first_failed_layer` | `owner` | `project_action` | `prevention_action` | `next_check` | `record_ref` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `FIND-ID-2027-001` | `critical` | `confirmed_escape` | `REQ-ID-007-05` | `ESC-TEST` | `ironduke-maintainers` | Compare caller `badgeKey` against stored `badgeVerifyKey` in `stageBranchEdit` | Added `REQ-ID-007-08` `Z3` proof, regression test, and `sandbox_skip_stored_key_check` mutant | `resilience_audit_mutation` | `ESC-ID-2027-001` |
| `FIND-ID-2027-002` | `critical` | `confirmed_escape` | `REQ-ID-005-03` | `ESC-PROOF` | `ironduke-maintainers` | Authenticate badges first, match subvolume IDs, and fail closed on cycles/missing/orphan inodes | Added `REQ-ID-005-07` `Z3` proof, regression test, and `authority_fail_open_on_cycle` mutant | `resilience_audit_mutation` | `ESC-ID-2027-002` |
| `FIND-ID-2027-003` | `high` | `confirmed_escape` | `REQ-ID-004-05` | `ESC-MODEL` | `ironduke-maintainers` | Add parallel `subvolStack`, propagate `PortalCycle`, and enforce symlink trailing slashes | Added `REQ-ID-004-11` `Z3` proof, regression test, and `path_drop_subvol_stack_restore` mutant | `resilience_audit_mutation` | `ESC-ID-2027-003` |
| `FIND-ID-2027-004` | `high` | `confirmed_escape` | `REQ-ID-011-02` | `ESC-TEST` | `ironduke-maintainers` | Derive `RAID-Z1` `shardBlockId` from `stripeIndex` and reject `generation == 0` | Added `REQ-ID-011-06` `Z3` proof, non-zero subvolume test, and `boot_raidz1_wrong_shard_block_id` mutant | `resilience_audit_mutation` | `ESC-ID-2026-012` |
| `FIND-ID-2027-005` | `high` | `confirmed_escape` | `REQ-ID-010-01` | `ESC-TEST` | `ironduke-maintainers` | Freeze `out.command` on parse errors/duplicates, check before `openImageAdapter`, add `fseeko`/`fsync` | Added regression test and `cli_allow_cmd_after_parse_error` strict mutant | `resilience_audit_mutation` | `ESC-ID-2027-004` |
| `FIND-ID-2027-006` | `high` | `confirmed_escape` | `REQ-ID-012-05` | `ESC-BOUND` | `ironduke-maintainers` | Add count, enum, padding, null-byte, overflow, and `volatileZero` guards across 10 modules | Added regression tests across 7 host suites under `ASan`/`UBSan`/`unsigned-integer-overflow` | `fuzz_sanitisers` | `ESC-ID-2027-005` |
| `FIND-ID-2027-007` | `high` | `confirmed_escape` | `REQ-ID-007-07` | `ESC-TEST` | `ironduke-maintainers` | Fix `ShadowBTree`, shadow `renameEntry`, `CasDeduplicator`, `receiveSnapshotStream`, `VolumeFormatter`, and `ServerLifecycle` rollback/state bugs | Added error-revert and state regression tests; cleared `80%`/`60%` `gcov` floors on every file | `coverage_gcov` | `ESC-ID-2027-006` |

---

## 4. Toolchain Upgrade Assessment (`verification/toolchain.lock` OCI Alignment)

### Identity

- **Prior lock revision:** `c27018cf5917aae21664739e738726d4321ba015` (native `.cache/verify-tools/` paths)
- **Candidate OCI digest:** `ghcr.io/jnuk-ai/victorios-ci@sha256:ac475aa119d146a9db7df2de11e41e13cce82f4e142c2bb46a71947ec5129009` (`4d5de037f207`, `${VANGUARD_TOOLS_DIR}` portable paths)
- **Verifier revision:** `a53b90a492dad645845c2e54808e5e7865aa6feb`
- **Recommendation:** **`REVIEW_FOR_PROMOTION`**

### Tool Digests (Retained Prior Rollback Digests vs Candidate Digests)

| Tool | Prior Version | Prior `SHA-256` (Retained Rollback) | Candidate Version | Candidate `SHA-256` |
| :--- | :--- | :--- | :--- | :--- |
| `clang` / `clangxx` | `22.1.8 (Fedora 22.1.8-4.fc44)` | `4ea85504401d9f5c05109d6cb05778b241aa8d56fde1da2e5bc7ba46cffd44f5` | `22.1.8 (Fedora 22.1.8-4.fc44)` | `4ea85504401d9f5c05109d6cb05778b241aa8d56fde1da2e5bc7ba46cffd44f5` |
| `syster` | `0.5.1-alpha` | `73f5125181fbfd92a3ec5fa3182bf12d068548b92e8043ae2b89833ce755a5d8` | `0.5.1-alpha` | `8c38a1ee63466dacdef4ed36bad4c21da5c3b8415e8f072f9497d94c5bcb3ab5` |
| `z3` | `5.5.0` | `74541024aa7bf6c883d5ea5881e441679adef8fae60ea7665ce53bf922009373` | `4.13.4` | `89456c35d2deb579a6a73f012d366148baa54d750f547069b89d86ee616d89cb` |
| `esbmc` | `8.9.0` | `6207f6462ba081245d54c539dbf1b428da430edd8b88c8f090328c2822912594` | `8.9.0` | `6207f6462ba081245d54c539dbf1b428da430edd8b88c8f090328c2822912594` |
| `tlc` | `2026.12.16.022133` | `b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7` | `2.19` | `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88` |

### Proof & Gate Outcome Comparison

- **Rule verdicts:** `code-standards` `0` findings on both host and OCI (`clang 22.1.8` AST backend).
- **Proof outcomes:** `75/75` `Z3` `SMT` scripts (`REQ-ID-012-04.py` reformulated to constant-divisor `LIA` so `Z3 4.13.4` solves all widths `2..16` cleanly instead of timing out on symbolic `QF_NIA` modulo), `12/12` `TLA+`/`TLC` models, and `13/13` `ESBMC` harnesses + `VANGUARD_VACUITY_PROBE` passed offline (`0` `FAIL`, `0` `INCONCLUSIVE`, `0` `TIMEOUT`).
- **Compiler parity:** Updated `FileStreamIo::preadStream` to a single block-boundary-cached loop so both Debian `GCC 14.2.0` and Fedora 44 `GCC 16.2.1` (`-O3 -Werror`) build cleanly with zero warnings.
- **Rollback readiness:** All prior `SHA-256` digests remain recorded above for immediate rollback if a native `.cache/verify-tools/` environment is restored.
