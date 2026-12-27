# Verification Integrity Review and Candidate Vanguard Rule Decisions

- **Project:** `ironduke`
- **Observed revision:** `c431582e62560e518f19dadb0959b4938a972d4a`
- **Vanguard revision:** `e265fb2cd6ad5988b3ef773fd94f8b63da7c6dc3`
- **Environment:** `native-linux-x86_64`
- **Linked escapes:** `ESC-ID-2026-001` through `ESC-ID-2026-008`

## 1. Verification Integrity Review

### `verdict`

**`BLOCK`** — Current green runs of `dag`, `code-standards`, `sysml-verify`, `escape-check`, and `assurance-debt` do not substantiate correctness or completeness across all `12` Iron Duke modules. Eight reproduced pre-release escape classes (`7` critical, `1` high) bypassed every active Vanguard gate.

### `vacuity_risks`

- **Recycled leaf `SMT` proofs (`ESC-ID-2026-002`):** `REQ-ID-003-07` (`VerifyUncommittedExtentRollback`) cites only `verification/smt/REQ-ID-003-03.py`, which models quarantine draining and contains zero tokens for `reclaim`, `entryCount`, or `abort`. `REQ-ID-004-04` and `REQ-ID-004-09` similarly share `verification/smt/REQ-ID-004-04.py`, which covers only `AllocStatus` translation and assumes at most `1` allocated block.
- **Divergent formal abstractions (`ESC-ID-2026-003`):**
  - `verification/smt/REQ-ID-009-04.py` omits `LockRank::CheckpointFlush`, masking concurrent acquisition of `CheckpointFlush` alongside `CommitExclusive`.
  - `verification/smt/REQ-ID-004-03.py` asserts `is_inline => file_len <= 256`, which `FileExtentMap::truncateExtentMap(map, 5000)` violates.
  - `verification/smt/REQ-ID-004-07.py` models injective `st_dev = 1000000 + sub_id`, whereas `SubvolumePortal.hpp` truncates a `BLAKE3` hash to `48` bits.
  - `verification/smt/REQ-ID-008-05.py` ignores Newton-Raphson convergence; `VectorQuantiser::quantiseNormalised([1e20, 0...], 64, q)` returns `QuantStatus::Ok` with `q.values[0] = 0`.
  - `verification/tla/CowQuarantineBatch.tla` models free space as mathematical set union, masking forward-order `abortBatch` tracking-slot leaks (`entryCount = 255`, `BatchStatus::TableFull` with zero active blocks).
  - `verification/tla/SmpServerLifecycle.tla` omits `SuperblockHeader` fields, `Faulted`, `CheckpointFlush`, and shutdown generation updates.
- **Decorative architectural modelling (`ESC-ID-2026-005`):** `models/sysml/ironduke_architecture.sysml` defines `22` `port def` declarations with `0` `connect`, `flow`, or `interface` bindings. `IronDukeOps` in `models/sysml/abi/ironduke_protocol.sysml` has no `[[abi.constants]]` binding in `vanguard.toml`.

### `masked_failures`

- **Untracked proof and sanitiser waivers (`ESC-ID-2026-001`):** `assurance-debt` reports `0 item(s), blockers=0` while `vanguard.toml` holds:
  - `64` entries in `bmc_mutator_symbol_waivers` (shielding `TypedAttributeCodec::decodeAttribute`, `VolumeFormatter::populateFromTar`, `ShadowBTree::insertShadow`, `ShadowBTree::removeShadow`, `SharedBufferCodec::decodeFrame`, `VerifiedBootLoader::resolveBootSuperblockAndRoot`, and `VectorSimilarityIndex::insertVector`).
  - `1` entry in `bmc_mutator_waivers` (`include/ironduke/security/MerkleVerifier.hpp`).
  - `max_clean_allow_per_rule = { "MISRA-M23-039" = 45 }` (allowing silent discards on cleanup/retire/release paths in `ShadowBTree`, `SnapshotEngine`, `SnapshotSendReceive`, and `SmpServerDispatcher`).
  - `6` entries in `unsigned_overflow_ignorelist` (`*/include/c++/*` plus `5` core cryptographic and wire headers).
- **Encapsulation bypass (`ESC-ID-2026-004`):** `include/ironduke/workspace/SnapshotSendReceive.hpp` directly mutates `dstCtx.allocator->entries`, `dstCtx.allocator->nextFreeBlock`, and `dstCtx.allocator->entryCount`, yet `vanguard.py code-standards . build` exits `0` with `encapsulated_types = ["ExtentAllocator"]`.
- **Single-module mutation scope (`ESC-ID-2026-004`, `ESC-ID-2026-007`):** `resilience_stream_mutation` mutates only `FileStreamIo.hpp` and `CheckedArithmetic.hpp`, leaving `WorkspaceCommitter`, `SnapshotSendReceive`, `ChaChaPolyAead`, `SubvolumeKeyStore`, `OnlineScrubber`, `ServerLifecycle`, and `VolumeFormatter` uncovered by mutation checks.
- **Stubbed CLI and server entrypoints (`ESC-ID-2026-005`):** `build/irondukectl mkfs` exits `0` printing `irondukectl: [ok] command routed cleanly (0 B)` without opening any disk image. `include/ironduke/ipc/` includes only `disk` and `security` (`2` of `10` declared `ipcDeps`).

### `missing_controls`

- No round-trip field-preservation test or proof checking that `ServerLifecycle` preserves `extentTreeRoot`, `casTreeRoot`, `activeBootSubvolId`, and `flags` across mount, checkpoint, and shutdown (`ESC-ID-2026-006`).
- No validation prohibiting `SuperblockHeader` tree roots from referencing boot-pad or superblock-ring slots (`ESC-ID-2026-006`).
- No cryptographic root digest binding `SuperblockHeader::subvolumeTreeRoot` to `VerifiedBootLoader::resolveBootSuperblockAndRoot` (`ESC-ID-2026-006`).
- No `RFC 8439` `Poly1305` carry-boundary vector catching bitwise-OR limb overlap, no wrap/shred/reclaim nonce-uniqueness test, and no misdirected-block heal test with `hasActualIdentities = true` (`ESC-ID-2026-007`).
- No stateful differential fuzzing or `ESBMC` harness covering `PathResolver`, `DirectoryBTree`, `NamespaceMutations`, `ReflinkCloner`, `AgentWorkspaceSandbox`, `WorkspaceCommitter`, `SnapshotSendReceive`, `ServerLifecycle`, or `SmpServerDispatcher` (`ESC-ID-2026-004`, `ESC-ID-2026-008`).
- No coverage, Doxygen, traceability, or code-standards scanning of `src/irondukectl/main.cpp` (`ESC-ID-2026-005`).

### `limitations`

- All `8` escape records are classified `pre_release` (`state = "prevention-pending"`, `disposition = "open"`). No post-release exposure claim is made.
- `Poly1305` final-carry corruption (`acc[1] += c` without carry into `acc[2]` followed by bitwise `|` in `hLo`) was confirmed statically against `ChaChaPolyAead.hpp` and requires a targeted `RFC 8439` carry-triggering test vector during remediation.
- `tools/vanguard/verification/rules/registry.json` was consulted read-only; no detector has been registered in the Vanguard submodule yet.

---

## 2. Candidate Vanguard Rule Decision Records

Each record follows `tools/vanguard/templates/rule_decision.md` and has been cross-checked against `tools/vanguard/verification/rules/registry.json` to avoid duplicating existing rules.

### Rule Decision Record — `UNTRACKED_PROOF_WAIVER_DEBT`

- **Rule ID:** `UNTRACKED_PROOF_WAIVER_DEBT`
- **Owner:** `vanguard-maintainers`
- **Origin escape:** `ESC-ID-2026-001`
- **Decision:** `ACCEPT`
- **Rationale:** Existing `assurance-debt` inspects only `[[testing.waivers]]`, `TCB_FILE:` entries, and open escapes, leaving `64` `bmc_mutator_symbol_waivers`, `1` `bmc_mutator_waivers` entry, `MISRA-M23-039` cap `45`, and `6` `unsigned_overflow_ignorelist` entries invisible (`0 item(s), blockers=0`). Extending `assurance-debt` makes every proof, suppression, and sanitiser waiver explicitly owned and expiry-gated.
- **Limitations:** Cannot automatically verify whether a waiver's prose rationale is technically sound; human review remains required before renewal.

### Rule Decision Record — `SHARED_LEAF_SMT_PROOF`

- **Rule ID:** `SHARED_LEAF_SMT_PROOF`
- **Owner:** `vanguard-maintainers`
- **Origin escape:** `ESC-ID-2026-002`
- **Decision:** `ACCEPT`
- **Rationale:** Current `proof_hygiene` checks orphan scripts and solver status but allows multiple leaf `@VerificationTrace` entries (`REQ-ID-003-07` reusing `REQ-ID-003-03.py`, `REQ-ID-004-04` sharing `REQ-ID-004-04.py` with `REQ-ID-004-09`) to cite the same `smtProof` even when it lacks obligation-specific modelling. Rejecting unannotated leaf `smtProof` reuse forces each leaf obligation to carry independent formal evidence.
- **Limitations:** Lexical ownership checks cannot prove full semantic adequacy of a dedicated `SMT` script on their own.

### Rule Decision Record — `ENUM_COVERAGE_IN_FORMAL_MODEL`

- **Rule ID:** `ENUM_COVERAGE_IN_FORMAL_MODEL`
- **Owner:** `vanguard-maintainers`
- **Origin escape:** `ESC-ID-2026-003`
- **Decision:** `ACCEPT`
- **Rationale:** No existing rule verifies that formal `SMT` or `TLA+` models bound to a C++ `enum class` cover every enumerator. `REQ-ID-009-04.py` silently omitted `LockRank::CheckpointFlush`, allowing concurrent acquisition alongside `CommitExclusive`. Requiring explicit coverage or documented exclusion per enumerator prevents partial state-machine models.
- **Limitations:** Applies only to bounded enumerations mapped in trace or model metadata; continuous floating-point convergence (such as `VectorQuantiser`) still needs numerical boundary tests or `CBMC`/`ESBMC` float assertions.

### Rule Decision Record — `MISRA-M23-043` (Detector Repair)

- **Rule ID:** `MISRA-M23-043`
- **Owner:** `vanguard-maintainers`
- **Origin escape:** `ESC-ID-2026-004`
- **Decision:** `NON-RULE-REMEDY`
- **Rationale:** `MISRA-M23-043` already exists in `vanguard/misra_extra.py` to block cross-module field mutations on `encapsulated_types = ["ExtentAllocator"]`, so no duplicate rule is warranted. Repair the existing detector to catch pointer-member writes (`ptr->field = ...`) and lambda-captured field mutations such as `dstCtx.allocator->entries` in `SnapshotSendReceive.hpp`.
- **Limitations:** Lexical or simple AST checks may still miss mutations routed through aliased helper references across headers unless paired with `libclang` AST resolution.

### Rule Decision Record — `ABI_PART_UNBOUND` / `UNUSED_DAG_EDGE` / `UNSCANNED_SRC_ENTRYPOINTS`

- **Rule ID:** `ABI_PART_UNBOUND` (paired with `UNUSED_DAG_EDGE` and `UNSCANNED_SRC_ENTRYPOINTS`)
- **Owner:** `vanguard-maintainers`
- **Origin escape:** `ESC-ID-2026-005`
- **Decision:** `ACCEPT`
- **Rationale:** Current `dag` (`ARCH-001`) checks only for forbidden edges, missing unused declared edges (`8` of `10` in `ipc`), `22` unconnected SysML ports, unbound `IronDukeOps` in `ironduke_protocol.sysml`, and executable `src/` entrypoints omitted from `traceability`, `code_standards`, and `coverage`. Adding lightweight checks catches stubbed modules and drifted model contracts early.
- **Limitations:** Detecting whether a wired call path performs meaningful work rather than a trivial no-op still depends on behavioural integration tests.

### Rule Decision Record — `STATEFUL_MUTATOR_DIFF_COVERAGE`

- **Rule ID:** `STATEFUL_MUTATOR_DIFF_COVERAGE`
- **Owner:** `vanguard-maintainers`
- **Origin escape:** `ESC-ID-2026-006` (also addresses `ESC-ID-2026-007` and `ESC-ID-2026-008`)
- **Decision:** `ACCEPT`
- **Rationale:** Vanguard currently requires stateful differential fuzzing with observer readback only where configured (`FuzzPosixStatefulDiff.cpp` on `FileStreamIo.hpp`). Requiring round-trip field-preservation assertions and stateful fuzz/BMC coverage across every ratcheted stateful module would expose `ServerLifecycle` field wiping, `SubvolumeKeyStore` nonce reuse, `OnlineScrubber` misdirected-block heal failure, `PathResolver` `ENOTDIR` defects, `DirectoryBTree` `InodeId >= 2^36` failure, `NamespaceMutations` orphan-dir child creation, `ReflinkCloner` leaks, and `AgentWorkspaceSandbox` branch ID reuse.
- **Limitations:** Does not replace cryptographic specification conformance vectors (`RFC 8439` `Poly1305` carry edges) or formal proofs of unbounded inputs.
