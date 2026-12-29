# Engineering Report: Audit Remediation and Vanguard Hardening

- **Date:** `2026-12-29`
- **Repository:** `IronDuke` (`tools/vanguard` hardened in lockstep)
- **Scope:** `12` audit findings (`FIND-ID-2026-001` through `FIND-ID-2026-012`), `15` escape records (`ESC-ID-2026-001` through `ESC-ID-2026-015`)

## 1. Executive Summary

This report documents the remediation of all `12` defects from the top-down correctness audit. It also records the hardening of `4` Vanguard verification detectors and the closure of all `15` escape records.

The changes update the specification, `SysML` v2 architecture, `ABI` constants, `C++23` modules, formal proofs, stateful fuzzers, and mutation suites. All `MISRA-M23-039` void-cast suppressions drop to `0`. Fourteen `BMC` symbol waivers retire in lockstep with `verification/assurance_debt.json`. Seven new model-first leaf requirements keep every leaf requirement within `10` symbols.

## 2. Remediation Flow and Architecture

```mermaid
flowchart TD
    Audit["Top-down correctness audit (12 findings)"] --> Escapes["Reopen ESC-004..008 and log ESC-009..015"]
    Escapes --> Vanguard["Harden 4 Vanguard detectors with unit tests"]
    Vanguard --> Spec["Update standard, SysML ports, ABI, and 7 leaf REQs"]
    Spec --> Code["Fix 12 C++23 modules and remove all void casts"]
    Code --> Proofs["Fix SMT enum domains, 4 TLA+ models, and BMC calls"]
    Proofs --> Verify["Run fuzzers, 5 strict audit mutants, and 14 gates"]
    Verify --> Close["Close ESC-001..015 and update integrity review"]
```

![Iron Duke Audit Remediation and Vanguard Hardening Architecture](figures/2026-12-28-audit-remediation-architecture.svg)

### Finding-to-Escape Mapping

| Finding | Escape | Subsystem | Summary of Remediation |
| :--- | :--- | :--- | :--- |
| `FIND-ID-2026-001` | `ESC-ID-2026-007` | `security` | `OnlineScrubber` rejects boot-pad and superblock-ring physical blocks before writing. |
| `FIND-ID-2026-002` | `ESC-ID-2026-006` | `disk`, `boot` | `SuperblockHeader` carries `3 x 32 B` `BLAKE3` digests checked at boot. |
| `FIND-ID-2026-003` | `ESC-ID-2026-009` | `cow` | `abortBatch` invokes a callback to clear RAM slots and dirty `ARC` entries. |
| `FIND-ID-2026-004` | `ESC-ID-2026-004` | `workspace` | `WorkspaceCommitter` and `SnapshotSendReceive` use `TransactionBatch` and `32` extents. |
| `FIND-ID-2026-005` | `ESC-ID-2026-010` | `workspace`, `cow` | `SnapshotEngine` removes shadow roots and rollback advances past `committedGeneration`. |
| `FIND-ID-2026-006` | `ESC-ID-2026-011` | `workspace`, `posix` | `subtreesIdentical` compares `generation` and `DirectoryBTree` mirrors raw filenames. |
| `FIND-ID-2026-007` | `ESC-ID-2026-012` | `boot` | `UefiBlockAdapter` rotates `RAID-Z1` shards and verifies Merkle identities. |
| `FIND-ID-2026-008` | `ESC-ID-2026-013` | `raid` | `assemblePool` filters stale generations before checking slots or latching policy. |
| `FIND-ID-2026-009` | `ESC-ID-2026-008` | `posix` | `PathResolver` preserves trailing slashes and `renameEntry` rejects orphan targets. |
| `FIND-ID-2026-010` | `ESC-ID-2026-005` | `ipc`, `cli`, `meta` | `irondukectl` and `SmpServerDispatcher` use real backends and `4096 B` vector blocks. |
| `FIND-ID-2026-011` | `ESC-ID-2026-014` | `meta`, `cli`, `ipc` | Strict `AttrKind`, `RFC 8259` `JSON` escaping, zero `reserved[24]`, and LBA bounds. |
| `FIND-ID-2026-012` | `ESC-ID-2026-015` | `proofs`, `vanguard` | Fixed `REQ-ID-009-04.py`, `18` `SMT` tuples, `4` `TLA+` models, and `4` detectors. |

### Vanguard Detector Hardening

- **`tools/vanguard/vanguard/proof_hygiene.py` and `proofs.py`:** Strip Python docstrings, comments, and unreferenced assignments before checking formal enum coverage.
- **`tools/vanguard/vanguard/dag_check.py`:** Validates that every composed `SysML` port connects to a compatible conjugated port type.
- **`tools/vanguard/vanguard/sanitisers_check.py`:** Checks that required stateful fuzzers call active module functions and flags unused project headers.
- **`tools/vanguard/vanguard/code_standards.py`:** Verifies that `src/` entrypoints appear in code-standards, format, `STE100`, and Doxygen roots.

## 3. Mathematical Formulation

The updated `SuperblockHeader` binds three `32 B` `BLAKE3` root digests to the `64 B` base metadata fields:

$$
S_{\text{header}} = 64\,\text{B} + 3 \times 32\,\text{B} = 160\,\text{B}
$$

Three-member `RAID-Z1` shard rotation maps logical shard $s \in \{0, 1, 2\}$ on stripe index $k$ to member index $m$:

$$
m(k, s) = (k + s) \bmod 3
$$

The `SmpServerDispatcher` lock-exclusivity invariant allows `CommitExclusive` only when zero other workers hold shared read locks:

$$
\operatorname{otherReaders}(r, h) = r - \mathbb{I}(h) = 0 \implies \operatorname{grantCommit}(r, h)
$$

Extent-backed `TAR` imports compute block allocation count for file length $L > 256\,\text{B}$ without overflow:

$$
b(L) = \left\lceil \frac{L}{4096\,\text{B}} \right\rceil
$$

This guarantees $(b(L) - 1) \cdot 4096\,\text{B} < L \le b(L) \cdot 4096\,\text{B}$.

## 4. Quantitative Verification Results

- **Model and Traceability:** `95` requirements verified with `0` orphan files, `0` orphan symbols, and `0` leaf fan-out violations.
- **Formal Proofs:** All `71` `Z3` `SMT` scripts, `12` `TLA+` models, and `13` `ESBMC` harnesses execute with active vacuity probes.
- **Code Quality:** `clang-format`, `dag`, `doxygen`, `ste100`, and `code-standards` pass with `0` findings and `0` `MISRA-M23-039` caps.
- **Runtime and Fuzzing:** All `16` host unit suites, `19` `libFuzzer` targets (`5000` runs each), and `ASan`/`UBSan` checks pass.
- **Mutation Testing:** Both `resilience_stream_mutation` (`8` mutants) and `resilience_audit_mutation` (`5` mutants) kill every mutant strictly.
- **Governance:** All `15` escape records close cleanly, and `assurance-debt` tracks the remaining bounded `4096 B` loop `BMC` waivers.

## 5. Residual Limitations

Fifty `bmc_mutator_symbol_waivers` and one `bmc_mutator_waivers` entry (`MerkleVerifier.hpp`) remain tracked in `verification/assurance_debt.json`. Each remaining waiver covers full-block `4096 B` cryptographic or multi-level `B+tree` loops that exceed the `180 s` `ESBMC` timeout.
