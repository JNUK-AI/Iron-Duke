# Engineering Report: Remediation R2 Storage Stack Fidelity

- **Date:** `2026-12-26`
- **Scope:** `41` non-report file(s), `+3356` / `-409` lines (`Delta = +2947` LOC)

## 1. Executive Summary

This commit remediates all Stage R2 storage stack layering and requirement fidelity defects across `security`, `raid`, `cow`, `posix`, `boot`, `access`, `cas`, and `workspace`. It modifies `41` non-report files (`+3356` / `-409` lines) while keeping all headers free of host `STL` dependencies and inside `ModuleDagSpec`. Wave R2a wires `OnlineScrubber`, `MirrorStripeRouter`, and `ShadowBTree` to real block-device callbacks, repairs adaptive `ARC` eviction, coalesces `ExtentAllocator` holes, and backs `SubvolumeRootTree` with `ShadowBTree`.

Wave R2b backs `DirectoryBTree` with `ShadowBTree` and derives `64`-bit `BLAKE3` device identifiers. It adds atomic `POSIX` rename overwrite, `128`-entry `UEFI` `GPT` tables, and degraded `RAID-1` boot verification. Wave R2b also enforces parent-directory `DAC` checks on unlink and rename, real subtree ancestry in `CapabilityBadge` and `AuthorityGate`, and slot reclamation in `SpaceReservationGuard`. Wave R2c packs `59`-bit generations and `removeDigest` into `CasDigestIndex`, rolls back failed `CAS` and `GGUF` allocations, and enforces `AuthorityGate` on shared tensor windows. It also adds lineage history rollback, multi-depth Merkle frontier pruning, payload-carrying authenticated snapshot streams, sandbox slot reclamation, and fail-closed branch commits.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["include (30 files, +2067/-396)"]
    Commit --> S0
    S1["tests (9 files, +1287/-12)"]
    Commit --> S1
    S2["verification (2 files, +2/-1)"]
    Commit --> S2
    Gate["Verification Gates"]
    S0 --> Gate
    S1 --> Gate
    S2 --> Gate
```

```mermaid
sequenceDiagram
    autonumber
    participant Dev as Developer or Agent
    participant Git as Git Hook or CI
    participant Gate as Vanguard Verification
    Dev->>Git: Stage changes and commit message
    Git->>Gate: Classify diff and validate report
    Gate-->>Git: PASS, EXEMPT, or FAIL verdict
    Git-->>Dev: Accept or block commit
```

## 3. Mathematical and Scientific Formulation

This remediation preserves block conservation, generation monotonicity, Merkle subtree equivalence, and adaptive cache sizing across all eight affected modules.

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 3356 - 409 = 2947
$$

$$
\mu_L = 91.83\ \text{LOC/file}, \qquad \sigma_L = 92.84\ \text{LOC/file}
$$

Adaptive `ARC` cache target adjustment balances recent list `T1` and frequent list `T2` ghost hits across cache capacity `C`:

$$
p' = \min(C, p + \max(1, |B_2|/|B_1|)) \quad \text{or} \quad \max(0, p - \max(1, |B_1|/|B_2|))
$$

Content-addressed index metadata packs `5`-bit chunk block counts and `59`-bit monotonic generations into one `64`-bit pointer word without altering the `56 B` wire encoding:

$$
M = (b \ll 59) \mid (g \bmod 2^{59}), \qquad 1 \le b \le 16,\quad 1 \le g < 2^{59}
$$

Level-by-level Merkle frontier diffing prunes matching subtrees at every depth `d` from `max(h_base, h_target)` down to `0`:

$$
\operatorname{ptr}_A = \operatorname{ptr}_B \land H(\operatorname{node}_A) = H(\operatorname{node}_B) \implies \text{skip}(\operatorname{subtree})
$$

Snapshot rollback accepts a snapshot `S` only when `S` lies inside an active ancestor lineage epoch of target subvolume `T`:

$$
(S_e = T_e \land S_g \le T_g) \lor (S_e = H_e[i] \land S_g \le H_g[i])
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for remediation-r2-storage-stack-fidelity](figures/2026-12-26-remediation-r2-storage-stack-fidelity-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["include", "tests", "verification"]
    y-axis "Changed Lines" 0 --> 2470
    bar [2463, 1299, 3]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `include` | 30 | +2067 | -396 | 2463 |
| `tests` | 9 | +1287 | -12 | 1299 |
| `verification` | 2 | +2 | -1 | 3 |

## 5. Verification Evidence

| Gate | Command / Scope | Exit | Evidence |
| :--- | :--- | ---: | :--- |
| `ctest` | `ctest --test-dir build -E sysml_verify` (`18` tests) | `0` | `18/18` passed across R2a, R2b, and R2c |
| `unit_phase001`–`009` | All `9` host GoogleTest suites | `0` | `9/9` passed |
| `format` | `webkit_format_check` | `0` | `PASS` (`0.49 s`) |
| `doxygen` | `doxygen_coverage_check` (`57` headers) | `0` | `PASS` (`2.82 s`) |
| `ste100` | `ste100_style_check` | `0` | `PASS` (`0.74 s`) |
| `code-standards` | `code_standards_check` (`57` headers) | `0` | `PASS`, `0` findings (`7.36 s`) |
| `coverage` | `host_coverage_check` (`gcov`) | `0` | `PASS` (`42.95 s`, per-file floors met) |
| `sanitisers` | `host_sanitisers_and_fuzz_check` (`ASan`/`UBSan` + `9` fuzzers) | `0` | `PASS` (`49.26 s`) |
| `dag` | `module_dag_check` (`ModuleDagSpec`) | `0` | `PASS` (`0.17 s`) |
| `test-matrix` | `test_matrix_check` | `0` | `PASS` (`78.49 s`) |
| `esbmc` | `ESBMC 8.9.0` harnesses (`CasTensorBmc`, `WorkspaceStreamBmc`, prior R2a/R2b harnesses) | `0` | `VERIFICATION SUCCESSFUL` (`0` failed properties) |
| `sysml-verify` | `vanguard.py sysml-verify . build` (`66` requirements) | `1` | ABI (`77` constants), `syster`, and `507` symbols `PASS`; `51` pre-existing `SMT` findings (Stage R3) |

- All `30` modified headers keep zero host `STL` includes and obey `max_symbols_per_leaf <= 10`.
- `SnapshotSendReceive.hpp` line coverage crossed above `80.0%` after adding payload flag, large-parent receive, and rollback tests.
- `sysml-verify` fails solely on the `51` pre-existing `SMT` proof hygiene findings scheduled for Stage R3.

## 6. Risks, Limitations, and Trade-Offs

Stage R2 upgrades architectural fidelity and error rollback across Phases `001`–`009` while preserving fixed-capacity bounded structures for freestanding safety and `ESBMC` tractability. Standalone RAM backing remains supported for unit tests alongside optional block-device and cache callbacks in `ShadowBTree` and `SnapshotSendReceive`. `SnapshotStreamPacket` keeps payload buffers caller-owned to avoid overflowing bounded model-checking stack frames.

Stage R3 resolves all `51` `SMT` proof hygiene findings reported by `tools/vanguard` at `ef3c1d3`. It strengthens `TLA+` fault models, links `ESBMC` harnesses, and adds `libFuzzer` assertions. Stage R4 aligns documentation claims and closes the final verification gate. `REVIEW.md` remains untracked until all remediation stages finish. This commit changes `41` non-report files atomically on `main` for direct revertability.
