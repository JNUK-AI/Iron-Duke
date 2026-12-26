# Engineering Report: Phase 009 Workspace

- **Date:** `2026-12-26`
- **Scope:** `27` non-report file(s), `+3615` / `-17` lines (`Delta = +3598` `LOC`)

## 1. Executive Summary

Phase `009` implements `ironduke::workspace` to satisfy parent requirement `REQ-ID-007` and leaf requirements `REQ-ID-007-01` through `REQ-ID-007-07`. Seven freestanding `C++23` headers in `include/ironduke/workspace/` deliver subvolumes, `O(1)` snapshots, Merkle-pruned diffs, isolated agent branches, and replication streams. `SubvolumeManager.hpp` creates independent subvolumes, promotes clones, and reclaims unshared extents in bounded batches. `SnapshotEngine.hpp` captures read-only snapshots and writable clones while blocking deletion when dependent clones or boot pins exist. `SubvolumeRollback.hpp` restores a writable subvolume atomically to an ancestor snapshot root and quarantines newer extents.

`MerkleTreeDiff.hpp` computes deterministic path deltas iteratively while skipping subtrees sharing identical `256`-bit `BLAKE3` digests. `AgentWorkspaceSandbox.hpp` and `WorkspaceCommitter.hpp` isolate capability-scoped writable agent branches, discard aborts cleanly, and commit conflict-free deltas atomically. `SnapshotSendReceive.hpp` emits keyed `BLAKE3`-authenticated full or incremental streams and publishes hidden staged subvolumes after verification. All `49/49` `Z3` proofs, `9/9` `TLA+` models, `9/9` `ESBMC` harnesses, and `66/66` `SysML` v2 requirements pass. Global `gcov` coverage reaches `94.0%` lines, `100.0%` functions, and `82.0%` branches across `57` headers.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["include (7 files, +2042/-0)"]
    Commit --> S0
    S1["tests (2 files, +592/-0)"]
    Commit --> S1
    S2["verification (10 files, +574/-0)"]
    Commit --> S2
    S3["models (4 files, +284/-6)"]
    Commit --> S3
    S4["(root) (3 files, +116/-4)"]
    Commit --> S4
    S5["phases (1 files, +7/-7)"]
    Commit --> S5
    Gate["Verification Gates"]
    S0 --> Gate
    S1 --> Gate
    S2 --> Gate
    S3 --> Gate
    S4 --> Gate
    S5 --> Gate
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

`ironduke::workspace` occupies the ninth slot in `ModuleDagSpec` (`ARCH-001`). The module depends exclusively on `disk`, `security`, `cow`, `posix`, and `access` within `workspaceDeps` with zero `boot` or `cas` edges. Every header uses zero host `STL` includes and adds `0 B` to `VictoriOS` `Ring-0`.

## 3. Mathematical and Scientific Formulation

This phase defines formal invariants across snapshot deletion guards, Merkle subtree pruning, conflict-checked commits, and coverage floors.

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 3615 - 17 = 3598
$$

$$
\mu_L = 134.52\ \text{lines/file}, \qquad \sigma_L = 143.37\ \text{lines/file}
$$

Snapshot deletion (`REQ-ID-007-02`) requires zero dependent clones and no boot pin:

$$
\text{canDeleteSnap} \iff (D_{\text{clones}} = 0 \land \lnot P_{\text{boot}})
$$

Merkle-pruned diffing (`REQ-ID-007-04`) skips identical subtrees with zero emitted deltas:

$$
(B_{\text{lhs}} = B_{\text{rhs}} \land H_{\text{lhs}} = H_{\text{rhs}}) \implies N_{\text{delta}} = 0
$$

Conflict-checked branch commit (`REQ-ID-007-06`) succeeds only when touched base digests match:

$$
\text{commitOk} \iff \forall p \in \Delta:\ H_{\text{live}}(p) = H_{\text{base}}(p)
$$

Aggregate `gcov` coverage across all `57` headers exceeds every mandatory floor:

$$
c_{\text{line}} = 94.0\% \ge 90.0\%, \qquad c_{\text{branch}} = 82.0\% \ge 70.0\%
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for phase-009-workspace](figures/2026-12-26-phase-009-workspace-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["include", "tests", "verification", "models", "(root)", "phases"]
    y-axis "Changed Lines" 0 --> 2050
    bar [2042, 592, 574, 290, 120, 14]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `include` | 7 | +2042 | -0 | 2042 |
| `tests` | 2 | +592 | -0 | 592 |
| `verification` | 10 | +574 | -0 | 574 |
| `models` | 4 | +284 | -6 | 290 |
| `(root)` | 3 | +116 | -4 | 120 |
| `phases` | 1 | +7 | -7 | 14 |

## 5. Verification Evidence

| Gate | Command / Scope | Exit | Evidence |
| :--- | :--- | ---: | :--- |
| `format` | `vanguard.py format .` (`75` files) | `0` | `PASS` |
| `dag` | `vanguard.py dag .` (`ModuleDagSpec`) | `0` | `PASS` |
| `doxygen` | `vanguard.py doxygen . build` (`1203` declarations) | `0` | `100%` documented (`PASS`) |
| `ste100` | `vanguard.py ste100 . build` | `0` | `0` violations (`PASS`) |
| `code-standards` | `vanguard.py code-standards . build` (`57` headers) | `0` | `0` `MISRA` findings (`PASS`) |
| `coverage` | `vanguard.py coverage . build` (`57` headers) | `0` | `94.0%` L, `100.0%` F, `82.0%` B |
| `sanitisers` | `vanguard.py sanitisers . build` (`ASan`/`UBSan` + `9` fuzzers) | `0` | `5000` runs each (`PASS`) |
| `test-matrix` | `vanguard.py test-matrix . build` (`49` gates) | `0` | `8/11` categories, `3` waivers (`PASS`) |
| `sysml-verify` | `vanguard.py sysml-verify . build` (`66` requirements) | `0` | `49/49` `Z3`, `9/9` `TLA+`, `9/9` `ESBMC` |
| `commit-report` | `vanguard.py commit-report . build --staged` | `0` | `PASS` |

- Test matrix status: `PASS` (49 gates executed).
- Coverage: line `94.0%`, function `100.0%`, branch `82.0%`.
- `sysml-verify`: `PASS` (66 requirements).

## 6. Risks, Limitations, and Trade-Offs

Headers in `include/ironduke/workspace/` keep explicit `// clean-allow` annotations where needed to satisfy the `10`-symbol leaf cap. Fixed table capacities (`32` subvolumes, `32` snapshots, `16` agent branches, `32` stream deltas) guarantee deterministic memory use without heap allocation. Phase `010` (`ironduke::meta`) adds the append-only `BLAKE3` provenance ledger, schema-typed attributes, and deterministic `Q15` vector similarity index. This phase lands as a single atomic commit on `main` for direct revertability.
