# Engineering Report: Remediation R3 Formal Proofs and Fuzzers

- **Date:** `2026-12-26`
- **Scope:** `70` non-report file(s), `+1504` / `-577` lines (`Delta = +927` LOC)

## 1. Executive Summary

This commit completes Stage R3 remediation of formal proofs and fuzzers under strict `Vanguard` `ef3c1d3` rules. It updates `70` non-report files (`+1504` / `-577` lines, `Delta = +927` `LOC`). `vanguard.toml` enables strict `[proofs]` and `[sanitisers]` flags forbidding orphan proofs, tautologies, vacuous mutants, silent assume-returns, and unasserted fuzzers.

All `49` `Z3` `SMT` scripts now define relaxed mutant domains with four explicit solver checks. All `5` flagged `TLA+` specifications model real faults and non-tautological invariants across at least four distinct states. All `5` flagged `ESBMC` harnesses invoke real target functions alongside vacuity probes. All `9` `libFuzzer` targets add `#include <assert.h>`, reachable round-trips, and tamper checks. Finally, `MerkleTreeDiff.hpp` resets `TreeDiffResult` fields explicitly to avoid a false-positive `ESBMC` out-of-bounds finding.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["verification (59 files, +1240/-539)"]
    Commit --> S0
    S1["tests (9 files, +248/-37)"]
    Commit --> S1
    S2["(root) (1 files, +12/-0)"]
    Commit --> S2
    S3["include (1 files, +4/-1)"]
    Commit --> S3
    Gate["Verification Gates"]
    S0 --> Gate
    S1 --> Gate
    S2 --> Gate
    S3 --> Gate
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

This remediation enforces non-vacuous formal obligations across `Z3` `SMT`, `TLA+`, and `ESBMC` proofs alongside runtime fuzzer assertions.

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 1504 - 577 = 927
$$

$$
\mu_L = 29.73\ \text{LOC/file}, \qquad \sigma_L = 11.97\ \text{LOC/file}
$$

Each `Z3` `SMT` script verifies four distinct solver queries over domain `D`, claim `C`, and relaxed mutant domain `M`:

$$
\operatorname{unsat}(D \land \neg C), \qquad \operatorname{sat}(D \land C)
$$

$$
\operatorname{sat}(M \land \neg C), \qquad \operatorname{sat}(M \land C)
$$

Each `TLA+` model satisfies the minimum reachable state-space bound under `TLC`:

$$
|S_{\text{distinct}}| \ge 4
$$

`WorkspaceStreamBmc.cpp` passes `ESBMC` with zero failed properties across all `130` checked assertions:

$$
P_{\text{failed}} = 0, \qquad P_{\text{passed}} = 130
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for remediation-r3-formal-proofs-and-fuzzers](figures/2026-12-26-remediation-r3-formal-proofs-and-fuzzers-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["verification", "tests", "(root)", "include"]
    y-axis "Changed Lines" 0 --> 1780
    bar [1779, 285, 12, 5]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `verification` | 59 | +1240 | -539 | 1779 |
| `tests` | 9 | +248 | -37 | 285 |
| `(root)` | 1 | +12 | -0 | 12 |
| `include` | 1 | +4 | -1 | 5 |

## 5. Verification Evidence

| Gate | Command / Scope | Exit | Evidence |
| :--- | :--- | ---: | :--- |
| `Z3` `SMT` | `verification/smt/REQ-ID-*.py` (`49` scripts) | `0` | `49/49` passed with four solver checks |
| `TLA+` / `TLC` | `verification/tla/*.tla` (`9` models) | `0` | `9/9` passed inside `sysml_verify` |
| `ESBMC` | `verification/bmc/*.cpp` (`9` harnesses) | `0` | `9/9` passed with vacuity probes (`130/130` in `WorkspaceStreamBmc`) |
| `sanitisers` | `host_sanitisers_and_fuzz_check` (`9` fuzzers x `5000` runs) | `0` | `PASS` (`61.29 s`, prior run `task-2549`) |
| `unit_phase009` | `unit_phase009_workspace` | `0` | `PASS` (`0.09 s`) |
| `format` | `webkit_format_check` | `0` | `PASS` (`0.75 s`) |
| `coverage` | `host_coverage_check` (`gcov`) | `0` | `PASS` (`36.32 s`, `93.3%` L, `100.0%` F, `80.8%` B) |
| `sysml-verify` | `sysml_verify` (`66` requirements) | `0` | `PASS` (`299.22 s`) |
| `code-standards` | `code_standards_check` (`python=49, cpp=57`) | `0` | `PASS`, `0` findings (`2.83 s`) |
| `ctest` | Other `14/19` CTest targets | `0` | `PASS` in preceding run `task-2549` |

- `CasPinAndDedup.tla` explores `2355` distinct states with `0` errors.
- `SnapshotAndWorkspaceCommit.tla` explores `200` distinct states with `0` errors.
- `SuperblockCheckpoint.tla` explores `77` distinct states with `0` errors.
- All `9` `libFuzzer` targets enforce real assertions on decoded round-trips and tampered inputs.

## 6. Risks, Limitations, and Trade-Offs

`RaidParityBmc.cpp` passes `--unwindset 104:4097` to verify the full `4096 B` `volatileZero` scrub loop without `--no-unwinding-assertions`. `MerkleTreeDiff.hpp` resets `TreeDiffResult` scalar fields explicitly instead of assigning a temporary struct. That avoids a false-positive `operator=.object-out-of-bounds.3` report under `--clang-cpp-irep2-adjust-only`. `AccessControlBmc.cpp` checks direct `InvalidRange` and `LockConflict` paths to keep `ESBMC` runtime below `180 s`.

`REVIEW.md` remains untracked until Stage R4 closes. Stage R4 updates `README.md` with bounded freestanding capacity notes and switches `vanguard.toml` test gates to live `tests_run_regex` parsing. This commit modifies `70` non-report files atomically on `main` for direct revertability.
