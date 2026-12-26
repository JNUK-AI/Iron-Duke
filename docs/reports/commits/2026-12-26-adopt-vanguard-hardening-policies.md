# Engineering Report: Adopt Vanguard Hardening Policies

- **Date:** `2026-12-26`
- **Scope:** `8` non-report file(s), `+256` / `-2` lines (`Delta = +254` LOC)

## 1. Executive Summary

This commit bumps `tools/vanguard` to `01fe3d6` and enables all three opt-in verification hardening policies in [vanguard.toml](../../../vanguard.toml). It adds [FuzzPosixStatefulDiff.cpp](../../../tests/fuzz/FuzzPosixStatefulDiff.cpp) for stateful differential fuzzing, tags five fault-injection resilience gates, and closes `9/10` `ESBMC` mutator coverage gaps.

One scoped waiver covers `MerkleVerifier.hpp` because `verifyBlock` unconditionally loops across `4096 B`. All `8` non-report files (`+256` / `-2` lines) pass every mandatory `Vanguard` gate cleanly.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["tests (1 files, +173/-0)"]
    Commit --> S0
    S1["verification (5 files, +63/-1)"]
    Commit --> S1
    S2["(root) (1 files, +19/-0)"]
    Commit --> S2
    S3["tools (1 files, +1/-1)"]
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

The differential fuzzer checks byte-for-byte readback equivalence against a `16384 B` reference array and asserts extent-allocator conservation after truncating to `0 B`.

$$
\forall s \in \text{Sequences},\quad \text{readback}(s) = \text{ref}(s) \;\land\; \text{freeBlocks}_{\text{drained}} \le \text{freeBlocks}_{\text{base}}
$$

The `ESBMC` mutator policy closes `9/10` flagged headers directly across `5` harnesses, leaving only one explicitly waived header ($W_{\text{bmc}} = 1$).

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 256 - 2 = 254
$$

$$
\mu_L = 32.25\ \text{LOC/file}, \qquad \sigma_L = 53.57\ \text{LOC/file}
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for adopt-vanguard-hardening-policies](figures/2026-12-26-adopt-vanguard-hardening-policies-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["tests", "verification", "(root)", "tools"]
    y-axis "Changed Lines" 0 --> 180
    bar [173, 64, 19, 2]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `tests` | 1 | +173 | -0 | 173 |
| `verification` | 5 | +63 | -1 | 64 |
| `(root)` | 1 | +19 | -0 | 19 |
| `tools` | 1 | +1 | -1 | 2 |

## 5. Verification Evidence

| Gate | Command / Scope | Exit | Evidence |
| :--- | :--- | ---: | :--- |
| `format` | `vanguard.py format .` | `0` | `PASS` (`98` files) |
| `dag` | `vanguard.py dag .` | `0` | `PASS` |
| `ste100` | `vanguard.py ste100 . build` | `0` | `PASS` (`168` files, `4241` sentences) |
| `code-standards` | `vanguard.py code-standards . build` | `0` | `PASS` (`python=60, cpp=73, findings=0`) |
| `sanitisers` | `vanguard.py sanitisers . build` | `0` | `PASS` (`12/12` `ASan`/`UBSan`, `13/13` `libFuzzer` at `5000` runs) |
| `sysml-verify` | `vanguard.py sysml-verify . build` | `0` | `PASS` (`85` requirements, `60/60` `Z3` `SMT`, `11/11` `TLA+`, `12/12` `ESBMC`, `70` gates, `11/11` categories, `0` waivers) |

## 6. Risks, Limitations, and Trade-Offs

`include/ironduke/security/MerkleVerifier.hpp` carries an explicit `bmc_mutator_waivers` entry because `verifyBlock` unconditionally loops across `4096 B` (`volatileZero` / byte copy). `SecurityCryptoBmc.cpp` directly verifies `verifyIdentityAndDigest`, `compressWords`, and `zeroSpan`.

`FuzzPosixStatefulDiff.cpp` uses a `16384 B` reference buffer and `32`-block pool for fast bounded execution. This commit lands atomically on `main` for direct revertability.
