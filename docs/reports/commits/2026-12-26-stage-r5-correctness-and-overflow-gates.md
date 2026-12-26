# Engineering Report: Stage R5 Correctness And Overflow Gates

- **Date:** `2026-12-26`
- **Scope:** `25` non-report file(s), `+495` / `-134` lines (`Delta = +361` LOC)

## 1. Executive Summary

This commit completes Stage R5 (`ID-COR-001` through `ID-COR-008`) and bumps `tools/vanguard` to `f81ef0c`. It fixes write-range overflow, truncation ceiling overflow, discarded allocator release errors, and exact-fit capacity rejection in `FileStreamIo.hpp`.

It also replaces five overflow-prone ceiling divisions across `boot`, `cli`, `posix`, and `security`, adds `FuzzPosixBoundary64.cpp`, and enables `forbid_void_cast_calls`, `forbid_overflow_prone_ceil_div`, `forbid_ndebug_in_sanitisers`, and `bmc_overflow_check`.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["tests (3 files, +320/-10)"]
    Commit --> S0
    S1["include (18 files, +110/-122)"]
    Commit --> S1
    S2["verification (2 files, +51/-0)"]
    Commit --> S2
    S3["(root) (1 files, +13/-1)"]
    Commit --> S3
    S4["tools (1 files, +1/-1)"]
    Commit --> S4
    Gate["Verification Gates"]
    S0 --> Gate
    S1 --> Gate
    S2 --> Gate
    S3 --> Gate
    S4 --> Gate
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

All stream mutations validate offset and length against `kMaxFileBytes` ($256\ \text{TB}$) before adding, and compute ceiling blocks without forming `a + b - 1`:

$$
\text{keepBlks} = \left\lfloor \frac{n}{B} \right\rfloor + \mathbb{I}(n \bmod B \neq 0)
$$

Exact-fit pool admission checks `promoSlots <= freePoolSlots` and `blkSpan <= freePoolSlots - promoSlots`, while differential fuzzing asserts `freeBlocks == baselineFree` and `free + active + quarantined == usable`.

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 495 - 134 = 361
$$

$$
\mu_L = 25.16\ \text{LOC/file}, \qquad \sigma_L = 40.96\ \text{LOC/file}
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for stage-r5-correctness-and-overflow-gates](figures/2026-12-26-stage-r5-correctness-and-overflow-gates-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["tests", "include", "verification", "(root)", "tools"]
    y-axis "Changed Lines" 0 --> 330
    bar [330, 232, 51, 14, 2]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `tests` | 3 | +320 | -10 | 330 |
| `include` | 18 | +110 | -122 | 232 |
| `verification` | 2 | +51 | -0 | 51 |
| `(root)` | 1 | +13 | -1 | 14 |
| `tools` | 1 | +1 | -1 | 2 |

## 5. Verification Evidence

| Gate | Command / Scope | Exit | Evidence |
| :--- | :--- | ---: | :--- |
| `format` | `vanguard.py format .` | `0` | `PASS` (`99` files) |
| `code-standards` | `vanguard.py code-standards . build` | `0` | `PASS` (`python=60, cpp=73, findings=0`, `MISRA-M23-039` + `MISRA-M23-040`) |
| `ste100` | `vanguard.py ste100 . build` | `0` | `PASS` (`169` files, `4257` sentences) |
| `dag` | `vanguard.py dag .` | `0` | `PASS` |
| `sanitisers` | `vanguard.py sanitisers . build` | `0` | `PASS` (`14/14` `libFuzzer` + `12/12` `ASan`/`UBSan`, `87 s`) |
| `proofs` | `Z3` `SMT` / `TLA+` / `ESBMC --overflow-check` | `0` | `60/60` `SMT`, `11/11` `TLA+`, `12/12` `ESBMC` (`~471 s`, `0` signed overflows) |

## 6. Risks, Limitations, and Trade-Offs

`bmc_overflow_check = true` adds zero Release runtime overhead and increases `ESBMC` checking time from `~224 s` to `~471 s`. Thirteen legacy headers outside `FileStreamIo.hpp` carry scoped `// clean-allow: MISRA-M23-039` comments pending future refactoring.

`include/ironduke/security/MerkleVerifier.hpp` keeps its single scoped `bmc_mutator_waivers` entry. Stages R6 (power-loss simulation and offline fsck) and R7 (endurance) remain outside this commit.
