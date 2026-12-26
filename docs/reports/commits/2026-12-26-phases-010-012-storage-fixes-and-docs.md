# Engineering Report: Phases 010 012 Storage Fixes And Docs

- **Date:** `2026-12-26`
- **Scope:** `64` non-report file(s), `+8230` / `-118` lines (`Delta = +8112` LOC)

## 1. Executive Summary

This commit resolves storage correctness defects `N1`, `N2`, `W1`, `T1`, `T2`, and `W2` across `cow` and `posix`. It also delivers Phases `010` (`ironduke::meta`), `011` (`ironduke::ipc`), and `012` (`ironduke::cli` plus `irondukectl`) with zero active waivers.

It updates [README.md](../../../README.md) with three vector `SVG` diagrams explaining architecture, on-disk layout, and formal verification. All `64` non-report files (`+8230` / `-118` lines) pass all `9` mandatory `Vanguard` gates cleanly.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["include (20 files, +3371/-78)"]
    Commit --> S0
    S1["tests (8 files, +2315/-5)"]
    Commit --> S1
    S2["verification (22 files, +999/-12)"]
    Commit --> S2
    S3["models (4 files, +635/-1)"]
    Commit --> S3
    S4["docs (3 files, +477/-0)"]
    Commit --> S4
    S5["(root) (3 files, +397/-19)"]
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

## 3. Mathematical and Scientific Formulation

This change preserves failed mutation state, completes all `12` module layers, and holds coverage above every project floor across `73` freestanding headers.

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 8230 - 118 = 8112
$$

Host `gcov` coverage exceeds every configured floor (`90.0%` lines, `95.0%` functions, `70.0%` branches):

$$
C_L = \frac{7425}{7979} = 93.1\%, \qquad C_F = \frac{448}{449} = 99.8\%, \qquad C_B = \frac{4815}{6016} = 80.0\%
$$

All `11` testing disciplines pass with zero active waivers (`W = 0`) across `85` cited `SysML` requirements.

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for phases-010-012-storage-fixes-and-docs](figures/2026-12-26-phases-010-012-storage-fixes-and-docs-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["include", "tests", "verification", "models", "docs", "(root)"]
    y-axis "Changed Lines" 0 --> 3450
    bar [3449, 2320, 1011, 636, 477, 416]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `include` | 20 | +3371 | -78 | 3449 |
| `tests` | 8 | +2315 | -5 | 2320 |
| `verification` | 22 | +999 | -12 | 1011 |
| `models` | 4 | +635 | -1 | 636 |
| `docs` | 3 | +477 | -0 | 477 |
| `(root)` | 3 | +397 | -19 | 416 |
| `src` | 1 | +33 | -0 | 33 |
| `phases` | 3 | +3 | -3 | 6 |

## 5. Verification Evidence

| Gate | Command / Scope | Exit | Evidence |
| :--- | :--- | ---: | :--- |
| `format` | `vanguard.py format .` | `0` | `PASS` (`97` files) |
| `dag` | `vanguard.py dag .` | `0` | `PASS` (`12` modules acyclic) |
| `doxygen` | `vanguard.py doxygen . build` | `0` | `PASS` (`592` HTML, `262` XML, `1471` declarations `100%`) |
| `ste100` | `vanguard.py ste100 . build` | `0` | `PASS` (`167` files, `4227` sentences) |
| `code-standards` | `vanguard.py code-standards . build` | `0` | `PASS` (`python=60, cpp=73, findings=0`) |
| `coverage` | `vanguard.py coverage . build` | `0` | `PASS` (`7425/7979` lines `93.1%`, `448/449` functions `99.8%`, `4815/6016` branches `80.0%`) |
| `sanitisers` | `vanguard.py sanitisers . build` | `0` | `PASS` (`12/12` `ASan`/`UBSan` suites, `12/12` `libFuzzer` targets at `5000` runs) |
| `sysml-verify` | `vanguard.py sysml-verify . build` | `0` | `PASS` (`85` requirements, `98` `ABI` constants, `60/60` `Z3` `SMT`, `11/11` `TLA+`, `12/12` `ESBMC`, `0` waivers) |

## 6. Risks, Limitations, and Trade-Offs

Bounded in-memory pools keep `ESBMC` harnesses tractable while preserving `1 MB` to `256 TB` on-disk wire formats. `QEMU` plus `OVMF` `VictoriOS` guest boot and standalone `Ring-3` `ironduke.elf` static `PIE` linking sit outside this host `CMake` build.

`rsvg-convert` is unavailable in this environment, so `SVG` checks cover XML well-formedness and text bounds only. This single commit lands atomically on `main` for direct revertability.
