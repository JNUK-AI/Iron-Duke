# Engineering Report: Remediation R4 Gate Closure and Docs

- **Date:** `2026-12-26`
- **Scope:** `2` non-report file(s), `+54` / `-47` lines (`Delta = +7` LOC)

## 1. Executive Summary

This commit completes Stage R4 closure of the four-stage remediation across `vanguard.toml` and `README.md`. It modifies `2` non-report files (`+54` / `-47` lines, `Delta = +7` `LOC`). `vanguard.toml` upgrades all `46` GoogleTest command gates from static `tests_run` values to live `tests_run_regex` parsing. It also normalises `unit_disk` output matching.

`README.md` adds an `Implementation Scope and Bounded Capacities` subsection. That section distinguishes `1 MB` to `256 TB` on-disk geometry from `0 B` heap freestanding working sets before Phase `011`. All `9/9` mandatory `Vanguard` gates and `19/19` CTest targets pass cleanly.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["(root) (2 files, +54/-47)"]
    Commit --> S0
    Gate["Verification Gates"]
    S0 --> Gate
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

This closure replaces static test counts with live stdout parsing and records measured coverage ratios across `57` headers.

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 54 - 47 = 7
$$

$$
\mu_L = 50.50\ \text{LOC/file}, \qquad \sigma_L = 43.50\ \text{LOC/file}
$$

Each of the `46` GoogleTest command gates asserts at least one dynamically matched passing test:

$$
N_{\text{passed}}(g_i) \ge 1, \qquad i \in \{1, \dots, 46\}
$$

Host `gcov` coverage exceeds every project floor:

$$
C_L = 93.3\% \ge 90.0\%, \qquad C_F = 100.0\% \ge 95.0\%, \qquad C_B = 80.8\% \ge 70.0\%
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for remediation-r4-gate-closure-and-docs](figures/2026-12-26-remediation-r4-gate-closure-and-docs-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["(root)"]
    y-axis "Changed Lines" 0 --> 110
    bar [101]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `(root)` | 2 | +54 | -47 | 101 |

## 5. Verification Evidence

| Gate | Command / Scope | Exit | Evidence |
| :--- | :--- | ---: | :--- |
| `format` | `vanguard.py format .` | `0` | `PASS` (`75` files) |
| `dag` | `vanguard.py dag .` | `0` | `PASS` (`ModuleDagSpec`) |
| `doxygen` | `vanguard.py doxygen . build` | `0` | `PASS` (`509` HTML, `218` XML, `1273` declarations `100%`) |
| `ste100` | `vanguard.py ste100 . build` | `0` | `PASS` (`139` files, `3679` sentences) |
| `code-standards` | `vanguard.py code-standards . build` | `0` | `PASS` (`python=49, cpp=57, findings=0`) |
| `coverage` | `vanguard.py coverage . build` | `0` | `PASS` (`6033/6464` L `93.3%`, `349/349` F `100.0%`, `3871/4789` B `80.8%`) |
| `sanitisers` | `vanguard.py sanitisers . build` | `0` | `PASS` (`9/9` fuzzers x `5000` runs + `9/9` `ASan`/`UBSan`) |
| `test-matrix` | `vanguard.py test-matrix . build` | `0` | `PASS` (`profile=full, gates=49, categories=8/11, waivers=3`) |
| `sysml-verify` | `vanguard.py sysml-verify . build` | `0` | `PASS` (`66` requirements) |
| `ctest` | `ctest --test-dir build --output-on-failure` | `0` | `19/19` passed (`517.11 s`) |

- Live `tests_run_regex` parsing reports `unit_cas`: `7`, `unit_workspace`: `8`, `integration_workspace_merge`: `2`, and `security_workspace_sandbox`: `2`.

## 6. Risks, Limitations, and Trade-Offs

Three test-matrix waivers (`smoke`, `usability`, `accessibility`) remain tracked until Phase `012` adds `irondukectl`. Phases `001` through `009` keep bounded in-memory pools alongside optional `BlockDevice` callbacks before Phase `011` (`ironduke.elf`). `REVIEW.md` was removed after closing every audit finding across Stages R1 through R4. This commit changes `2` non-report files atomically on `main` for direct revertability.
