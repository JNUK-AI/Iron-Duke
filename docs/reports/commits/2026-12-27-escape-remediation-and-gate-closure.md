# Engineering Report: Escape Remediation And Gate Closure

- **Date:** `2026-12-27`
- **Scope:** `71` non-report file(s), `+2393` / `-152` lines (`Delta = +2241` LOC)

## 1. Executive Summary

This change closes pre-release escapes `ESC-ID-2026-001` through `ESC-ID-2026-008` across all twelve Iron Duke modules. It adopts Vanguard `0dc51ac`, fixes `include_regex`, and enables every new opt-in verification gate in `vanguard.toml`.

The commit repairs `Poly1305` carry propagation, key-wrap monotonicity, scrub healing, rollback compaction, `POSIX` invariants, `Workspace` atomicity, `VectorQuantiser` scaling, and `ServerLifecycle` field preservation. It adds four stateful differential fuzzers, two dedicated leaf `SMT` proofs, full enumerator coverage, and owned waiver metadata in `verification/assurance_debt.json`. All verification gates pass with zero blockers.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["verification (35 files, +1362/-27)"]
    Commit --> S0
    S1["tests (12 files, +652/-5)"]
    Commit --> S1
    S2["include (19 files, +293/-99)"]
    Commit --> S2
    S3["(root) (1 files, +54/-5)"]
    Commit --> S3
    S4["models (2 files, +21/-11)"]
    Commit --> S4
    S5["src (1 files, +10/-4)"]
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

`Poly1305` final reduction computes the tag modulo $p = 2^{130} - 5$ with full carry propagation across limbs $1..4$ before adding the pad:

$$
\text{tag} = \left(h \bmod \left(2^{130} - 5\right) + s\right) \bmod 2^{128}
$$

Vector normalisation scales every component by $M = \max_i |x_i|$ before squaring to prevent overflow during Newton-Raphson square-root convergence:

$$
\hat{v}_i = \frac{x_i / M}{\sqrt{\sum_{j=0}^{d-1} (x_j / M)^2}}
$$

For each bound `C++` enumeration $E_{\text{cpp}}$ with waiver set $W_{\text{enum}}$, formal proof coverage enforces:

$$
\forall e \in E_{\text{cpp}},\quad e \in E_{\text{model}} \lor e \in W_{\text{enum}}
$$

Host `gcov` coverage exceeds every configured threshold using exact integer counts:

$$
C_{\text{line}} = \frac{7576}{8083} = 93.7\%, \qquad C_{\text{func}} = \frac{466}{467} = 99.8\%
$$

$$
C_{\text{branch}} = \frac{4940}{6102} = 81.0\%
$$

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 2393 - 152 = 2241
$$

$$
\mu_L = 35.85\ \text{LOC/file}, \qquad \sigma_L = 70.74\ \text{LOC/file}
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for escape-remediation-and-gate-closure](figures/2026-12-27-escape-remediation-and-gate-closure-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["verification", "tests", "include", "(root)", "models", "src"]
    y-axis "Changed Lines" 0 --> 1390
    bar [1389, 657, 392, 59, 32, 14]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `verification` | 35 | +1362 | -27 | 1389 |
| `tests` | 12 | +652 | -5 | 657 |
| `include` | 19 | +293 | -99 | 392 |
| `(root)` | 1 | +54 | -5 | 59 |
| `models` | 2 | +21 | -11 | 32 |
| `src` | 1 | +10 | -4 | 14 |
| `tools` | 1 | +1 | -1 | 2 |

## 5. Verification Evidence

| Gate | Command / Scope | Exit | Evidence |
| :--- | :--- | ---: | :--- |
| `format` | `python3 tools/vanguard/vanguard.py format .` | `0` | `PASS` (`108` files) |
| `dag` | `python3 tools/vanguard/vanguard.py dag .` | `0` | `PASS` (`0` unused edges, `9` port connections) |
| `doxygen` | `CCACHE_DISABLE=1 python3 tools/vanguard/vanguard.py doxygen . build` | `0` | `PASS` (`594` HTML, `263` XML, `1499` declarations `100%`) |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 . build` | `0` | `PASS` (`177` files, `4464` sentences) |
| `code-standards` | `CCACHE_DISABLE=1 python3 tools/vanguard/vanguard.py code-standards . build` | `0` | `PASS` (`python=64`, `cpp=75`, `findings=0`) |
| `coverage` | `CCACHE_DISABLE=1 python3 tools/vanguard/vanguard.py coverage . build` | `0` | `PASS` (`93.7%` lines, `99.8%` functions, `81.0%` branches) |
| `sanitisers` | `CCACHE_DISABLE=1 python3 tools/vanguard/vanguard.py sanitisers . build` | `0` | `PASS` (`18/18` libFuzzer, `6/6` stateful diff, `16/16` ASan/UBSan) |
| `test-matrix` | `CCACHE_DISABLE=1 python3 tools/vanguard/vanguard.py test-matrix . build` | `0` | `PASS` (`77` gates, `11/11` categories, `waivers=0`) |
| `formal` | `Z3` `SMT`, `TLC` `TLA+`, `ESBMC` (`VANGUARD_VACUITY_PROBE`) | `0` | `64/64` `SMT`, `12/12` `TLA+`, `13/13` `ESBMC` |
| `environment-check` | `python3 tools/vanguard/vanguard.py environment-check .` | `0` | `PASS` (`6` tools pinned, `provider=native`) |
| `escape-check` | `python3 tools/vanguard/vanguard.py escape-check .` | `0` | `PASS` (`8` closed records, `vanguard=0dc51acb0939`) |
| `assurance-history` | `python3 tools/vanguard/vanguard.py assurance-history . build` | `0` | `PASS` (`0` observations, `11` metrics) |
| `assurance-debt` | `python3 tools/vanguard/vanguard.py assurance-debt .` | `0` | `PASS` (`71` owned items, `blockers=0`) |

## 6. Risks, Limitations, and Trade-Offs

Seventy-one tracked `BMC` waivers, suppression caps, and ignorelist entries remain recorded in `verification/assurance_debt.json` with review date `2027-06-30`. Engineers must burn down or renew those exceptions before expiry because automatic renewal is disabled.

Bounded `libFuzzer` runs execute `5000` iterations per target and do not replace unbounded formal proofs or production fault soak tests. If an integration defect appears, revert this commit cleanly. A fresh end-to-end `sysml-verify . build` run follows immediately after committing `HEAD`.
