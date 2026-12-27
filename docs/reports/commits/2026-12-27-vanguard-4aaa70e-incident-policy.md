# Engineering Report: Adopt Vanguard `4aaa70e` and Incident Escalation Policy

- **Date:** `2026-12-27`
- **Scope:** `2` non-report file(s), `+19` / `-2` lines (`Delta = +17` LOC)

## 1. Executive Summary

This commit updates the `tools/vanguard` submodule from `0dc51ac` to `4aaa70e` and applies the managed incident escalation block to `AGENTS.md`. The update adds `engineering-incident-response`, `incident-policy`, and `incident-eval` to Iron Duke's mandatory verification guidance. It modifies `2` files with `+19` and `-2` lines (`Delta = +17` LOC). Both `incident-policy --check` and `ste100` pass with exit code `0`.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["(root) (1 files, +18/-1)"]
    Commit --> S0
    S1["tools (1 files, +1/-1)"]
    Commit --> S1
    Gate["Verification Gates"]
    S0 --> Gate
    S1 --> Gate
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

Let $M_{\text{policy}}(f)$ denote the managed block predicate for file $f$. Let $S_{\text{skill}}(p)$ denote coordinator skill availability at relative path $p$. Policy conformance holds when:

$$
P_{\text{compliant}}(f, p) \iff M_{\text{policy}}(f) = \text{current} \;\land\; S_{\text{skill}}(p) = \text{true}
$$

Applying `incident-policy --apply` is idempotent: a repeat invocation leaves byte count unchanged ($\Delta B = 0\ \text{B}$) and exits with status `0`.

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 19 - 2 = 17
$$

$$
\mu_L = 10.50\ \text{LOC/file}, \qquad \sigma_L = 8.50\ \text{LOC/file}
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for vanguard-4aaa70e-incident-policy](figures/2026-12-27-vanguard-4aaa70e-incident-policy-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["(root)", "tools"]
    y-axis "Changed Lines" 0 --> 20
    bar [19, 2]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `(root)` | 1 | +18 | -1 | 19 |
| `tools` | 1 | +1 | -1 | 2 |

## 5. Verification Evidence

| Command | Exit Code | Key Output |
| :--- | ---: | :--- |
| `python3 tools/vanguard/vanguard.py incident-policy . --check --vanguard-rel tools/vanguard` | `0` | `status=current skill_available=True target=AGENTS.md` |
| `python3 tools/vanguard/vanguard.py ste100 . build` | `0` | `ASD-STE100 check passed (178 files, 4499 sentences checked).` |

## 6. Risks, Limitations, and Trade-Offs

- **Submodule Pin Coupling:** `AGENTS.md` references `tools/vanguard/.agents/skills/engineering-incident-response/SKILL.md`. Checking out an older `tools/vanguard` commit before `888b704` causes `incident-policy --check` to report `skill_available=False`.
- **Managed Block Integrity:** Local edits inside the `vanguard:incident-response` delimiters cause `incident-policy` to report drift and refuse automatic overwrite.
- **Rollback Strategy:** Revert this commit with `git revert HEAD` to restore `AGENTS.md` and pin `tools/vanguard` back to `0dc51ac`.
