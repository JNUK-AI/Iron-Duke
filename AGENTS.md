# Agent Engineering Guide

This guide defines mandatory rules for contributors and automated agents working on **Iron Duke**. The project delivers an `MIT`-licensed, formally verified `C++23` Copy-on-Write (`CoW`) filesystem driven by `SysML` v2 and `Vanguard`.

<!-- vanguard:incident-response:start v1 -->
## Mandatory incident escalation

When a credible defect, near-miss, or verification omission emerges, start incident triage immediately.
Read `tools/vanguard/.agents/skills/engineering-incident-response/SKILL.md`.
Do not wait for a request to investigate why verification missed the defect.

Keep the original task in scope. Separate suspected defects from confirmed escapes.
For each finding, report expected behaviour, observed evidence, first failed obligation, and prevention decision.

For read-only reviews, report provisional records inline. Preserve local approval rules for edits.
If the skill is unavailable, run this triage inline and report the missing path.
A test that catches an ordinary defect as intended needs no escape record.
<!-- vanguard:incident-response:end -->

## Mandatory Engineering Rules

- **Model-First `SysML` v2:** Update `models/sysml/` before adding or changing headers. Add direct `doc /* ... */` text to every `package` and `def`, and wire every definition to a usage.
- **Normative Citations:** Tag every `requirement def` with `@NormativeRef` (`standard`, `volume`, `clause`, `normType`, `uri`) pointing to `docs/ironduke-standard.md`.
- **Zero Host `STL` in Core Headers:** Include only `<stddef.h>`, `<stdint.h>`, and sibling `ironduke/` headers inside `include/ironduke/`.
- **Zero `Ring-0` Growth:** Keep all storage logic, `RAID` pools, cryptography, boot readers, and `ironduke.elf` outside `VictoriOS` `Ring-0`.
- **Formal Proofs:** Pair requirements with `Z3` `SMT` (`unsat`, `sat`, mutant `sat`), `TLA+`/`TLC`, or `ESBMC` (`VANGUARD_VACUITY_PROBE`) proofs.
- **Clean Code and `MISRA C++:2023`:** Follow `tools/vanguard/rules/CODING_STANDARDS.md`. Keep functions `<= 50` lines, `<= 5` parameters, `<= 4` nesting levels, and `<= 12` complexity. Match namespaces to directory paths.
- **Acyclic `DAG`:** Keep all `include/ironduke/<module>/` headers strictly inside the `ModuleDagSpec` topological order.
- **Doxygen and Style:** Add `///` Doxygen comments to every declaration. Write active British English `ASD-STE100` prose of `<= 25` words (`<= 20` procedural) with metric `SI` units (`B`, `kB`, `MB`, `TB`, `ms`, `s`, `Hz`).
- **Coverage and Sanitisers:** Maintain `gcov` at `>= 90%` lines, `>= 95%` functions, and `>= 70%` branches (`>= 80%` lines and `>= 60%` branches per file). Keep `ASan`/`UBSan` and `libFuzzer` suites green.
- **Mutation and Assurance Governance:** Enable `strict_mutation_match = true` with `expected_failure_regex` matchers on source mutants. Run `environment-check`, `escape-check`, `assurance-history`, and `assurance-debt` to audit governance and debt.
- **Commit Reports:** Include a `docs/reports/commits/YYYY-MM-DD-<slug>.md` report with an Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths for substantive commits.

## Mandatory Verification Commands

```bash
python3 tools/vanguard/vanguard.py format .
python3 tools/vanguard/vanguard.py dag .
python3 tools/vanguard/vanguard.py doxygen . build
python3 tools/vanguard/vanguard.py ste100 . build
python3 tools/vanguard/vanguard.py code-standards . build
python3 tools/vanguard/vanguard.py coverage . build
python3 tools/vanguard/vanguard.py sanitisers . build
python3 tools/vanguard/vanguard.py test-matrix . build
python3 tools/vanguard/vanguard.py sysml-verify . build
python3 tools/vanguard/vanguard.py environment-check .
python3 tools/vanguard/vanguard.py escape-check .
python3 tools/vanguard/vanguard.py assurance-history . build
python3 tools/vanguard/vanguard.py assurance-debt .
python3 tools/vanguard/vanguard.py incident-policy . --check --vanguard-rel tools/vanguard
```

## Agent Skills

Discover Vanguard skills under `tools/vanguard/.agents/skills/*/SKILL.md` (`16` skills):

- **Incident Coordination:** Read `engineering-incident-response` when a credible defect, near-miss, or verification omission emerges.
- **Requirements Capture:** Read `greenfield-requirements-capture` or `feature-requirements-capture` when scoping plans or requirement deltas.
- **Assurance Skills (Git Submodule Paths):** Discover additional Vanguard skills under `tools/vanguard/.agents/skills/`. These cover environment provisioning, diagnosis, upgrades, reproducibility, escapes, and rule governance. They also cover corpus maintenance, post-release review, portfolio checks, impact, debt, and releases.
