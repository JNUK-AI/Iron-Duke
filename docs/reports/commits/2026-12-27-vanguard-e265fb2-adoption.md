# Engineering Report: Vanguard `e265fb2` Adoption

- **Date:** `2026-12-27`
- **Scope:** `4` non-report file(s), `+23` / `-1` lines (`Delta = +22` LOC)

## 1. Executive Summary

This change updates `tools/vanguard` from `978aa0b` to `e265fb2` and enforces Vanguard Releases A through E across Iron Duke. It enables `strict_mutation_match = true` with `expected_failure_regex` matchers on all `8` curated mutants inside `vanguard.toml`. It also provisions `verification/escapes/.gitkeep` and updates `AGENTS.md` with new governance commands and agent skills.

All mandatory verification checks pass under `e265fb2`. `sysml-verify` confirms `62` `Z3` `SMT` proofs, `12` `TLA+` models, `13` `ESBMC` harnesses, and `77` test matrix gates. `resilience_stream_mutation` kills `8/8` mutants against unmodified baselines, and `test-matrix` emits a fresh v2 `run_manifest.json`.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Vanguard e265fb2 Update"]
    S0["vanguard.toml (strict mutation matchers)"]
    S1["tools/vanguard (978aa0b to e265fb2)"]
    S2["verification/escapes (.gitkeep)"]
    S3["AGENTS.md (rules, commands, skills)"]
    Commit --> S0
    Commit --> S1
    Commit --> S2
    Commit --> S3
    Gate["v2 Verification and Run Manifest"]
    S0 --> Gate
    S1 --> Gate
    S2 --> Gate
    S3 --> Gate
```

```mermaid
sequenceDiagram
    autonumber
    participant Dev as Developer or Agent
    participant Matrix as test-matrix
    participant Mut as source_mutation
    participant Manifest as run_manifest.json
    Dev->>Matrix: Run sysml-verify . build
    Matrix->>Manifest: Record pre_source_digest and run_id
    Matrix->>Mut: Verify unmodified baseline copy
    Mut->>Mut: Apply mutant and check expected_failure_regex
    Mut-->>Matrix: Return KILLED (8/8)
    Matrix->>Manifest: Record post_source_digest and artefact hashes
    Matrix-->>Dev: Report PASS with status COMPLETE
```

### Summary of Adopted Vanguard `e265fb2` Controls

- **Strict Mutation Matching:** `resilience_stream_mutation` sets `strict_mutation_match = true`. Each mutant declares an `expected_failure_regex` matcher matching its target GoogleTest failure.
- **Defect Escape Registry:** `verification/escapes/.gitkeep` establishes the tracked local directory scanned by `escape-check`.
- **Assurance Governance Documentation:** `AGENTS.md` records `environment-check`, `escape-check`, `assurance-history`, `assurance-debt`, and skill paths under `tools/vanguard/.agents/skills/*/SKILL.md`.
- **v2 Run Manifest Provenance:** `test-matrix` now emits `run_manifest.json` and `coverage_coverage_gcov.json` with `"meets_thresholds": true`.

## 3. Mathematical and Scientific Formulation

Every run manifest binds pre-execution and post-execution workspace digests so source drift fails closed:

$$
H_{\text{pre}} = H_{\text{post}} = \text{SHA-256}(\text{workspace})
$$

Strict mutation matching measures exact expected kills across the curated mutant set $M$:

$$
K_{\text{strict}} = \frac{|\{m \in M : \text{outcome}(m) = \text{killed}\}|}{|M|} = \frac{8}{8} = 100\%
$$

Aggregate host coverage ratios satisfy all configured thresholds using exact integer counts:

$$
C_{\text{line}} = \frac{7465}{7959} = 93.8\%, \qquad C_{\text{func}} = \frac{463}{464} = 99.8\%
$$

$$
C_{\text{branch}} = \frac{4842}{5964} = 81.2\%
$$

Diff churn across the `3` changed subsystems totals:

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 23 - 1 = 22
$$

$$
\mu_L = 6.00\ \text{LOC/file}, \qquad \sigma_L = 4.64\ \text{LOC/file}
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for vanguard-e265fb2-adoption](figures/2026-12-27-vanguard-e265fb2-adoption-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["(root)", "tools", "verification"]
    y-axis "Changed Lines" 0 --> 30
    bar [21, 2, 1]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `(root)` | 2 | +21 | -0 | 21 |
| `tools` | 1 | +1 | -1 | 2 |
| `verification` | 1 | +1 | -0 | 1 |

## 5. Verification Evidence

All commands ran on `2026-12-26` against `tools/vanguard` `e265fb2cd6ad` and exited `0`:

| Command | Result | Key Metrics |
| :--- | :--- | :--- |
| `format .` | `PASS` | `104` files compliant |
| `dag .` | `PASS` | Acyclic `12`-module `DAG` |
| `doxygen . build` | `PASS` | `594` `HTML`, `263` `XML`, `1493` declarations |
| `ste100 . build` | `PASS` | `174` files, `4419` sentences |
| `code-standards . build` | `PASS` | `python=62`, `cpp=74`, `findings=0` |
| `coverage . build` | `PASS` | `93.8%` lines, `99.8%` functions, `81.2%` branches |
| `environment-check .` | `PASS` | `provider=native`, `6` pinned tools |
| `escape-check .` | `PASS` | `0` records, `vanguard=e265fb2cd6ad` |
| `assurance-history . build` | `PASS` | `0` observations, `11` metrics |
| `assurance-debt .` | `PASS` | `0` items, `blockers=0` |
| `cmake --build build -j` | `PASS` | No work to do |
| `sysml-verify . build` | `PASS` | `88` reqs, `62` `SMT`, `12` `TLA+`, `13` `ESBMC`, `77` matrix gates |

Selected `test-matrix` gates inside `sysml-verify`:

- `coverage_gcov`: `PASS`, `74` checks, `64.168 s`, `437724 kB` peak `RSS`.
- `fuzz_sanitisers`: `PASS`, `30` checks, `157.173 s`, `589153 kB` peak `RSS`.
- `resilience_stream_mutation`: `PASS`, `8/8` `KILLED`, `49.139 s`, `401302 kB` peak `RSS`.

## 6. Risks, Limitations, and Trade-Offs

- **Native Execution Mode:** `environment-check .` stays on `provider = "native"` because `esbmc` `8.9.0` is absent from Vanguard's stock `containers/full/Containerfile`. Optional `OCI` execution needs a custom pinned image matching `verification/toolchain.lock`.
- **Internal Rule Commands:** `rule-audit` and `rule-test` inspect Vanguard-internal `registry.json` and `corpus_manifest.json` files absent from consumer repositories.
- **Release Bundle Coverage Input:** `release-bundle` in `e265fb2` reads `python_coverage_summary.json` automatically and requires `--evidence-json` for traceability and proof summaries.
- **Rollback Strategy:** Revert this commit to restore `tools/vanguard` `978aa0b`, previous `vanguard.toml`, and prior `AGENTS.md`.
