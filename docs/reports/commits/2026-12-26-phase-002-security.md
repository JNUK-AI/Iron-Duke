# Engineering Report: Phase 002 Security

- **Date:** `2026-12-26`
- **Scope:** `25` non-report file(s), `+3412` / `-23` lines (`Delta = +3389` `LOC`)

## 1. Executive Summary

This commit implements **Phase `002`** (`REQ-ID-002` and `REQ-ID-002-01` through `REQ-ID-002-07`) for **Iron Duke**. Seven freestanding `C++23` headers in `include/ironduke/security/` deliver constant-time `256`-bit `BLAKE3`, Merkle block verification, `ChaCha20-Poly1305` `AEAD`, key shredding, volatile zeroing, `GF(256)` parity, and online scrubbing. Formal `Z3`, `TLA+`, and vacuity-checked `ESBMC` proofs verify nonce injectivity, post-shred denial, Cauchy shard bounds, and fail-closed scrub isolation. Official `BLAKE3` and `RFC 8439` vectors pass with `98.8%` line coverage, `100.0%` function coverage, and `93.4%` branch coverage.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["include (7 files, +1852/-0)"]
    Commit --> S0
    S1["tests (2 files, +651/-0)"]
    Commit --> S1
    S2["verification (7 files, +516/-0)"]
    Commit --> S2
    S3["models (4 files, +269/-6)"]
    Commit --> S3
    S4["(root) (3 files, +105/-9)"]
    Commit --> S4
    S5["phases (1 files, +8/-8)"]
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

The `security` module depends exclusively on `disk` inside `ModuleDagSpec` with zero host `STL` headers. Every encrypted block binds `(subvolumeId, blockIdx, generation)` into both its `96`-bit `ChaCha20-Poly1305` nonce and its `BLAKE3` Merkle key. Bounded online scrubbing repairs one to three damaged Cauchy `GF(256)` shards and isolates unrecoverable stripes safely.

## 3. Mathematical and Scientific Formulation

Bijective `96`-bit nonce packing partitions `24`-bit subvolume, `36`-bit block, and `36`-bit generation fields cleanly.

$$
n = s + 2^{24} b + 2^{60} g
$$

`Poly1305` authenticates `AAD` and ciphertext inside the prime field below.

$$
p = 2^{130} - 5
$$

Cauchy `GF(256)` parity coefficients invert distinct row and column `XOR` coordinates over `0x11D`.

$$
c_{p,d} = (p \oplus (16 + d))^{-1}
$$

Structural `gcov` coverage exceeds Phase `002` line and branch floors across all fourteen headers.

$$
c_{\text{line}} = 98.8\% \ge 90.0\%, \qquad c_{\text{branch}} = 93.4\% \ge 70.0\%
$$

Repository diff churn and per-file dispersion capture the Phase `002` engineering footprint.

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 3412 - 23 = 3389
$$

$$
\mu_L = 137.40\ \text{lines/file}, \qquad \sigma_L = 142.47\ \text{lines/file}
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for phase-002-security](figures/2026-12-26-phase-002-security-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["include", "tests", "verification", "models", "(root)", "phases"]
    y-axis "Changed Lines" 0 --> 1860
    bar [1852, 651, 516, 275, 114, 16]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `include` | 7 | +1852 | -0 | 1852 |
| `tests` | 2 | +651 | -0 | 651 |
| `verification` | 7 | +516 | -0 | 516 |
| `models` | 4 | +269 | -6 | 275 |
| `(root)` | 3 | +105 | -9 | 114 |
| `phases` | 1 | +8 | -8 | 16 |
| `docs` | 1 | +11 | -0 | 11 |

## 5. Verification Evidence

| Gate | Command | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `format` | `vanguard.py format .` | `PASS` | Clean `clang-format` across `18` source files. |
| `dag` | `vanguard.py dag .` | `PASS` | Acyclic `disk -> security` `ModuleDagSpec` verified. |
| `doxygen` | `vanguard.py doxygen . build` | `PASS` | `264` declarations `100%` documented. |
| `ste100` | `vanguard.py ste100 . build` | `PASS` | Zero prose, British English, or `SI` errors. |
| `code-standards` | `vanguard.py code-standards . build` | `PASS` | Zero `MISRA C++:2023` findings or `C++23` exemptions. |
| `coverage` | `vanguard.py coverage . build` | `PASS` | Line `98.8%`, function `100.0%`, branch `93.4%`. |
| `sanitisers` | `vanguard.py sanitisers . build` | `PASS` | `ASan`/`UBSan` clean, `5000` runs per fuzzer. |
| `test-matrix` | `vanguard.py test-matrix . build` | `PASS` | `14` gates across `8/11` categories (`3` waivers). |
| `sysml-verify` | `vanguard.py sysml-verify . build` | `PASS` | `16/16` requirements verified with formal proofs. |
| `commit-report` | `vanguard.py commit-report . build --staged` | `PASS` | Valid report, `SVG`, Mermaid, and maths. |

## 6. Risks, Limitations, and Trade-Offs

- Three functions (`hashWithWords`, `poly1305Mac`, and `reconstructShards`) carry `clean-allow: CC-001, CC-004` to stay within the `10`-symbol leaf cap.
- `SubvolumeKeyStore` holds at most `16` wrapped slots in memory until Phase `004` persists subvolume trees inside `CoW` `B+tree` blocks.
- Reverting this single commit removes all Phase `002` security code, proofs, and tests with zero `disk` or kernel edits.
