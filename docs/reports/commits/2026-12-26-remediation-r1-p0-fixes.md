# Engineering Report: Remediation R1 Critical Fixes

- **Date:** `2026-12-26`
- **Scope:** `20` non-report file(s), `+774` / `-205` lines (`Delta = +569` `LOC`)

## 1. Executive Summary

This commit remediates all Stage R1 critical safety, security, and corruption defects across Phases `001`, `002`, `003`, `005`, `006`, and `008`. It also advances the `tools/vanguard` submodule pointer to `ef3c1d3` for stricter proof hygiene enforcement. `SuperblockWire.hpp` replaces its repeating digest finaliser with asymmetric four-lane `ARX` diffusion across all `32 B`. `CheckpointCommitter.hpp` rejects non-consecutive generation skips so a `4k` jump never overwrites the previous valid ring slot. `Blake3Hasher.hpp`, `ChaChaPolyAead.hpp`, and `SubvolumeKeyStore.hpp` scrub stack secrets, hash long contexts, derive full `64`-bit nonces, bind slot state in `AAD`, and reclaim shredded slots.

`RaidZParityEngine.hpp` stages encoded shards locally before touching online drives and permits degraded full-stripe writes inside parity quorum. `PathResolver.hpp` raises `kMaxPathBytes` to `512 B`, enforces canonical bounds checks, and evaluates `..` after symlink expansion. `FileExtentMap.hpp` and `FileStreamIo.hpp` preserve inline bytes across promotion, split multi-block overwrites atomically, reject unbacked external reads, and reclaim unshared pool slots. `UefiBlockAdapter.hpp` verifies online `RAID-Z1` target shards against `BLAKE3` digests and reconstructs corrupted shards before return. `ImmutableExtentPin.hpp` enforces physical extent pins across all subvolumes, closing the cross-subvolume `TOCTOU` defect.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart LR
    Commit["Repository Diff"]
    S0["include (11 files, +439/-170)"]
    Commit --> S0
    S1["tests (6 files, +315/-13)"]
    Commit --> S1
    S2["verification (1 files, +18/-20)"]
    Commit --> S2
    S3["tools (1 files, +1/-1)"]
    Commit --> S3
    S4["models (1 files, +1/-1)"]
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

All eleven modified headers stay inside their existing `ModuleDagSpec` edges and preserve zero host `STL` includes. `SuperblockWire.hpp` keeps `diskDeps` empty without referencing `security/`. `ironduke_protocol.sysml` updates `kMaxPathBytes` from `256` to `512` before the matching `PathResolver.hpp` change.

## 3. Mathematical and Scientific Formulation

This remediation enforces consecutive superblock slot rotation, degraded `RAID-Z` write quorum, and cross-subvolume physical extent pin protection.

$$
\Delta L = L_{\text{added}} - L_{\text{deleted}} = 774 - 205 = 569
$$

$$
\mu_L = 48.95\ \text{lines/file}, \qquad \sigma_L = 35.53\ \text{lines/file}
$$

Consecutive checkpoint rotation prevents overwriting the last valid slot when generation rises past zero:

$$
(g_{\text{prev}} > 0) \implies \operatorname{slot}(g_{\text{next}}) = (\operatorname{slot}(g_{\text{prev}}) + 1) \bmod 4
$$

Degraded full-stripe `RAID-Z` writes commit only when offline drives stay inside parity capacity:

$$
N_{\text{offline}} \le N_{\text{parity}} \implies \text{stage}(D, P) \to \text{commitOnline}
$$

Global extent pinning denies mutation whenever any active pin overlaps the physical query range:

$$
\exists i:\ (P_i.\text{active} \land P_i.\text{count} > 0 \land P_i.\text{ext} \cap Q \neq \emptyset) \implies \text{pinned}(Q)
$$

Aggregate `gcov` coverage across all `57` headers exceeds every mandatory floor:

$$
c_{\text{line}} = 94.2\% \ge 90.0\%, \qquad c_{\text{branch}} = 82.7\% \ge 70.0\%
$$

## 4. Quantitative Findings and Visualisations

![Subsystem diff profile for remediation-r1-p0-fixes](figures/2026-12-26-remediation-r1-p0-fixes-diff-profile.svg)

```mermaid
xychart-beta
    title "Total Line Churn by Subsystem (LOC)"
    x-axis ["include", "tests", "verification", "tools", "models"]
    y-axis "Changed Lines" 0 --> 610
    bar [609, 328, 38, 2, 2]
```

| Subsystem | Files | Added | Deleted | Total Churn |
| :--- | ---: | ---: | ---: | ---: |
| `include` | 11 | +439 | -170 | 609 |
| `tests` | 6 | +315 | -13 | 328 |
| `verification` | 1 | +18 | -20 | 38 |
| `tools` | 1 | +1 | -1 | 2 |
| `models` | 1 | +1 | -1 | 2 |

## 5. Verification Evidence

| Gate | Command / Scope | Exit | Evidence |
| :--- | :--- | ---: | :--- |
| `ctest` | `ctest --test-dir build -E sysml_verify` (`18` tests) | `0` | `18/18` passed (`134.89 s`) |
| `format` | `vanguard.py format .` (`75` files) | `0` | `PASS` |
| `dag` | `vanguard.py dag .` (`ModuleDagSpec`) | `0` | `PASS` |
| `doxygen` | `vanguard.py doxygen . build` (`57` headers) | `0` | `PASS` (`2.53 s`) |
| `ste100` | `vanguard.py ste100 . build` | `0` | `PASS` (`0.67 s`) |
| `code-standards` | `vanguard.py code-standards . build` (`57` headers) | `0` | `0` findings (`2.59 s`) |
| `coverage` | `vanguard.py coverage . build` (`57` headers) | `0` | `94.2%` L, `100.0%` F, `82.7%` B (`21.56 s`) |
| `sanitisers` | `vanguard.py sanitisers . build` (`ASan`/`UBSan` + `9` fuzzers) | `0` | `PASS` (`41.52 s`) |
| `test-matrix` | `vanguard.py test-matrix . build` (`49` gates) | `0` | `PASS` (`65.03 s`) |
| `esbmc` | `5` affected harnesses (`ESBMC 8.9.0`) | `0` | `116/116` properties passed (`19 s`) |
| `sysml-verify` | `vanguard.py sysml-verify . build` (`66` requirements) | `1` | ABI/traceability `PASS`; `51` pre-existing `SMT` findings (Stage R3) |

- Test matrix status: `PASS` (49 gates executed).
- Coverage: line `94.2%`, function `100.0%`, branch `82.7%`.
- `sysml-verify`: ABI, traceability, and zero-orphan checks `PASS`; `51` pre-existing `SMT` hygiene findings remain for Stage R3.

## 6. Risks, Limitations, and Trade-Offs

Stage R1 closes critical safety, security, and corruption bugs without yet replacing the RAM-backed prototypes in `raid`, `cow`, `posix`, `boot`, `cas`, or `workspace`. Stage R2 addresses storage layering, `ARC` eviction, `128`-entry `GPT` support, payload replication, and `clean-allow` decomposition. Stage R3 resolves all `51` `SMT` hygiene findings reported by `tools/vanguard` at `ef3c1d3` and strengthens `TLA+`, `ESBMC`, and fuzzers. `REVIEW.md` remains untracked as the working checklist until all remediation stages finish. This commit changes `20` non-report files atomically on `main` for direct revertability.
