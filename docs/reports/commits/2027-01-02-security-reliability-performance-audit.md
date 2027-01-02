# Engineering Report: 2027 Security, Reliability, and Performance Audit

- **Date:** `2027-01-02`
- **Repository:** `IronDuke` (base revision `fd789d952d31b4af93880f256218680586555100`)
- **Requirements Impacted:** `REQ-ID-004-11`, `REQ-ID-005-07`, `REQ-ID-007-08`, `REQ-ID-011-06`, `REQ-ID-001`..`REQ-ID-012`
- **Author / Reviewer:** `ironduke-maintainers`

## 1. Executive Summary

This report documents the comprehensive security, reliability, and performance audit across all `12` `Iron Duke` `C++23` modules and `irondukectl`. The audit identified `7` verified defects, reopened `ESC-ID-2026-012`, recorded `ESC-ID-2027-001` through `ESC-ID-2027-006`, and resolved all `21` escape records.

Model-first remediation added `4` `SysML` v2 leaf requirements, `4` `Z3` `SMT` proofs, `5` strict source mutants, and `64`-bit `SWAR` `GF(256)` parity acceleration. All `14` mandatory `Vanguard` gates pass across both Debian host `GCC 14.2.0` and offline Fedora 44 `OCI` `GCC 16.2.1` with zero test waivers.

## 2. Architectural and Behavioural Analysis

The remediation strengthens authentication order, portal subvolume tracking, boot `RAID-Z1` shard identity, and rollback atomicity across the acyclic `12`-module `DAG`.

```mermaid
flowchart TD
    Audit["Security, Reliability & Performance Audit"] --> Esc["Reopen ESC-012 & Log ESC-2027-001..006"]
    Esc --> Model["Update Standard, SysML v2 & 4 Leaf REQs"]
    Model --> Code["Harden 12 C++23 Modules & irondukectl"]
    Code --> Perf["SWAR GF(256), AEAD Hoist & Block-Span Reads"]
    Perf --> Proofs["75 Z3 SMT, 12 TLA+ & 13 ESBMC + Vacuity"]
    Proofs --> Verify["78 Test-Matrix Gates & 18 Strict Mutants"]
    Verify --> Close["Close 21 Escapes & Align OCI Toolchain Lock"]
```

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Caller or Agent
    participant Gate as AuthorityGate
    participant Badge as CapabilityBadge
    participant Tree as Namespace View
    Caller->>Gate: Request operation with badge
    Gate->>Badge: Authenticate keyed BLAKE3 MAC first
    alt MAC invalid or subvolume mismatch
        Badge-->>Caller: Reject before probing directory tree
    else MAC valid and subvolume matches
        Gate->>Tree: Walk parents with cycle and orphan guards
        Tree-->>Caller: Grant only on verified ancestor match
    end
```

### Coordinated Finding-to-Escape Mapping

| Finding | Escape | Subsystem | Summary of Remediation |
| :--- | :--- | :--- | :--- |
| `FIND-ID-2027-001` | `ESC-ID-2027-001` | `workspace` | `stageBranchEdit` authenticates caller badges against the stored `badgeVerifyKey`. |
| `FIND-ID-2027-002` | `ESC-ID-2027-002` | `access` | `AuthorityGate` checks MAC before subtree walks and fails closed on cycles. |
| `FIND-ID-2027-003` | `ESC-ID-2027-003` | `posix` | `PathResolver` restores `subvolStack` on parent steps and rejects portal cycles. |
| `FIND-ID-2027-004` | `ESC-ID-2026-012` | `boot` | `UefiBlockAdapter` derives `RAID-Z1` `shardBlockId` from `stripeIndex` and rejects generation `0`. |
| `FIND-ID-2027-005` | `ESC-ID-2027-004` | `cli` | `CommandRouter` freezes `Unknown` on parse errors; `main.cpp` uses `fseeko` and `fsync`. |
| `FIND-ID-2027-006` | `ESC-ID-2027-005` | `raid`, `cow`, `meta`, `ipc` | Added count, enum, padding, null-byte, overflow, and `volatileZero` guards. |
| `FIND-ID-2027-007` | `ESC-ID-2027-006` | `cow`, `cas`, `workspace`, `cli`, `ipc` | Fixed rollback leaks, shadow rename mirrors, double-reclaim, and `Stopped` preservation. |

## 3. Mathematical and Scientific Formulation

The `64`-bit `SWAR` `GF(256)` multiplication kernel processes $w = 8$ lanes simultaneously using irreducible polynomial `0x11B`:

$$
y_j = \bigoplus_{b=0}^{7} \left( c_b \cdot x_j \cdot \alpha^b \bmod P(\alpha) \right), \qquad j \in \{0,\ldots,7\}
$$

Block-boundary caching in `FileExtentMap` and `FileStreamIo::preadStream` reduces extent lookups for a sequential read of length $L$ bytes from $O(L)$ to:

$$
Q(L) = \left\lceil \frac{L}{4096\,\text{B}} \right\rceil
$$

This removes $4095$ redundant lookups per `4096 B` block (`4096x` reduction on aligned block reads).

For `RAID-Z1` with two data shards ($D = 2$), stripe index $k$, and logical shard $s \in \{0, 1\}$, `UefiBlockAdapter::verifyRaidZ1TargetShard` binds Merkle verification to:

$$
\operatorname{id}(k, s, g) = (\text{subvolumeId},\; 2k + s,\; g), \qquad g \ge 1
$$

The `REQ-ID-012-04.py` proof verifies shard-rotation injectivity over unbounded stripe index $k \ge 0$ and pool width $m \in \{2,\ldots,16\}$ via linear Euclidean witnesses:

$$
s_1 \ne s_2 \;\land\; 0 \le s_1, s_2 < m \;\land\; r_i = (k + s_i) - m \cdot q_i \implies r_1 \ne r_2
$$

## 4. Quantitative Findings and Visualisations

![Iron Duke 2027 Audit Remediation Metrics](figures/2027-01-02-audit-remediation-metrics.svg)

| Metric | Baseline | Post-Audit | Delta | Unit |
| :--- | ---: | ---: | ---: | :--- |
| Traced `SysML` v2 requirements | `95` | `99` | `+4` | `requirements` |
| Traced `@satisfies` symbols | `623` | `658` | `+35` | `symbols` |
| `ABI` layout constants | `98` | `100` | `+2` | `constants` |
| Formal proof artefacts | `96` | `100` | `+4` | `proofs` |
| Strict source mutants killed | `13` | `18` | `+5` | `mutants` |
| Closed escape records | `15` | `21` | `+6` | `records` |
| `BLAKE3` max stack depth | `64` | `56` | `-8` | `levels` |
| `AEAD` barriers per `4096 B` block | `64` | `1` | `-63` | `barriers` |
| Extent lookups per `4096 B` read | `4096` | `1` | `-4095` | `lookups` |
| Host `gcov` line coverage | `93.8` | `92.2` | `-1.6` | `%` |

*Note: New fail-closed error paths expanded total measured lines to `9000`, keeping coverage above the `90.0%` floor (`92.2%` lines, `99.4%` functions, `78.0%` branches).*

## 5. Verification Evidence

- **Toolchain alignment (`toolchain-upgrade-assessment`):** Aligned `verification/toolchain.lock` to portable `${VANGUARD_TOOLS_DIR}` paths matching offline `OCI` image `ghcr.io/jnuk-ai/victorios-ci@sha256:ac475aa119d146a9db7df2de11e41e13cce82f4e142c2bb46a71947ec5129009` (`REVIEW_FOR_PROMOTION`, prior digests retained in `verification/escapes/VERIFICATION_INTEGRITY_REVIEW.md`).
- **Compiler parity:** Clean `-Wall -Wextra -Wpedantic -Werror` Release builds on both Debian `GCC 14.2.0` and Fedora 44 `GCC 16.2.1` after rewriting `FileStreamIo::preadStream` into a single block-cached loop.
- **Formal proofs (`sysml-verify` in offline `OCI`):** `syster` validated `5` files and `ABI` checked `16` enums with `100` constants. All `75/75` `Z3` `SMT` (`REQ-ID-012-04.py` in `1.819 s`), `12/12` `TLA+`/`TLC` (`0.749 s` to `1.131 s`), and `13/13` `ESBMC` harnesses with `VANGUARD_VACUITY_PROBE` passed.
- **Dynamic testing and fuzzing:** All `16/16` `ASan`/`UBSan`/`unsigned-integer-overflow` suites and `19/19` `libFuzzer` targets (`5000` runs, `7` stateful) passed. `fuzz_sanitisers` finished in `177.464 s` (`594949 kB` peak `RSS` in `OCI`).
- **Coverage, stack, and mutation gates:** `gcov` reached `8296/9000` lines (`92.2%`), `502/505` functions (`99.4%`), and `5638/7228` branches (`78.0%`). `SubvolumeRollback.hpp` reached `86.4%` lines and `73.3%` branches. Maximum `-O2` stream stack measured `1648 B` (host) and `1664 B` (`OCI`), well under `4096 B`. Strict mutants killed `8/8` (`resilience_stream_mutation`, `43.745 s`) and `10/10` (`resilience_audit_mutation`, `74.312 s`).
- **Governance:** All `21` escape records are closed (`escape-check` PASS), `assurance-debt` tracks `57` owned baseline items (`0` blockers), and `accessibility_svg_diagrams` passed all `6/6` vector figures.

## 6. Risks, Limitations, and Trade-Offs

- **Bounded `ESBMC` loop waivers:** Fifty `bmc_mutator_symbol_waivers` and one `bmc_mutator_waivers` entry (`MerkleVerifier.hpp`) remain owned and scheduled for review on `2027-06-30` in `verification/assurance_debt.json`. Full-block `4096 B` cryptographic and multi-level `B+tree` loops exceed the `180 s` `ESBMC` bound.
- **Native versus `OCI` tool pinning:** Native Debian hosts carry `Debian clang 22.1.8` rather than Fedora `clang 22.1.8-4.fc44`. `environment-check` and `sysml-verify` therefore target the pinned offline `OCI` image while retaining prior native `SHA-256` digests for rollback.
- **Host-only execution scope:** `QEMU` + `OVMF` guest boot and `Ring-3` `ironduke.elf` static `PIE` linking remain outside host `CMake` verification.
