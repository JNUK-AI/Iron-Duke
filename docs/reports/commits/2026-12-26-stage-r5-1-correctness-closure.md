# Engineering Report: Stage R5.1 Correctness Closure

- **Date:** `2026-12-26`
- **Scope:** `37` non-report file(s), `+2545` / `-528` lines (`Delta = +2017` LOC), `tools/vanguard` bumped to `978aa0b`

## 1. Executive Summary

This change closes Iron Duke Stage R5.1 (`ID-COR-009` through `ID-COR-016`) and upgrades `tools/vanguard` to `978aa0b`. It separates recoverable allocator exhaustion from corruption, stages inline promotion inside `StreamDataPool`, adds `CheckedArithmetic.hpp`, and replaces ad hoc cross-module allocator mutations.

Moving staging buffers into `StreamDataPool` reduces `-O2` stack frames from `20192 B` to `1664 B` in `pwriteStream` and from `16976 B` to `1248 B` in `truncateStream`. New Vanguard gates enforce stack budgets, curated source mutation killing (`8/8`), unsigned overflow sanitisers, and stateful differential observer readback.

## 2. Architectural and Behavioural Analysis

```mermaid
flowchart TD
    Validate["Validate offset, length, and generation"] --> Stage["Stage allocator and extent map in StreamDataPool"]
    Stage --> Reserve["Reserve pool slots via reservePoolSlot"]
    Reserve --> Apply["Apply inline promotion, write, or retirement"]
    Apply --> Check{"All staged steps Ok?"}
    Check -->|Yes| Publish["Publish staged state atomically"]
    Check -->|No| Rollback["Release staged pool slots in reverse order"]
    Publish --> Reclaim["Release retired unshared pool slots"]
    Rollback --> Err["Return translateAllocStatus(st, existing)"]
```

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Caller or SmpServerDispatcher
    participant Stream as FileStreamIo
    participant Pool as StreamDataPool
    participant Alloc as ExtentAllocator
    Caller->>Stream: pwriteStream or truncateStream
    Stream->>Pool: Copy Allocator and FileExtentMap to staging
    Stream->>Alloc: Mutate stagingAlloc and record raw AllocStatus
    alt Operation succeeds
        Stream->>Pool: Publish stagingAlloc and stagingMap
        Stream-->>Caller: StreamStatus::Ok
    else Exhaustion or error
        Stream->>Pool: Release staged pool slots
        Stream-->>Caller: OutOfSpace or CorruptExtent
    end
```

### Remediation Register Summary

| ID | Defect Class | Stage R5.1 Resolution |
| :--- | :--- | :--- |
| `ID-COR-009` | Allocator error collapse | Added exhaustive `translateAllocStatus` and optional `lastAllocStatus` sink in `FileStreamIo.hpp`. |
| `ID-COR-010` | Truncation oracle gap | Added independent `predictTruncateOk` oracle and generation checks in `FuzzPosixStatefulDiff.cpp`. |
| `ID-COR-011` | Boundary payload gap | Added `18`-point boundary matrix and immediate `preadStream` readback in `FuzzPosixBoundary64.cpp`. |
| `ID-COR-012` | Rollback atomicity | Added deterministic state-driven rollback tests in `TestStreamRollbackAtomicity.cpp` without production hooks. |
| `ID-COR-013` | Staging stack and serialisation | Moved staging scratch into `StreamDataPool` and tested `LockRank::CommitExclusive` single-writer ownership. |
| `ID-COR-014` | Cross-module arithmetic | Added `CheckedArithmetic.hpp` and fixed wraparound, parity, generation, and TAR pre-validation bugs. |
| `ID-COR-015` | Inline promotion staging | Unified inline promotion on `stageInlinePromotion` and `publishStagedStreamState`. |
| `ID-COR-016` | Verification effectiveness | Added `REQ-ID-001-08.py`, `REQ-ID-004-04.py`, `StreamTransaction.tla`, `StreamRollbackBmc.cpp`, and `8` mutants. |

### Durable Vanguard Checks (`tools/vanguard` `8e1d2ae`, `5f3090d`, and `978aa0b`)

- **`MISRA-M23-041`:** Rejects lossy status collapse for configured enums (`AllocStatus`).
- **`MISRA-M23-042`:** Flags wraparound-prone inclusive span arithmetic (`last - first + 1`).
- **`MISRA-M23-043`:** Flags direct field mutations on encapsulated types (`ExtentAllocator`) outside owning modules.
- **`CC-WAIVER-CAP`:** Caps per-rule `clean-allow` suppressions (`MISRA-M23-039` capped at `45`).
- **`cpp_stack_budget`:** Enforces `-fstack-usage` maximum static stack frames (`4096 B`) and forbids dynamic stack allocations.
- **`source_mutation`:** Applies curated source mutants inside isolated temporary builds and rejects every surviving mutant.
- **`sanitisers` extensions:** Enforces `observer_symbols` readback, rejects unconditional fuzz error acceptance, and enables `unsigned-integer-overflow`.
- **`proof_hygiene` extensions:** Supports `bmc_mutator_coverage_mode = "all"` with explicit legacy `bmc_mutator_symbol_waivers`.
- **`svg_accessibility`:** Enforces `WCAG` 2.1 text contrast, `UI` stroke contrast, font floors, `ARIA` labels, `CVD` separation, and allowed palette tokens across `SVG` diagrams.

## 3. Mathematical and Scientific Formulation

Every range check enforces safe subtraction before comparing against the exclusive upper bound $m$:

$$
\operatorname{validRange}(o, l, m) \iff (o \le m) \land (l \le m - o)
$$

Every block count ceiling division avoids forming $n + b - 1$ for positive block size $b$:

$$
\operatorname{ceilDiv}(n, b) = \left\lfloor \frac{n}{b} \right\rfloor + \mathbb{I}(n \bmod b \ne 0)
$$

Every failed transaction preserves observable state $S_{\text{after}} = S_{\text{before}}$ across inode fields, extent mappings, pool occupancy, and allocator counts. Inclusive span counts check `last - first != UINT64_MAX` before adding $1$:

$$
\operatorname{inclusiveSpan}(a, b) = (b - a) + 1 \quad \text{iff} \quad (a \le b) \land (b - a < 2^{64} - 1)
$$

Static stack reduction for `pwriteStream` and `truncateStream` at `-O2` is:

$$
\frac{20192 - 1664}{20192} = 91.8\%, \qquad \frac{16976 - 1248}{16976} = 92.6\%
$$

## 4. Quantitative Findings and Visualisations

![Stage R5.1 stream stack frame reduction chart](figures/2026-12-26-stage-r5-1-correctness-closure-stack.svg)

```mermaid
xychart-beta
    title "Static Stack Frame Size at -O2 (Bytes)"
    x-axis ["pwrite Before", "pwrite After", "truncate Before", "truncate After", "Budget Limit"]
    y-axis "Bytes" 0 --> 22000
    bar [20192, 1664, 16976, 1248, 4096]
```

| Function or Metric | Baseline (`fa654ba`) | Stage R5.1 | Delta |
| :--- | ---: | ---: | ---: |
| `pwriteStream` stack frame (`-O2`) | `20192 B` | `1664 B` | `-91.8%` |
| `truncateStream` stack frame (`-O2`) | `16976 B` | `1248 B` | `-92.6%` |
| `ExtentAllocator` size | `10280 B` | `10280 B` | `0 B` |
| `FileExtentMap` size | `2328 B` | `2328 B` | `0 B` |
| `InodeRecord` size | `376 B` | `376 B` | `0 B` |
| `gcov` line coverage | `—` | `93.8%` | `>= 90%` gate |
| `gcov` function coverage | `—` | `99.8%` | `>= 95%` gate |
| `gcov` branch coverage | `—` | `81.2%` | `>= 70%` gate |
| Curated critical mutants killed | `0 / 8` | `8 / 8` | `100%` |

## 5. Verification Evidence

| Gate | Command / Scope | Exit | Evidence |
| :--- | :--- | ---: | :--- |
| `format` | `vanguard.py format .` | `0` | `PASS` (`104` files) |
| `dag` | `vanguard.py dag .` | `0` | `PASS` |
| `code-standards` | `vanguard.py code-standards . build` | `0` | `PASS` (`python=62, cpp=74, findings=0`) |
| `ste100` | `vanguard.py ste100 . build` | `0` | `PASS` (`173` files, `4362` sentences) |
| `doxygen` | `vanguard.py doxygen . build` | `0` | `PASS` (`1493` declarations documented) |
| `test-matrix` | `vanguard.py test-matrix . build` | `0` | `PASS` (`77/77` gates, `11/11` categories, `0` waivers) |
| `coverage_gcov` | Inside `test-matrix` | `0` | `PASS` (`93.8%` lines, `99.8%` functions, `81.2%` branches, `38.0 s`) |
| `fuzz_sanitisers` | Inside `test-matrix` | `0` | `PASS` (`14/14` `libFuzzer` + `16/16` `ASan`/`UBSan`/`unsigned-integer-overflow`, `85.2 s`) |
| `perf_stream_stack_budget` | Inside `test-matrix` | `0` | `PASS` (`13` functions, max `1664 B <= 4096 B`, `0.35 s`) |
| `resilience_stream_mutation` | Inside `test-matrix` | `0` | `PASS` (`8/8` curated mutants killed, `18.3 s`) |
| `StreamRollbackBmc.cpp` | `ESBMC --overflow-check --unwind 260` | `0` | `PASS` (`26/26` assertions + `VANGUARD_VACUITY_PROBE`, `36.8 s`) |
| `DiskSubstrateBmc.cpp` | `ESBMC --overflow-check --unwind 66` | `0` | `PASS` + `VANGUARD_VACUITY_PROBE` (`5.7 s`) |
| `sysml-verify` | `vanguard.py sysml-verify . build` | `0` | `PASS` (`62/62` `SMT`, `12/12` `TLA+`, `13/13` `ESBMC`, `88` reqs, `6 m 48 s`) |

## 6. Risks, Limitations, and Trade-Offs

Moving staging buffers into `StreamDataPool` keeps zero-heap and low-stack guarantees while requiring single-writer ownership under `LockRank::CommitExclusive`. Callers must not invoke concurrent stream mutations on the same `StreamDataPool` instance.

`DiskSubstrateBmc.cpp` checks `checkedMultiply` with symbolic `lhs` and constant `kBlockBytes` plus boundary constants to avoid `Z3` bit-blasting on `64 x 64` division. Unconstrained `64`-bit multiplication overflow soundness is proved in `verification/smt/REQ-ID-001-08.py`.

`StreamRollbackBmc.cpp` omits the `4096`-iteration `promoteInlineToBlock` call path inside `ESBMC` to avoid loop unwinding blow-up. `TestStreamInlinePromotion.cpp` and the `skip_inline_promo_rollback` and `preserve_stale_inline_tail` mutants cover that path directly.

Legacy non-stream mutators remain explicitly listed in `bmc_mutator_symbol_waivers`, and `MISRA-M23-039` stays capped at `45` across `14` legacy headers pending Stages R6 and R7. Stage R6 will add reopenable disk images, deterministic power-loss testing, and offline consistency checking.
