# Phase 004: Copy-on-Write `B+tree` Engine, Reference-Counted Extents, Subvolume Roots, and `ARC` Cache

[Back to Plan Index](../PLAN.md) | Previous: [Phase 003](./phase-003.MD) | Next: [Phase 005](./phase-005.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `004` |
| Title | Copy-on-Write `B+tree` Engine, Reference-Counted Extents, Subvolume Roots, and `ARC` Cache |
| Covered Regions | `R3` |
| Module | `cow` (`include/ironduke/cow/`) |
| Prerequisite Phases | `001`, `002`, `003` |
| Assigned Leaf Requirements | `REQ-ID-003-01`, `REQ-ID-003-02`, `REQ-ID-003-03`, `REQ-ID-003-04`, `REQ-ID-003-05`, `REQ-ID-003-06`, `REQ-ID-003-07`, `REQ-ID-003-08`, `REQ-ID-003-09`, `REQ-ID-003-10` |
| Status | `COMPLETED` |

## Objective

This phase builds the shadow-paged Copy-on-Write (`CoW`) storage core `ironduke::cow`. It delivers `4096 B` Merkle `B+tree` nodes capped at depth `8`, reference-counted extents, and generation quarantine. It adds rollback-safe transaction batches, subvolume root trees, and a `<= 4 MB` `ARC` cache.

## Entry Criteria

- Phases `001`, `002`, and `003` pass `sysml-verify` and `dag` checks.
- Pool-backed read and write interfaces expose verified `4096 B` blocks.
- `ironduke::cow` includes headers only from `disk`, `security`, and `raid` (`ARCH-001`).

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-003-01` | `REQ-ID-003` | `R3` | The B+tree node codec shall serialise sorted keys, child block addresses, and 256-bit BLAKE3 digests inside fixed 4096 B nodes. | `include/ironduke/cow/BTreeNodeWire.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-003-02` | `REQ-ID-003` | `R3` | The shadow B+tree shall cap tree depth at eight levels and allocate new shadow nodes without overwriting committed generation blocks. | `include/ironduke/cow/ShadowBTree.hpp` | `unit`, `integration`, `performance`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-003-03` | `REQ-ID-003` | `R3` | The extent allocator shall track free block ranges and shared extent reference counts while quarantining zero-reference blocks until checkpoint commit. | `include/ironduke/cow/ExtentAllocator.hpp` | `unit`, `resilience`, `performance`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-003-04` | `REQ-ID-003` | `R3` | The transaction batcher shall abort incomplete multi-block mutations and release staged shadow allocations with zero leaks on space exhaustion. | `include/ironduke/cow/TransactionBatch.hpp` | `unit`, `resilience`, `integration`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-003-05` | `REQ-ID-003` | `R3` | The block cache shall retain at most 4 MB of cached 4096 B blocks and pin dirty shadow blocks until checkpoint flush. | `include/ironduke/cow/ArcBlockCache.hpp` | `unit`, `performance`, `resilience`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-003-06` | `REQ-ID-003` | `R3` | The subvolume root tree shall map each 64-bit subvolume identifier to its independent B+tree root pointer, generation, and read-only state. | `include/ironduke/cow/SubvolumeRootTree.hpp` | `unit`, `integration`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-003-07` | `REQ-ID-003` | `R3` | The extent allocator shall reclaim uncommitted single-reference extents through an owning rollback helper without leaking tracking slots. | `include/ironduke/cow/ExtentAllocator.hpp` | `unit`, `resilience`, `coverage`, `Z3` |
| `REQ-ID-003-08` | `REQ-ID-003` | `R3` | The shadow B+tree shall reclaim aborted RAM slots and uncommitted shadow blocks when mutations fail or batches abort. | `include/ironduke/cow/ShadowBTree.hpp` | `unit`, `resilience`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-003-09` | `REQ-ID-003` | `R3` | The ARC block cache shall evict uncommitted dirty shadow blocks when their owning transaction batch aborts. | `include/ironduke/cow/ArcBlockCache.hpp` | `unit`, `resilience`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-003-10` | `REQ-ID-003` | `R3` | The subvolume root tree shall remove deleted snapshot roots from shadow B+tree storage without leaving stale entries. | `include/ironduke/cow/SubvolumeRootTree.hpp` | `unit`, `integration`, `coverage`, `Z3`, `ESBMC` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::cow` headers:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-003` and `REQ-ID-003-01`..`06` with `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Add `cow` parts and allowed edges from `disk`, `security`, and `raid`.
- `models/sysml/ironduke_verification.sysml`: Bind each leaf to its header, formal proof, and test target.

## Implementation Work Packages

Keep every header inside `ironduke::cow` (`MISRA-M23-022`) at `<= 800` lines. Cap functions at `<= 50` lines, `<= 5` parameters, `<= 4` nesting levels, and `<= 12` complexity.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-004-01` | `REQ-ID-003-01` | `include/ironduke/cow/BTreeNodeWire.hpp` | `BTreeKey`, `BTreeChildPtr`, `BTreeNodeWire`, `encodeNode`, `decodeNode` | Validate sorted keys and embedded `Digest256` per `4096 B` node. Add `@satisfies REQ-ID-003-01`. |
| `WP-004-02` | `REQ-ID-003-02` | `include/ironduke/cow/ShadowBTree.hpp` | `kMaxBTreeDepth`, `ShadowBTree`, `lookup`, `insertShadow`, `removeShadow` | Enforce static depth `<= 8` and strict no-overwrite allocation. Add `@satisfies REQ-ID-003-02`. |
| `WP-004-03` | `REQ-ID-003-03` | `include/ironduke/cow/ExtentAllocator.hpp` | `ExtentRange`, `ExtentRefEntry`, `ExtentAllocator`, `allocateExtent`, `releaseExtent`, `drainQuarantine` | Quarantine zero-ref extents until checkpoint generation advances. Add `@satisfies REQ-ID-003-03`. |
| `WP-004-04` | `REQ-ID-003-04` | `include/ironduke/cow/TransactionBatch.hpp` | `StagedAlloc`, `TransactionBatch`, `beginBatch`, `commitBatch`, `abortBatch` | Reclaim staged shadow allocations on `ENOSPC` with zero leaks. Add `@satisfies REQ-ID-003-04`. |
| `WP-004-05` | `REQ-ID-003-05` | `include/ironduke/cow/ArcBlockCache.hpp` | `kMaxCacheBytes`, `kMaxCacheBlocks`, `CacheEntry`, `ArcBlockCache`, `pinDirty`, `evictClean` | Cap cache at `1024` blocks (`4 MB`); pin dirty shadow entries. Add `@satisfies REQ-ID-003-05`. |
| `WP-004-06` | `REQ-ID-003-06` | `include/ironduke/cow/SubvolumeRootTree.hpp` | `SubvolumeId`, `SubvolumeRootEntry`, `SubvolumeRootTree`, `upsertRoot`, `findRoot` | Store per-subvolume root block pointer, generation, and read-only flag. Add `@satisfies REQ-ID-003-06`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_cow_tests` | `REQ-ID-003-01`..`06` | Node split, merge, quarantine, rollback, and cache tests pass. |
| `integration` | `test_cow_transaction_enospc` | `REQ-ID-003-02`, `04`, `06` | Aborted batch leaves prior root and free-block counts unchanged. |
| `fuzz` | `fuzz_btree_node_wire` (`libFuzzer` + `ASan`/`UBSan`) | `REQ-ID-003-01` | Zero crashes on unsorted keys or truncated `4096 B` nodes. |
| `performance` | `bench_cow_arc_cache` | `REQ-ID-003-02`, `03`, `05` | Cache memory stays `<= 4 MB` (`4194304 B`) under heavy churn. |
| `resilience` | `test_cow_quarantine_safety` | `REQ-ID-003-03`, `04`, `05` | Committed generation blocks remain intact until checkpoint advance. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/cow/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-003-{01..06}.py` | `REQ-ID-003-01`..`06` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/CowQuarantineBatch.tla` | `REQ-ID-003-03`, `04` | `TLC` proves no premature reuse and zero leaked staged blocks. |
| Formal Proof (`ESBMC`) | `verification/bmc/CowEngineBmc.cpp` | `REQ-ID-003-01`, `02`, `05`, `06` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid and zero orphan code. |
| Commit Report | `docs/reports/commits/YYYY-MM-DD-phase-004-cow.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `system`, `security`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Premature block reuse corrupts an older checkpoint slot. | High | Prove generation quarantine invariant in `CowQuarantineBatch.tla`. |
| Dirty cache blocks evict before checkpoint flush completes. | High | Pin dirty entries inside `ArcBlockCache.hpp` and fail closed when full. |
| Reference count overflows on heavily cloned extents. | Medium | Use `64`-bit checked reference counters verified with `ESBMC`. |

## Exit Criteria Checklist

- [x] `SysML` v2 models updated and valid for `REQ-ID-003-01`..`06`.
- [x] All six headers under `include/ironduke/cow/` carry `@satisfies` tags.
- [x] Unit, integration, fuzz, performance, resilience, and coverage gates pass.
- [x] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass.
- [x] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [x] Phase commit report saved at `docs/reports/commits/2026-12-26-phase-004-cow.md`.
