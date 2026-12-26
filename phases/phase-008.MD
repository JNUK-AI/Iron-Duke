# Phase 008: `CAS` Chunk Deduplication, `4096 B` `GGUF` Tensor Alignment, and `4 MB` Zero-Copy Shared Windows

[Back to Plan Index](../PLAN.md) | Previous: [Phase 007](./phase-007.MD) | Next: [Phase 009](./phase-009.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `008` |
| Title | `CAS` Chunk Deduplication, `4096 B` `GGUF` Tensor Alignment, and `4 MB` Zero-Copy Shared Windows |
| Covered Regions | `R5` |
| Module | `cas` (`include/ironduke/cas/`) |
| Prerequisite Phases | `004`, `005`, `007` |
| Assigned Leaf Requirements | `REQ-ID-006-01`, `REQ-ID-006-02`, `REQ-ID-006-03`, `REQ-ID-006-04`, `REQ-ID-006-05` |
| Status | `COMPLETED` |

## Objective

This phase builds the `AI` storage acceleration module `ironduke::cas`. It provides opt-in `BLAKE3` Content-Addressable Storage (`CAS`) deduplication, `4096 B`-aligned `GGUF` tensor placement, immutable extent pinning, and read-only non-executable shared-memory windows capped at `4194304 B` (`4 MB`).

## Entry Criteria

- Phases `004`, `005`, and `007` pass `sysml-verify` and `dag` checks.
- `ExtentAllocator.hpp` and `AuthorityGate.hpp` enforce refcounting and capability checks.
- `VictoriOS` keeps `kMaxSharedRegionPages` unchanged (`0 B` `Ring-0` `TCB` growth).

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-006-01` | `REQ-ID-006` | `R5` | The content-addressed index shall map 256-bit BLAKE3 digests to physical extents between 4096 B and 64 kB inside a copy-on-write B+tree. | `include/ironduke/cas/CasDigestIndex.hpp` | `unit`, `fuzz`, `performance`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-006-02` | `REQ-ID-006` | `R5` | The deduplicator shall share matching content-addressed extents by reference count on opted-in writes while bypassing index lookups on standard writes. | `include/ironduke/cas/CasDeduplicator.hpp` | `unit`, `integration`, `performance`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-006-03` | `REQ-ID-006` | `R5` | The tensor extent aligner shall place GGUF and model tensor payloads on 4096 B block boundaries to eliminate unaligned page copies. | `include/ironduke/cas/TensorExtentAligner.hpp` | `unit`, `integration`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-006-04` | `REQ-ID-006` | `R5` | The immutable pin tracker shall freeze mapped tensor extents against in-place mutation and redirect concurrent file writes to new shadow blocks. | `include/ironduke/cas/ImmutableExtentPin.hpp` | `unit`, `security`, `resilience`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-006-05` | `REQ-ID-006` | `R5` | The shared window mapper shall export Merkle-verified tensor extents into read-only non-executable shared-memory windows up to 4194304 B within bounded region quotas. | `include/ironduke/cas/TensorSharedWindow.hpp` | `unit`, `security`, `performance`, `integration`, `coverage`, `Z3`, `ESBMC` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::cas` headers:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-006` and `REQ-ID-006-01`..`05` with `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Add `cas` parts, tensor window ports, and allowed `DAG` edges.
- `models/sysml/ironduke_verification.sysml`: Trace all five leaves to headers, proofs, and tests.

## Implementation Work Packages

Keep every header inside namespace `ironduke::cas` (`MISRA-M23-022`), within `<= 800` lines, and within Clean Code limits.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-008-01` | `REQ-ID-006-01` | `include/ironduke/cas/CasDigestIndex.hpp` | `CasEntry`, `kMinCasBytes`, `kMaxCasBytes`, `CasDigestIndex`, `findDigest`, `insertDigest` | Map `Digest256` to `4096 B`..`64 kB` extents inside `CoW` `B+tree`. Add `@satisfies REQ-ID-006-01`. |
| `WP-008-02` | `REQ-ID-006-02` | `include/ironduke/cas/CasDeduplicator.hpp` | `WriteMode`, `DedupOutcome`, `CasDeduplicator`, `ingestChunk` | Bypass index on standard writes; refcount matching opted-in chunks. Add `@satisfies REQ-ID-006-02`. |
| `WP-008-03` | `REQ-ID-006-03` | `include/ironduke/cas/TensorExtentAligner.hpp` | `TensorSliceSpec`, `AlignedExtentPlan`, `TensorExtentAligner`, `planAlignedTensor` | Place `GGUF` tensor payloads on `4096 B` boundaries. Add `@satisfies REQ-ID-006-03`. |
| `WP-008-04` | `REQ-ID-006-04` | `include/ironduke/cas/ImmutableExtentPin.hpp` | `ExtentPinRecord`, `ImmutableExtentPin`, `pinExtent`, `unpinExtent`, `isPinned` | Redirect writes against pinned tensor extents to shadow blocks. Add `@satisfies REQ-ID-006-04`. |
| `WP-008-05` | `REQ-ID-006-05` | `include/ironduke/cas/TensorSharedWindow.hpp` | `kMaxWindowBytes`, `SharedWindowDesc`, `TensorSharedWindow`, `exportWindow`, `releaseWindow` | Enforce read-only, non-executable, `<= 4194304 B`, and quota bounds. Add `@satisfies REQ-ID-006-05`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_cas_tests` | `REQ-ID-006-01`..`05` | Chunk indexing, dedup bypass, alignment, pin, and window tests pass. |
| `integration` | `test_cas_tensor_mapping` | `REQ-ID-006-02`, `03`, `05` | Identical model shards deduplicate and map cleanly into `4 MB` windows. |
| `fuzz` | `fuzz_cas_and_gguf_layout` (`libFuzzer`) | `REQ-ID-006-01`, `03` | Zero crashes across misaligned tensor offsets and chunk sizes. |
| `performance` | `bench_cas_bypass_overhead` | `REQ-ID-006-01`, `02`, `05` | Standard writes issue zero `CAS` index lookups. |
| `security` | `test_cas_wx_and_pin_isolation` | `REQ-ID-006-04`, `05` | Writable or executable window flags fail closed; live pins never mutate. |
| `resilience` | `test_cas_concurrent_cow_fork` | `REQ-ID-006-04` | Concurrent write forks shadow blocks leaving mapped window unchanged. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/cas/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-006-{01..05}.py` | `REQ-ID-006-01`..`05` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/CasPinAndDedup.tla` | `REQ-ID-006-02`, `04` | `TLC` proves zero mutation of mapped tensor extents. |
| Formal Proof (`ESBMC`) | `verification/bmc/CasTensorBmc.cpp` | `REQ-ID-006-01`, `03`, `05` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid and zero orphan code. |
| Commit Report | `docs/reports/commits/YYYY-MM-DD-phase-008-cas.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `system`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Concurrent writer mutates a mapped inference tensor (`TOCTOU`). | High | Pin extents and prove copy-on-write redirection in `CasPinAndDedup.tla`. |
| Shared window request exceeds `VictoriOS` `4 MB` region limit. | High | Check `windowBytes <= 4194304U` and per-client quotas before mapping. |
| `CAS` chunk lookup slows unrelated high-throughput logs. | Medium | Gate `CAS` lookups behind explicit `WriteMode::CasOptIn`. |

## Exit Criteria Checklist

- [x] `SysML` v2 models updated and valid for `REQ-ID-006-01`..`05`.
- [x] All five headers under `include/ironduke/cas/` carry `@satisfies` tags.
- [x] Unit, integration, fuzz, performance, security, resilience, and coverage gates pass.
- [x] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass.
- [x] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [x] Phase commit report saved at `docs/reports/commits/2026-12-26-phase-008-cas.md`.
