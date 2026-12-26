# Phase 010: Hash-Chained `AI` Provenance Ledger, Schema-Typed Attributes, and Fixed-Point Vector Index

[Back to Plan Index](../PLAN.md) | Previous: [Phase 009](./phase-009.MD) | Next: [Phase 011](./phase-011.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `010` |
| Title | Hash-Chained `AI` Provenance Ledger, Schema-Typed Attributes, and Fixed-Point Vector Index |
| Covered Regions | `R7` |
| Module | `meta` (`include/ironduke/meta/`) |
| Prerequisite Phases | `005`, `007` |
| Assigned Leaf Requirements | `REQ-ID-008-01`, `REQ-ID-008-02`, `REQ-ID-008-03`, `REQ-ID-008-04`, `REQ-ID-008-05`, `REQ-ID-008-06` |
| Status | `COMPLETED` |

## Objective

This phase builds the `AI` metadata and semantic indexing module `ironduke::meta`. It delivers append-only `BLAKE3` hash-chained provenance ledgers, schema-typed extended attributes with namespace access checks, and deterministic `Q15` fixed-point centroid-partitioned vector similarity search.

## Entry Criteria

- Phases `005` and `007` pass `sysml-verify`, `dag`, and proof gates.
- `Blake3Hasher.hpp` and `AuthorityGate.hpp` are verified.
- `ironduke::meta` includes headers only from earlier modules in the `DAG` (`ARCH-001`).

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-008-01` | `REQ-ID-008` | `R7` | The provenance codec shall serialise the previous record digest, actor badge, model digest, input digests, run identifier, and output artefact digest. | `include/ironduke/meta/ProvenanceRecordWire.hpp` | `unit`, `fuzz`, `security`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-008-02` | `REQ-ID-008` | `R7` | The provenance ledger shall append lineage records monotonically per subvolume and verify unbroken 256-bit BLAKE3 hash chains from genesis. | `include/ironduke/meta/ProvenanceLedger.hpp` | `unit`, `security`, `resilience`, `integration`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-008-03` | `REQ-ID-008` | `R7` | The attribute codec shall validate typed byte, UTF-8, integer, finite float, and digest values up to 256 B inline or 64 kB spilled. | `include/ironduke/meta/TypedAttributeCodec.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-008-04` | `REQ-ID-008` | `R7` | The attribute guard shall enforce namespace permissions across user, AI, and security prefixes while denying unprivileged writes to security attributes. | `include/ironduke/meta/AttributeNamespaceGuard.hpp` | `unit`, `security`, `integration`, `coverage`, `Z3` |
| `REQ-ID-008-05` | `REQ-ID-008` | `R7` | The vector quantiser shall convert finite embeddings of 64 to 1536 dimensions into normalised Q15 fixed-point vectors and reject non-finite inputs. | `include/ironduke/meta/VectorQuantiser.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-008-06` | `REQ-ID-008` | `R7` | The vector index shall store fixed-point vectors inside centroid-partitioned 4096 B blocks and rank top-K matches deterministically using integer dot products. | `include/ironduke/meta/VectorSimilarityIndex.hpp` | `unit`, `integration`, `performance`, `system`, `coverage`, `Z3`, `ESBMC` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::meta` headers:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-008` and `REQ-ID-008-01`..`06` with `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Add `meta` parts, provenance ports, and allowed `DAG` edges.
- `models/sysml/ironduke_verification.sysml`: Trace all six leaves to headers, proofs, and tests.

## Implementation Work Packages

Keep every header inside namespace `ironduke::meta` (`MISRA-M23-022`), within `<= 800` lines, and within Clean Code limits.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-010-01` | `REQ-ID-008-01` | `include/ironduke/meta/ProvenanceRecordWire.hpp` | `ProvenanceRecord`, `encodeProvenance`, `decodeProvenance`, `digestProvenance` | Bind actor badge, model, inputs, run ID, and output digest. Add `@satisfies REQ-ID-008-01`. |
| `WP-010-02` | `REQ-ID-008-02` | `include/ironduke/meta/ProvenanceLedger.hpp` | `LedgerCursor`, `LedgerVerifyStatus`, `ProvenanceLedger`, `appendRecord`, `verifyChain` | Append monotonically and check unbroken `BLAKE3` chain from genesis. Add `@satisfies REQ-ID-008-02`. |
| `WP-010-03` | `REQ-ID-008-03` | `include/ironduke/meta/TypedAttributeCodec.hpp` | `AttrKind`, `kMaxInlineAttrBytes`, `kMaxSpilledAttrBytes`, `TypedAttribute`, `encodeAttribute`, `decodeAttribute` | Reject invalid `UTF-8` and non-finite `f64` attribute values. Add `@satisfies REQ-ID-008-03`. |
| `WP-010-04` | `REQ-ID-008-04` | `include/ironduke/meta/AttributeNamespaceGuard.hpp` | `AttrNamespace`, `AttributeNamespaceGuard`, `classifyNamespace`, `authoriseAttrWrite` | Separate `user.*`, `ai.*`, and privileged `security.*` namespaces. Add `@satisfies REQ-ID-008-04`. |
| `WP-010-05` | `REQ-ID-008-05` | `include/ironduke/meta/VectorQuantiser.hpp` | `kMinVectorDims`, `kMaxVectorDims`, `Q15Vector`, `VectorQuantiser`, `quantiseNormalised` | Reject `NaN`/`Inf` floats; emit normalised `Q15` `int16_t` components. Add `@satisfies REQ-ID-008-05`. |
| `WP-010-06` | `REQ-ID-008-06` | `include/ironduke/meta/VectorSimilarityIndex.hpp` | `VectorHit`, `CentroidBucket`, `VectorSimilarityIndex`, `insertVector`, `queryTopK` | Rank top-`K` results using exact `64`-bit integer dot products. Add `@satisfies REQ-ID-008-06`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_meta_tests` | `REQ-ID-008-01`..`06` | Provenance, typed attribute, namespace, `Q15`, and top-`K` tests pass. |
| `integration` | `test_meta_lineage_and_index` | `REQ-ID-008-02`, `04`, `06` | Lineage appends and vector queries survive checkpoint remount. |
| `system` | `test_meta_semantic_retrieval` | `REQ-ID-008-06` | Deterministic top-`K` ranking matches reference integer scores identically. |
| `fuzz` | `fuzz_meta_wire_and_vectors` (`libFuzzer`) | `REQ-ID-008-01`, `03`, `05` | Zero crashes on `NaN`/`Inf` embeddings or malformed `UTF-8`. |
| `performance` | `bench_vector_topk_query` | `REQ-ID-008-06` | Centroid scan finishes within `64 MB` `RSS` budget. |
| `security` | `test_meta_chain_and_acl` | `REQ-ID-008-01`, `02`, `04` | Altered lineage record or unprivileged `security.*` write fails closed. |
| `resilience` | `test_meta_truncated_chain` | `REQ-ID-008-02` | Truncated or reordered chain halts verification at exact index. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/meta/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-008-{01..06}.py` | `REQ-ID-008-01`..`06` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/ProvenanceChain.tla` | `REQ-ID-008-02` | `TLC` proves append-only monotonicity and unbroken hash links. |
| Formal Proof (`ESBMC`) | `verification/bmc/MetaIndexBmc.cpp` | `REQ-ID-008-01`, `03`, `05`, `06` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid and zero orphan code. |
| Commit Report | `docs/reports/commits/YYYY-MM-DD-phase-010-meta.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Floating-point rounding causes non-deterministic vector rankings. | High | Convert embeddings once into `Q15` integers and rank using `int64_t` dot products. |
| Zero-norm embedding causes division by zero during normalisation. | High | Check norm threshold fail-closed inside `VectorQuantiser.hpp` and `ESBMC`. |
| Tampered provenance record passes unnoticed after snapshot restore. | High | Verify `BLAKE3` chain link from genesis before advancing ledger head. |

## Exit Criteria Checklist

- [ ] `SysML` v2 models updated and valid for `REQ-ID-008-01`..`06`.
- [ ] All six headers under `include/ironduke/meta/` carry `@satisfies` tags.
- [ ] Unit, integration, system, fuzz, performance, security, resilience, and coverage gates pass.
- [ ] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass.
- [ ] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [ ] Phase commit report saved at `docs/reports/commits/YYYY-MM-DD-phase-010-meta.md`.
