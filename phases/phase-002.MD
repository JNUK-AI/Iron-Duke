# Phase 002: `BLAKE3` Merkle Integrity, `ChaCha20-Poly1305` `AEAD`, Key Zeroing, and `GF(256)` Parity

[Back to Plan Index](../PLAN.md) | Previous: [Phase 001](./phase-001.MD) | Next: [Phase 003](./phase-003.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `002` |
| Title | `BLAKE3` Merkle Integrity, `ChaCha20-Poly1305` `AEAD`, Key Zeroing, and `GF(256)` Parity |
| Covered Regions | `R2` |
| Module | `security` (`include/ironduke/security/`) |
| Prerequisite Phases | `001` |
| Assigned Leaf Requirements | `REQ-ID-002-01`, `REQ-ID-002-02`, `REQ-ID-002-03`, `REQ-ID-002-04`, `REQ-ID-002-05`, `REQ-ID-002-06`, `REQ-ID-002-07`, `REQ-ID-002-08` |
| Status | `COMPLETED` |

## Objective

This phase builds the freestanding cryptographic and self-healing module `ironduke::security` over `ironduke::disk`. It provides constant-time `BLAKE3` Merkle verification, `ChaCha20-Poly1305` subvolume encryption, volatile key zeroing, `GF(256)` Reed-Solomon parity, and bounded-batch online scrubbing.

## Entry Criteria

- Phase `001` exit criteria pass with green `sysml-verify` and `disk` proofs.
- Official `BLAKE3`, `RFC 8439`, and `GF(256)` reference vectors exist for host unit testing.
- `ironduke::security` includes headers only from `ironduke::disk` (`ARCH-001`).

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-002-01` | `REQ-ID-002` | `R2` | The BLAKE3 hasher shall compute constant-time 256-bit cryptographic digests and domain-separated derived keys across 4096 B blocks. | `include/ironduke/security/Blake3Hasher.hpp` | `unit`, `fuzz`, `security`, `performance`, `coverage`, `ESBMC` |
| `REQ-ID-002-02` | `REQ-ID-002` | `R2` | The Merkle verifier shall validate the parent-stored 256-bit BLAKE3 digest and block identity before returning any metadata or data block. | `include/ironduke/security/MerkleVerifier.hpp` | `unit`, `security`, `resilience`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-002-03` | `REQ-ID-002` | `R2` | The AEAD cipher shall encrypt 4096 B blocks using ChaCha20-Poly1305 with unique subvolume-block-generation nonces and reject invalid 128-bit authentication tags. | `include/ironduke/security/ChaChaPolyAead.hpp` | `unit`, `security`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-002-04` | `REQ-ID-002` | `R2` | The subvolume key store shall wrap independent 256-bit subvolume keys and destroy a target wrapped key slot for instant cryptographic erasure. | `include/ironduke/security/SubvolumeKeyStore.hpp` | `unit`, `security`, `integration`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-002-05` | `REQ-ID-002` | `R2` | The volatile zeroiser shall overwrite key material and plaintext scratch buffers with zero bytes before releasing memory. | `include/ironduke/security/VolatileZeroiser.hpp` | `unit`, `security`, `coverage`, `ESBMC` |
| `REQ-ID-002-06` | `REQ-ID-002` | `R2` | The Reed-Solomon codec shall encode and reconstruct one to three GF(256) parity shards across data stripes of 4096 B blocks. | `include/ironduke/security/ReedSolomonParity.hpp` | `unit`, `resilience`, `fuzz`, `performance`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-002-07` | `REQ-ID-002` | `R2` | The online scrubber shall verify bounded block batches, rewrite healed blocks safely, and isolate unrecoverable corruption with fail-closed error records. | `include/ironduke/security/OnlineScrubber.hpp` | `unit`, `resilience`, `integration`, `system`, `coverage`, `TLA+` |
| `REQ-ID-002-08` | `REQ-ID-002` | `R2` | The online scrubber shall reject physical block addresses inside boot pad or superblock ring regions before writing repaired shards. | `include/ironduke/security/OnlineScrubber.hpp` | `unit`, `security`, `resilience`, `coverage`, `Z3` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::security` header files:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-002` and `REQ-ID-002-01`..`07` with `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Wire `security` parts, key-slot ports, and allowed `disk -> security` dependency edges.
- `models/sysml/ironduke_verification.sysml`: Trace all seven leaves to headers, `Z3`/`TLA+`/`ESBMC` proofs, and test targets.

## Implementation Work Packages

Keep every header inside `ironduke::security` (`MISRA-M23-022`) at `<= 800` lines. Cap functions at `<= 50` lines, `<= 5` parameters, `<= 4` nesting levels, and `<= 12` complexity.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-002-01` | `REQ-ID-002-01` | `include/ironduke/security/Blake3Hasher.hpp` | `Digest256`, `Blake3Hasher`, `hashBlock`, `keyedHash`, `deriveKey` | Pure `ARX` `7`-round compression with zero table lookups. Add `@satisfies REQ-ID-002-01`. |
| `WP-002-02` | `REQ-ID-002-02` | `include/ironduke/security/MerkleVerifier.hpp` | `BlockIdentity`, `MerkleVerifier`, `VerifyStatus`, `verifyBlock` | Constant-time compare of `Digest256` plus `(subvolumeId, blockIdx, generation)`. Add `@satisfies REQ-ID-002-02`. |
| `WP-002-03` | `REQ-ID-002-03` | `include/ironduke/security/ChaChaPolyAead.hpp` | `AeadKey`, `AeadNonce`, `AeadTag`, `ChaChaPolyAead`, `sealBlock`, `openBlock` | `RFC 8439` `ChaCha20-Poly1305` with deterministic nonce derivation. Add `@satisfies REQ-ID-002-03`. |
| `WP-002-04` | `REQ-ID-002-04` | `include/ironduke/security/SubvolumeKeyStore.hpp` | `WrappedKeySlot`, `SubvolumeKeyStore`, `wrapKey`, `unwrapKey`, `shredKeySlot` | Independent `256`-bit subvolume keys supporting `O(1)` erasure. Add `@satisfies REQ-ID-002-04`. |
| `WP-002-05` | `REQ-ID-002-05` | `include/ironduke/security/VolatileZeroiser.hpp` | `volatileZero`, `ScrubbedBuffer`, `zeroSpan` | Compiler-barrier `volatile` byte writes resistant to dead-store elimination. Add `@satisfies REQ-ID-002-05`. |
| `WP-002-06` | `REQ-ID-002-06` | `include/ironduke/security/ReedSolomonParity.hpp` | `ParityConfig`, `ParityStatus`, `ReedSolomonParity`, `encodeParity`, `reconstructShards` | Generalised `1..3` parity shards over `GF(256)` for `4096 B` blocks. Add `@satisfies REQ-ID-002-06`. |
| `WP-002-07` | `REQ-ID-002-07` | `include/ironduke/security/OnlineScrubber.hpp` | `ScrubBatchReport`, `ScrubErrorRecord`, `OnlineScrubber`, `scrubBatch` | Verify bounded batches, rewrite repaired blocks, isolate failures. Add `@satisfies REQ-ID-002-07`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_security_tests` | `REQ-ID-002-01`..`07` | Official `BLAKE3`, `RFC 8439`, and `GF(256)` vectors pass. |
| `integration` | `test_security_scrub_encrypt` | `REQ-ID-002-04`, `07` | Key shred blocks decryption; scrub heals corrupt encrypted stripes. |
| `system` | `test_online_scrub_faults` | `REQ-ID-002-07` | Unrecoverable corruption records error without crashing caller. |
| `fuzz` | `fuzz_security_codecs` (`libFuzzer` + `ASan`/`UBSan`) | `REQ-ID-002-01`, `03`, `06` | Zero crashes across mutated ciphertext, tags, and parity shards. |
| `performance` | `bench_blake3_rs` | `REQ-ID-002-01`, `06` | `BLAKE3` and `GF(256)` encoding stay within `64 MB` `RSS` budget. |
| `security` | `test_constant_time_and_zeroise` | `REQ-ID-002-01`..`05` | Modified tags, misdirected blocks, and stale key bytes fail closed. |
| `resilience` | `test_rs_multi_corruption` | `REQ-ID-002-02`, `06`, `07` | `1..3` damaged shards reconstruct bit-exact; `4` damaged fail closed. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/security/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-002-{02,03,04,06}.py` | `REQ-ID-002-02`, `03`, `04`, `06` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/KeyErasureAndScrub.tla` | `REQ-ID-002-04`, `07` | `TLC` proves zero post-shred decryption and safe scrub retries. |
| Formal Proof (`ESBMC`) | `verification/bmc/SecurityCryptoBmc.cpp` | `REQ-ID-002-01`, `02`, `03`, `05`, `06` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid and zero orphan symbols. |
| Commit Report | `docs/reports/commits/2026-12-26-phase-002-security.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Nonce reuse breaks `ChaCha20-Poly1305` confidentiality. | High | Prove `(subvolumeId, blockIdx, generation)` injectivity with `Z3`. |
| Optimiser removes plaintext zeroing before deallocation. | High | Use `volatile` stores plus compiler barrier and verify through assembly inspection. |
| `ESBMC` unwinds `BLAKE3` or `GF(256)` loops excessively. | Medium | Bound loops statically and keep `7`-round `ARX` helper functions modular. |

## Exit Criteria Checklist

- [x] `SysML` v2 models updated and valid for `REQ-ID-002-01`..`07`.
- [x] All seven headers under `include/ironduke/security/` carry `@satisfies` tags.
- [x] All unit, integration, system, fuzz, performance, security, resilience, and coverage gates pass.
- [x] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass.
- [x] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [x] Phase commit report saved at `docs/reports/commits/2026-12-26-phase-002-security.md`.
