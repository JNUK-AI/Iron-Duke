# Phase 005: `POSIX.1-2024` Inodes, `B+tree` Directories, Sparse Files, Nested Subvolume Portals, and Reflinks

[Back to Plan Index](../PLAN.md) | Previous: [Phase 004](./phase-004.MD) | Next: [Phase 006](./phase-006.MD)

## Metadata

| Field | Value |
| :--- | :--- |
| Phase | `005` |
| Title | `POSIX.1-2024` Inodes, `B+tree` Directories, Sparse Files, Nested Subvolume Portals, and Reflinks |
| Covered Regions | `R3` |
| Module | `posix` (`include/ironduke/posix/`) |
| Prerequisite Phases | `004` |
| Assigned Leaf Requirements | `REQ-ID-004-01`, `REQ-ID-004-02`, `REQ-ID-004-03`, `REQ-ID-004-04`, `REQ-ID-004-05`, `REQ-ID-004-06`, `REQ-ID-004-07`, `REQ-ID-004-08`, `REQ-ID-004-09`, `REQ-ID-004-10`, `REQ-ID-004-11` |
| Status | `COMPLETED` |

## Objective

This phase builds the `POSIX.1-2024` namespace module `ironduke::posix` atop `ironduke::cow`. It implements `64`-bit inodes with nanosecond times, hash-indexed directories, inline and sparse files, `chroot`-safe path resolution, nested subvolume portals, and `O(1)` file reflinks.

## Entry Criteria

- Phase `004` passes `sysml-verify`, `dag`, and `cow` proof gates.
- `SubvolumeRootTree.hpp` and `ExtentAllocator.hpp` expose reference-counted shared extents.
- `ironduke::posix` includes headers only from earlier modules in the `DAG` (`ARCH-001`).

## Regions and Assigned Requirements

| Requirement ID | Parent | Region | Verbatim `shall` Statement | Target File | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-ID-004-01` | `REQ-ID-004` | `R3` | The inode codec shall store 64-bit inode identifiers, POSIX node kinds, link counts, mode bits, and nanosecond access, modification, status, and birth timestamps. | `include/ironduke/posix/InodeRecord.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-004-02` | `REQ-ID-004` | `R3` | The directory index shall resolve entry names up to 255 B using 64-bit BLAKE3 hash keys and reject slash or null bytes. | `include/ironduke/posix/DirectoryBTree.hpp` | `unit`, `fuzz`, `performance`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-004-03` | `REQ-ID-004` | `R3` | The file extent mapper shall store payloads up to 256 B inline inside inodes and return zero bytes across unallocated sparse holes. | `include/ironduke/posix/FileExtentMap.hpp` | `unit`, `integration`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-004-04` | `REQ-ID-004` | `R3` | The file stream engine shall execute positional reads, copy-on-write writes, appends, and truncations while updating file length and timestamps atomically. | `include/ironduke/posix/FileStreamIo.hpp` | `unit`, `integration`, `system`, `coverage`, `ESBMC` |
| `REQ-ID-004-05` | `REQ-ID-004` | `R3` | The path resolver shall normalise chroot-confined paths and expand symbolic links up to 40 hops before rejecting cycles with ELOOP. | `include/ironduke/posix/PathResolver.hpp` | `unit`, `security`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-004-06` | `REQ-ID-004` | `R3` | The namespace mutator shall execute atomic link, unlink, FIFO, directory, and cycle-free rename transitions while reclaiming zero-link inodes after descriptor closure. | `include/ironduke/posix/NamespaceMutations.hpp` | `unit`, `integration`, `resilience`, `system`, `coverage`, `Z3`, `TLA+` |
| `REQ-ID-004-07` | `REQ-ID-004` | `R3` | The subvolume portal resolver shall traverse nested subvolume attachment directories transparently while assigning distinct device identifiers and rejecting cross-subvolume hard links with EXDEV. | `include/ironduke/posix/SubvolumePortal.hpp` | `unit`, `integration`, `security`, `coverage`, `Z3` |
| `REQ-ID-004-08` | `REQ-ID-004` | `R3` | The reflink cloner shall create file-level copy-on-write clones within or across subvolumes by incrementing shared extent reference counts without copying blocks. | `include/ironduke/posix/ReflinkCloner.hpp` | `unit`, `integration`, `performance`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-004-09` | `REQ-ID-004` | `R3` | The file stream engine shall translate allocator status exhaustively and stage inline promotions with centralised pool slot rollback. | `include/ironduke/posix/FileStreamIo.hpp` | `unit`, `resilience`, `coverage`, `Z3`, `TLA+`, `ESBMC` |
| `REQ-ID-004-10` | `REQ-ID-004` | `R3` | The directory B+tree shall clear mirrored raw filename slots whenever a shadow-backed directory entry is removed. | `include/ironduke/posix/DirectoryBTree.hpp` | `unit`, `fuzz`, `coverage`, `Z3`, `ESBMC` |
| `REQ-ID-004-11` | `REQ-ID-004` | `R3` | Path resolution shall restore portal subvolume identifiers across parent directory walks and reject portal cycles. | `include/ironduke/posix/PathResolver.hpp` | `unit`, `security`, `coverage`, `Z3`, `ESBMC` |

## Model-First and `SysML` v2 Deliverables

Update `SysML` v2 models before writing `ironduke::posix` headers:

- `models/sysml/ironduke_requirements.sysml`: Add `REQ-ID-004` and `REQ-ID-004-01`..`08` with `@NormativeRef` tags.
- `models/sysml/ironduke_architecture.sysml`: Declare `posix` parts, portal interfaces, and `cow -> posix` `DAG` edges.
- `models/sysml/ironduke_verification.sysml`: Bind all eight leaves to headers, proofs, and tests.

## Implementation Work Packages

Keep every header inside `ironduke::posix` (`MISRA-M23-022`) at `<= 800` lines. Cap functions at `<= 50` lines, `<= 5` parameters, `<= 4` nesting levels, and `<= 12` complexity.

| Work Package | Requirement ID | Target File | Planned Symbols (`<= 10`) | Key Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| `WP-005-01` | `REQ-ID-004-01` | `include/ironduke/posix/InodeRecord.hpp` | `InodeId`, `PosixNodeKind`, `NanoTimestamp`, `InodeRecord`, `encodeInode`, `decodeInode` | Store `64`-bit inode, `nlink`, mode, and four nanosecond times. Add `@satisfies REQ-ID-004-01`. |
| `WP-005-02` | `REQ-ID-004-02` | `include/ironduke/posix/DirectoryBTree.hpp` | `kMaxNameBytes`, `DirEntryWire`, `DirectoryBTree`, `hashEntryName`, `lookupEntry` | Reject `/` or null bytes; index names by `64`-bit `BLAKE3` prefix. Add `@satisfies REQ-ID-004-02`. |
| `WP-005-03` | `REQ-ID-004-03` | `include/ironduke/posix/FileExtentMap.hpp` | `kMaxInlineBytes`, `FileExtentEntry`, `FileExtentMap`, `readInlineOrExtent`, `mapHole` | Store `<= 256 B` inline; synthesise zeros for sparse holes. Add `@satisfies REQ-ID-004-03`. |
| `WP-005-04` | `REQ-ID-004-04` | `include/ironduke/posix/FileStreamIo.hpp` | `IoResult`, `FileStreamIo`, `pread`, `pwrite`, `append`, `truncate` | Atomic `CoW` data updates with size and timestamp refresh. Add `@satisfies REQ-ID-004-04`. |
| `WP-005-05` | `REQ-ID-004-05` | `include/ironduke/posix/PathResolver.hpp` | `kMaxSymlinkHops`, `ResolvedPath`, `PathResolver`, `normalisePath`, `resolve` | Cap symlink hops at `40` returning `ELOOP`; confine inside `chroot`. Add `@satisfies REQ-ID-004-05`. |
| `WP-005-06` | `REQ-ID-004-06` | `include/ironduke/posix/NamespaceMutations.hpp` | `NamespaceMutations`, `createEntry`, `unlinkEntry`, `renameEntry`, `reclaimOrphan` | Prevent directory cycles; reclaim unlinked inodes after last close. Add `@satisfies REQ-ID-004-06`. |
| `WP-005-07` | `REQ-ID-004-07` | `include/ironduke/posix/SubvolumePortal.hpp` | `PortalTarget`, `SubvolumePortal`, `traversePortal`, `deviceIdForSubvolume`, `checkHardLinkBoundary` | Reject cross-subvolume hard links with `EXDEV`. Add `@satisfies REQ-ID-004-07`. |
| `WP-005-08` | `REQ-ID-004-08` | `include/ironduke/posix/ReflinkCloner.hpp` | `ReflinkResult`, `ReflinkCloner`, `cloneFileExtents` | Share extents across or within subvolumes using refcount increments. Add `@satisfies REQ-ID-004-08`. |

## Verification and Testing Matrix Plan

| Discipline / Gate | Target / Command | Bound Requirements | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `unit` | `ironduke_posix_tests` | `REQ-ID-004-01`..`08` | All inode, directory, sparse, path, portal, and reflink tests pass. |
| `integration` | `test_posix_subvolume_reflink` | `REQ-ID-004-03`, `04`, `06`, `07`, `08` | Reflink clone survives source modification without shared mutation. |
| `system` | `test_posix_open_unlinked_lifecycle` | `REQ-ID-004-04`, `06` | Open-unlinked file remains readable until final descriptor closes. |
| `fuzz` | `fuzz_posix_wire_and_paths` (`libFuzzer`) | `REQ-ID-004-01`, `02`, `03`, `05` | Zero crashes across hostile paths, symlinks, and inode blobs. |
| `performance` | `bench_posix_dir_and_reflink` | `REQ-ID-004-02`, `08` | Reflink copies zero data blocks regardless of file length. |
| `security` | `test_posix_chroot_and_exdev` | `REQ-ID-004-05`, `07` | Symlink escapes fail closed; cross-subvolume links return `EXDEV`. |
| `resilience` | `test_posix_rename_cycle_rollback` | `REQ-ID-004-06` | Illegal directory-into-descendant rename fails with tree intact. |
| `coverage` | `python3 tools/vanguard/vanguard.py coverage . build` | All phase leaves | `>= 90%` lines, `>= 95%` functions, `>= 70%` branches. |
| `ste100` | `python3 tools/vanguard/vanguard.py ste100 .` | Docs, models, code | Zero style, British English, or `SI` unit violations. |
| `code-standards` | `python3 tools/vanguard/vanguard.py code-standards .` | `include/ironduke/posix/` | Zero Clean Code or `MISRA C++:2023` violations. |
| Formal Proof (`Z3`) | `verification/smt/REQ-ID-004-{01..03,05..08}.py` | `REQ-ID-004-01`..`03`, `05`..`08` | Soundness `unsat`, witness `sat`, relaxed mutant `sat`. |
| Formal Proof (`TLA+`) | `verification/tla/PosixRenameAndOrphan.tla` | `REQ-ID-004-06` | `TLC` proves acyclicity and deferred orphan reclamation. |
| Formal Proof (`ESBMC`) | `verification/bmc/PosixNamespaceBmc.cpp` | `REQ-ID-004-01`..`05`, `08` | Zero assertion failures and failing `VANGUARD_VACUITY_PROBE`. |
| `sysml-verify` | `python3 tools/vanguard/vanguard.py sysml-verify . build` | All phase leaves | `syster` valid and zero orphan code. |
| Commit Report | `docs/reports/commits/YYYY-MM-DD-phase-005-posix.md` | Phase commit | Executive Summary, Mermaid and `SVG` visuals, and LaTeX maths. |

Record temporary phase-progression notes for `smoke`, `usability`, and `accessibility` until Phase `012` closes all `11` disciplines with zero waivers.

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Hash collisions inside `DirectoryBTree` lose entries. | High | Compare full raw name bytes after matching `64`-bit `BLAKE3` prefix. |
| Symlink loops bypass `chroot` confinement. | High | Normalise `..` against `chroot` root after every hop and cap at `40`. |
| Concurrent rename disconnects a directory subtree. | High | Verify ancestor check and atomic transition inside `PosixRenameAndOrphan.tla`. |

## Exit Criteria Checklist

- [x] `SysML` v2 models updated and valid for `REQ-ID-004-01`..`08`.
- [x] All eight headers under `include/ironduke/posix/` carry `@satisfies` tags.
- [x] Unit, integration, system, fuzz, performance, security, resilience, and coverage gates pass.
- [x] `Z3`, `TLA+`, and `ESBMC` vacuity-checked proofs pass.
- [x] `dag`, `ste100`, `code-standards`, and `sysml-verify` pass with exit code `0`.
- [x] Phase commit report saved at `docs/reports/commits/2026-12-26-phase-005-posix.md`.
