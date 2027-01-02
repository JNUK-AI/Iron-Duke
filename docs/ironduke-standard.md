# Iron Duke Standard — Volume 1

This normative specification defines the `Iron Duke` filesystem standard (`REQ-ID`). Every `@NormativeRef` annotation in `models/sysml/` resolves to this document.

## Clause 1: Atomic Disk Substrate (`REQ-ID-001`)

Volumes address `4096 B` logical blocks using `64`-bit little-endian indices from `1 MB` (`256` blocks) to `256 TB`. Storage devices must expose `512 B` logical sectors and hold at least `1 MB`. Each block maps onto eight contiguous `512 B` sectors within `7680 B` transfers while rejecting partial reads or writes.

Superblocks encode the magic signature, format version, `64`-bit generation, root pointers, three `32 B` `BLAKE3` root digests, and digest inside one fixed `4096 B` block (`160 B` header). The superblock ring reserves blocks `0` to `15` (`65536 B`), places primary slots at blocks `16` and `17`, and mirrors two trailing blocks. Checkpoint commits flush shadow blocks before writing the next rotating slot and execute a second flush barrier afterwards. Mount recovery picks the valid slot bearing the highest `64`-bit generation and fails closed when zero valid slots exist.

## Clause 2: Cryptographic Security and Self-Healing (`REQ-ID-002`)

Constant-time `BLAKE3` computes `256`-bit Merkle digests and domain-separated derived keys across `4096 B` blocks. Parent-stored digests and block identities verify every metadata and data block before returning bytes. `ChaCha20-Poly1305` `AEAD` seals blocks with unique subvolume, block, and generation nonces and rejects invalid `128`-bit tags. Wrapped subvolume key slots support instant cryptographic erasure, and volatile zeroing clears secret buffers before release. `GF(256)` Reed-Solomon parity protects metadata and data stripes with one to three parity shards. Online scrubbing repairs bounded batches safely and isolates unrecoverable corruption.

## Clause 3: Copy-on-Write Storage Engine (`REQ-ID-003`)

Fixed `4096 B` Merkle `B+tree` nodes cap tree depth at eight levels without overwriting committed generation blocks. Extent allocators track free ranges and shared reference counts while quarantining freed blocks until checkpoint commit. Incomplete transactions abort cleanly and release staged shadow blocks with zero leaks. The `ARC` block cache holds at most `4 MB` (`4194304 B`) and pins dirty blocks until flush. Subvolume root trees map `64`-bit identifiers to independent root pointers, generations, and read-only flags.

## Clause 4: `POSIX` Namespace and Files (`REQ-ID-004`)

Inodes store `64`-bit identifiers, node kinds, link counts, modes, and nanosecond timestamps. Hash-indexed `B+tree` directories accept names up to `255 B` excluding slash and null bytes. Tiny payloads up to `256 B` store inline, and sparse holes read as zero bytes.

Positional streams execute atomic `CoW` writes, appends, and truncations. Path resolution confines `chroot` walks, restores portal subvolume identifiers on parent steps, rejects portal cycles, and caps symlink expansion at `40` hops returning `ELOOP`. Nested subvolume portals assign distinct device identifiers and reject cross-subvolume hard links with `EXDEV`. Reflinks clone files without copying data blocks.

## Clause 5: Access Control, Locks, and Quotas (`REQ-ID-005`)

Keyed `BLAKE3` capability badges scope subvolumes, subtrees, and monotonic rights masks. Discretionary checks enforce `POSIX.1-2024` user, group, supplementary-group, sticky-bit, and special-bit rules. The authority gate authenticates badges before subtree checks, fails closed on parent cycles or subvolume mismatches, and requires both checks to pass. Advisory lock tables manage byte ranges per subvolume inode and clear locks on close. Dual quotas enforce referenced byte, inode, and exclusive block caps returning `EDQUOT`, while reservations shield guaranteed minimum blocks.

## Clause 6: `CAS` Deduplication and Zero-Copy Tensors (`REQ-ID-006`)

Opt-in content-addressed indexes map `256`-bit `BLAKE3` digests to `4096 B` through `64 kB` extents inside a `CoW` `B+tree`. Standard writes bypass index lookups. `GGUF` tensor payloads align on `4096 B` boundaries, and immutable pins redirect concurrent writes to shadow blocks. Verified tensor extents export through read-only non-executable shared-memory windows capped at `4194304 B`.

## Clause 7: Subvolumes, Snapshots, and Agent Workspaces (`REQ-ID-007`)

Subvolume managers create independent trees, support clone promotion, and reclaim unshared extents in bounded batches. Snapshots reject deletion while dependent clones exist. Rollback swaps a subvolume root atomically to an ancestor snapshot. Merkle-pruned diffs skip identical subtrees. Agent sandboxes isolate writable branches over frozen snapshots, authenticate edit badges against stored branch keys, and commit only when target paths stay unchanged. Authenticated `send` and staged `receive` streams publish subvolumes atomically after `BLAKE3` verification.

## Clause 8: Provenance, Attributes, and Vector Index (`REQ-ID-008`)

Append-only `BLAKE3` hash chains bind previous records, actor badges, model digests, input digests, run identifiers, and output digests. Schema-typed attributes store up to `256 B` inline or `64 kB` spilled across `user`, `AI`, and privileged `security` namespaces. Quantisers convert finite embeddings (`64` to `1536` dimensions) into normalised `Q15` fixed-point vectors. Centroid-partitioned `4096 B` wire blocks pack vector buckets and rank top-`K` matches deterministically using integer dot products.

## Clause 9: `Ring-3` Server and `IPC` Protocol (`REQ-ID-009`)

`IronDukeOp` reserves opcodes `0x701` through `0x7FF` across `POSIX`, subvolume, snapshot, reflink, tensor, provenance, vector, and scrub requests. Shared frames stay fixed at `8192 B` (`256 B` path, `7848 B` payload, `88 B` credentials tail). Block adapters issue eight-sector `4096 B` calls within `7680 B` and forward flush barriers. Up to four `SMP` workers run parallel verified reads and lock-ordered commits. Shutdown commits a final checkpoint, and restarts recover the highest valid superblock generation.

## Clause 10: Operator Tooling, Accessibility, and Conformance (`REQ-ID-010`)

`irondukectl` dispatches administration commands, rejects conflicting subcommands, blocks file truncation on parse errors, prints the `MIT` licence notice, and populates bootable images rootlessly. Plain-text British English diagnostics use metric `SI` units, respect `NO_COLOR` and `--no-colour`, and offer deterministic `JSON` output. Exit codes map outcomes onto `0` through `4`. Fault-injection conformance verifies torn-write recovery, parity repair, tamper rejection, replication, and boot fallback within `64 MB` `RSS`.

## Clause 11: Bootable Partition and `UEFI` Loader (`REQ-ID-011`)

Partition discovery validates `GPT` header and entry `CRC32` checksums before matching the `Iron Duke` type or unique `GUID`. The read-only `UEFI` adapter maps `512 B` or `4096 B` firmware blocks into partition-bounded `4096 B` reads and checks `RAID-Z1` shard Merkle identities with positive generations. Boot Environment selection tries trial or active subvolumes first and switches automatically to fallback subvolumes on failure. Kernel and `Ring-3` server images load only after `BLAKE3` Merkle verification. A `4096 B` `BootModule` hands partition `GUID`, subvolume ID, generation, and root digest to `Ring-3`.

## Clause 12: Multi-Device Pools and Self-Healing `RAID` (`REQ-ID-012`)

Pool assembly binds up to `16` member devices in any connection order using per-device `VDEV` `UUID` labels. Policy assigns independent metadata and data redundancy profiles across `Single`, `JBOD`, `RAID-0`, `RAID-1`, `RAID-10`, `RAID-Z1`, `RAID-Z2`, and `RAID-Z3`. Mirror routers heal corrupt replicas from `BLAKE3`-verified peers. Full-stripe `CoW` `RAID-Z` writes avoid write holes and reconstruct up to three failed shards. Degraded pools sustain online I/O and `UEFI` boot within parity limits. Live resilvering rebuilds allocated verified extents only.
