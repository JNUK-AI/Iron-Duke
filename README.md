![Iron Duke emblem](docs/assets/ironduke-emblem.webp)

# Iron Duke

**Iron Duke** is a clean-slate, formally verified `C++23` Copy-on-Write (`CoW`) filesystem and multi-device `RAID` pool engine. It targets [VictoriOS](https://github.com/JNUK-AI/VictoriOS) and Linux host tooling, with development carried forward under [Vanguard](https://github.com/JNUK-AI/Vanguard).

It replaces legacy `ext2` storage with crash-atomic durability, cryptographic integrity, and per-subvolume encryption. It adds Btrfs and `ZFS`-style subvolumes, bootable `UEFI` root partitions, and native primitives for `AI` workloads.

| Metric | Verified Value |
| :--- | :--- |
| Completed phases | `12` / `12` (`001` through `012`) |
| Freestanding headers | `73` `C++23` headers (`0 B` host `STL`) |
| `Ring-0` `TCB` growth | `0 B` (`Ring-3` server isolation) |
| Traced requirements | `85` (`12` parents, `73` leaves, `100%` cited) |
| Formal proofs | `60` `Z3` `SMT`, `11` `TLA+`, `12` `ESBMC` |
| Host coverage (`gcov`) | `93.1%` lines, `99.8%` functions, `80.0%` branches |
| Release gate status | `11` / `11` disciplines passing, `0` waivers |

## Key Capabilities

- **Crash-atomic `CoW` and subvolumes:** Shadow-paged `4096 B` `B+tree` storage covers `1 MB` to `256 TB` with dual-zone `4`-slot checkpoint superblocks. Subvolumes support `O(1)` read-only snapshots, writable clones, reflinks, and authenticated `send`/`receive` delta streams.
- **Cryptographic security and self-healing `RAID`:** End-to-end `256`-bit `BLAKE3` Merkle verification pairs with `ChaCha20-Poly1305` `AEAD` encryption and instant cryptographic erasure. `GF(256)` Reed-Solomon parity spans `16` drives across `Single`, `JBOD`, `RAID-0`, `RAID-1`, `RAID-10`, `RAID-Z1`, `RAID-Z2`, and `RAID-Z3` with live resilvering.
- **Bootable `GPT` rootfs and Boot Environments:** A `65536 B` boot pad sits ahead of a read-only `UEFI` loader that Merkle-verifies `kernel.elf` and servers. Automatic Boot Environment fallback hands `/` directly to `Ring-3` `ironduke.elf` with `0 B` `Ring-0` `TCB` growth.
- **Forward-thinking `AI` primitives:** Opt-in `CAS` deduplication aligns immutable `GGUF` tensors on `4096 B` boundaries inside `4 MB` (`4194304 B`) read-only shared windows. Isolated agent workspaces add conflict-checked commits, hash-chained provenance ledgers, and deterministic `Q15` vector similarity indexes.
- **Attenuated access, `IPC`, and operator tooling:** Keyed `BLAKE3` capability badges intersect with `POSIX.1-2024` `DAC` permissions, advisory locks, and dual subvolume quotas. `IronDukeOp` `8192 B` frames drive a `4`-worker `SMP` server, while `irondukectl` emits accessible British English diagnostics.

## Architecture

![Iron Duke 12-module architecture](docs/assets/ironduke-architecture.svg)

All `73` headers inside `include/ironduke/` include only `<stddef.h>`, `<stdint.h>`, and sibling `ironduke/` headers. `Vanguard` enforces the acyclic `12`-module `DAG` defined in [ironduke_architecture.sysml](models/sysml/ironduke_architecture.sysml). Every storage pool, cipher, boot reader, `AI` index, and `IPC` handler stays outside `VictoriOS` `Ring-0`.

| Module | Phase | Headers | Primary Responsibility |
| :--- | :---: | :---: | :--- |
| `include/ironduke/disk/` | `001` | `7` | `4096 B` geometry, sector transport, `4`-slot superblock ring, checkpoint commits |
| `include/ironduke/security/` | `002` | `7` | `BLAKE3` Merkle digests, `ChaCha20-Poly1305` `AEAD`, key zeroing, `GF(256)` parity |
| `include/ironduke/raid/` | `003` | `6` | `VDEV` pools (`<= 16` drives), split redundancy, `RAID-Z1`–`Z3`, live resilvering |
| `include/ironduke/cow/` | `004` | `6` | Shadow-paged `B+tree`s, refcounted extents, deferred frees, `4 MB` `ARC` cache |
| `include/ironduke/posix/` | `005` | `8` | `POSIX.1-2024` inodes, `B+tree` directories, sparse files, portals, reflinks |
| `include/ironduke/boot/` | `006` | `5` | `128`-entry `GPT` locator, read-only `UEFI` adapter, Boot Environments, handoff wire |
| `include/ironduke/access/` | `007` | `6` | Keyed `BLAKE3` badges, `POSIX.1-2024` `DAC`, dual authority, locks, dual quotas |
| `include/ironduke/cas/` | `008` | `5` | Opt-in `CAS` deduplication, `4096 B` `GGUF` alignment, `4 MB` shared windows |
| `include/ironduke/workspace/` | `009` | `7` | Subvolumes, `O(1)` snapshots, Merkle diffs, agent branches, `send`/`receive` |
| `include/ironduke/meta/` | `010` | `6` | Hash-chained provenance ledger, typed `XATTR` codec, `Q15` vector index |
| `include/ironduke/ipc/` | `011` | `5` | `IronDukeOp` bindings, `8192 B` frames, `blk.elf` adapter, `SMP` lifecycle |
| `include/ironduke/cli/` | `012` | `5` | `irondukectl` routing, rootless `TAR` formatter, diagnostics, exit codes |

## On-Disk Layout and Data Path

![Iron Duke on-disk layout and CoW pipeline](docs/assets/ironduke-storage-layout.svg)

Volumes address `4096 B` logical blocks across four contiguous regions:

- **Boot pad and `GPT` (blocks `0..15`):** Reserves `65536 B` ahead of primary metadata for `128`-entry `GPT` tables and read-only `UEFI` boot loading.
- **Primary superblocks (blocks `16..17`):** Stores checkpoint slots `0` and `1` sealed with `256`-bit `BLAKE3` digests.
- **Data, metadata, and parity pool (blocks `18..N-3`):** Holds depth-`<= 8` `CoW` `B+tree`s, `ChaCha20-Poly1305` `AEAD` extents, `GF(256)` `RAID-Z` stripes, and `4096 B`-aligned `GGUF` windows.
- **Mirror superblocks (blocks `N-2..N-1`):** Replicates checkpoint slots `2` and `3` at the trailing edge of the volume.

Every mutation allocates fresh shadow blocks, encrypts and hashes the payload, writes `RAID-Z` parity, and flips the next checkpoint slot. Power loss before that final flip leaves the prior checkpoint root intact and readable. Released extents enter deferred-free queues until no active snapshot or checkpoint references them.

## Building and Quickstart

Build the host test suites and the `irondukectl` operator tool with `CMake`:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Inspect `irondukectl` commands, licence notice, and structured output:

```bash
./build/irondukectl --help
./build/irondukectl --version
./build/irondukectl --no-colour --json scrub
```

`irondukectl` honours `NO_COLOR` and `--no-colour` (or `--no-color`) for monochrome output. Supported subcommands cover `mkfs`, `subvol`, `snapshot`, `send`, `recv`, `scrub`, `workspace`, `provenance`, `vector`, `bootenv`, and `conformance`.

| Exit Code | Label | Meaning |
| :---: | :--- | :--- |
| `0` | `ok` | Command completed without errors |
| `1` | `usage-error` | Caller passed invalid flags, arguments, or syntax |
| `2` | `integrity-error` | Cryptographic digest, authentication tag, or chain check failed |
| `3` | `conflict-error` | Concurrent state conflict, lock refusal, or entry collision occurred |
| `4` | `storage-fault` | Capacity limit, disconnected device, or flush barrier failed |

## Verification and Roadmap

![Vanguard verification pipeline](docs/assets/ironduke-verification-stack.svg)

Development runs under [Vanguard](https://github.com/JNUK-AI/Vanguard) with `SysML` v2 traceability, `Z3` `SMT` proofs, `TLA+`/`TLC` models, and `ESBMC` bounded model checking. Every header follows `MISRA C++:2023`, an acyclic `12`-module `DAG`, and all `11` testing disciplines with zero waivers.

Run the full verification suite from the repository root:

```bash
python3 tools/vanguard/vanguard.py format .
python3 tools/vanguard/vanguard.py dag .
python3 tools/vanguard/vanguard.py doxygen . build
python3 tools/vanguard/vanguard.py ste100 . build
python3 tools/vanguard/vanguard.py code-standards . build
python3 tools/vanguard/vanguard.py coverage . build
python3 tools/vanguard/vanguard.py sanitisers . build
python3 tools/vanguard/vanguard.py test-matrix . build
python3 tools/vanguard/vanguard.py sysml-verify . build
```

See [PLAN.md](PLAN.md) for the complete `11`-region, `12`-parent, `73`-leaf requirements registry and phase dependency graph.

| Phase | Scope | Status |
| :--- | :--- | :--- |
| [`001`](phases/phase-001.MD) | Foundation, `MIT` licence, `SysML` models, geometry, and checkpoint superblocks | `COMPLETED` |
| [`002`](phases/phase-002.MD) | `BLAKE3` Merkle integrity, `ChaCha20-Poly1305` `AEAD`, key zeroing, and `GF(256)` parity | `COMPLETED` |
| [`003`](phases/phase-003.MD) | Multi-device `VDEV` pools, split profiles, `RAID-Z3`, and live resilvering | `COMPLETED` |
| [`004`](phases/phase-004.MD) | Shadow-paged `CoW` `B+tree` engine, refcounted extents, and `4 MB` `ARC` cache | `COMPLETED` |
| [`005`](phases/phase-005.MD) | `POSIX.1-2024` inodes, `B+tree` directories, subvolume portals, and reflinks | `COMPLETED` |
| [`006`](phases/phase-006.MD) | Bootable `GPT` partition, `UEFI` reader, Boot Environments, and rootfs handoff | `COMPLETED` |
| [`007`](phases/phase-007.MD) | Capability badges, `POSIX.1-2024` `DAC`, advisory locks, and dual quotas | `COMPLETED` |
| [`008`](phases/phase-008.MD) | `CAS` deduplication, `GGUF` tensor alignment, and `4 MB` shared windows | `COMPLETED` |
| [`009`](phases/phase-009.MD) | Subvolumes, `O(1)` snapshots, `send`/`receive` streams, and agent workspaces | `COMPLETED` |
| [`010`](phases/phase-010.MD) | Hash-chained provenance ledger, typed attributes, and `Q15` vector index | `COMPLETED` |
| [`011`](phases/phase-011.MD) | `Ring-3` server `ironduke.elf`, `IronDukeOp` bindings, and `SMP` `IPC` | `COMPLETED` |
| [`012`](phases/phase-012.MD) | Operator tool `irondukectl`, accessibility, conformance, and zero-waiver release | `COMPLETED` |

### Implementation Scope and Bounded Capacities

- On-disk wire formats and `64`-bit geometry define volumes from `1 MB` to `256 TB`, `128`-entry `GPT` tables, and depth-`8` `B+tree`s.
- Phases `001` through `012` keep `<= 4 MB` `ARC` and shared-window budgets with `0 B` heap allocation across `73` freestanding headers.
- Fixed-capacity in-memory working sets (`128`-block pools, `64`-node namespaces, `256`-entry allocators, plus optional `BlockDevice` callbacks) keep `ESBMC` bounded checking tractable.
- All `85` `SysML` requirements trace to `606` symbols and `98` `ABI` constants. Proofs cover `60` `Z3` `SMT` scripts, `11` `TLA+` models, `12` `ESBMC` harnesses, `12` `ASan`/`UBSan` suites, and `12` `libFuzzer` targets.
- Full `QEMU` plus `OVMF` `VictoriOS` guest boot and standalone `Ring-3` `ironduke.elf` static `PIE` linking sit outside this host `CMake` build.

## Licence

`Iron Duke` ships under the `MIT` licence. See [LICENSE](LICENSE) for full terms.

## Naming

**Iron Duke** honours **`HMS` *Iron Duke* (`1912`)**, lead ship of her dreadnought class and Admiral Sir John Jellicoe's flagship at the **Battle of Jutland (`1916`)**.

At Jutland, *Iron Duke* directed the Grand Fleet battle line through heavy fire while keeping command signals steady and accurate. This filesystem applies that same resilience by guarding boot integrity, multi-disk pools, and `AI` artefacts against power loss, bit-rot, and tampering.
