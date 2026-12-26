![Iron Duke emblem](docs/assets/ironduke-emblem.webp)

# Iron Duke

**Iron Duke** is a clean-slate, formally verified `C++23` Copy-on-Write (`CoW`) filesystem and multi-device `RAID` pool engine. It targets [VictoriOS](https://github.com/JNUK-AI/VictoriOS) and Linux host tooling, with development carried forward under [Vanguard](https://github.com/JNUK-AI/Vanguard).

It replaces legacy `ext2` storage with crash-atomic durability, cryptographic integrity, and per-subvolume encryption. It adds Btrfs and `ZFS`-style subvolumes, bootable `UEFI` root partitions, and native primitives for `AI` workloads.

## Key Capabilities

- **Crash-atomic `CoW` and subvolumes:** Shadow-paged `4096 B` `B+tree` storage covers `1 MB` to `256 TB` with dual-zone `4`-slot checkpoint superblocks. Subvolumes support `O(1)` read-only snapshots, writable clones, reflinks, and authenticated `send`/`receive` delta streams.
- **Cryptographic security and self-healing `RAID`:** End-to-end `256`-bit `BLAKE3` Merkle verification pairs with `ChaCha20-Poly1305` `AEAD` encryption and instant cryptographic erasure. `GF(256)` Reed-Solomon parity spans `16` drives across `Single`, `JBOD`, `RAID-0`, `RAID-1`, `RAID-10`, `RAID-Z1`, `RAID-Z2`, and `RAID-Z3` with live resilvering.
- **Bootable `GPT` rootfs and Boot Environments:** A `65536 B` boot pad sits ahead of a read-only `UEFI` loader that Merkle-verifies `kernel.elf` and servers. Automatic Boot Environment fallback hands `/` directly to `Ring-3` `ironduke.elf` with `0 B` `Ring-0` `TCB` growth.
- **Forward-thinking `AI` primitives:** Opt-in `CAS` deduplication aligns immutable `GGUF` tensors on `4096 B` boundaries inside `4 MB` (`4194304 B`) read-only shared windows. Isolated agent workspaces add conflict-checked commits, hash-chained provenance ledgers, and deterministic `Q15` vector similarity indexes.
- **Attenuated access and operator tooling:** Keyed `BLAKE3` capability badges intersect with `POSIX.1-2024` `DAC` permissions, advisory locks, and dual subvolume quotas. Unified `irondukectl` administration emits accessible monochrome British English diagnostics and deterministic exit codes.

## Verification and Roadmap

Development runs under [Vanguard](https://github.com/JNUK-AI/Vanguard) with `SysML` v2 traceability, `Z3` `SMT` proofs, `TLA+`/`TLC` models, and `ESBMC` bounded model checking. Every header follows `MISRA C++:2023`, an acyclic `12`-module `DAG`, and all `11` testing disciplines with zero waivers at release.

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
| [`010`](phases/phase-010.MD) | Hash-chained provenance ledger, typed attributes, and `Q15` vector index | `PLANNED` |
| [`011`](phases/phase-011.MD) | `Ring-3` server `ironduke.elf`, `IronDukeOp` bindings, and `SMP` `IPC` | `PLANNED` |
| [`012`](phases/phase-012.MD) | Operator tool `irondukectl`, accessibility, conformance, and zero-waiver release | `PLANNED` |

### Implementation Scope and Bounded Capacities

- On-disk wire formats and `64`-bit geometry define volumes from `1 MB` to `256 TB`, `128`-entry `GPT` tables, and depth-`8` `B+tree`s.
- Phases `001` through `009` keep `<= 4 MB` `ARC` and shared-window budgets with `0 B` heap allocation.
- Fixed-capacity in-memory working sets (`128`-block pools plus optional `BlockDevice` callbacks) keep `ESBMC` bounded checking tractable before Phase `011`.
- All `49` `Z3` `SMT` scripts, `9` `TLA+` models, `9` `ESBMC` harnesses, and `9` `libFuzzer` targets pass strict `Vanguard` hygiene.

## Licence

`Iron Duke` is released under the `MIT` licence. See [LICENSE](LICENSE) for full terms.

## Naming

**Iron Duke** honours **`HMS` *Iron Duke* (`1912`)**, lead ship of her dreadnought class and Admiral Sir John Jellicoe's flagship at the **Battle of Jutland (`1916`)**. The name continues the [JNUK-AI](https://github.com/JNUK-AI) Royal Navy battleship tradition alongside `VictoriOS`, `Vanguard`, `Warspite`, `Dreadnought`, `Valiant`, `Orion`, `Centurion`, and `Resolution`.

At Jutland, *Iron Duke* directed the Grand Fleet battle line through heavy fire while keeping command signals steady and accurate. This filesystem applies that same resilience by guarding boot integrity, multi-disk pools, and `AI` artefacts against power loss, bit-rot, and tampering.
