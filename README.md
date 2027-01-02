![Iron Duke](docs/assets/ironduke-emblem.webp)

# Iron Duke

**Iron Duke** is a formally verified `C++23` Copy-on-Write (`CoW`) filesystem and multi-device `RAID` pool engine.
It targets [VictoriOS](https://github.com/JNUK-AI/VictoriOS) and Linux host tooling, with verification managed by [Vanguard](https://github.com/JNUK-AI/Vanguard).
Every header traces back to `SysML` v2 models, formal proofs, and automated sanitiser gates.
All storage pools, ciphers, boot readers, and `IPC` handlers stay outside `VictoriOS` `Ring-0`.

---

## At a Glance

| Dimension | What Iron Duke Provides |
| :--- | :--- |
| **Architecture** | `74` freestanding `C++23` headers (`0 B` host `STL`), acyclic `12`-module `DAG`, `0 B` `Ring-0` `TCB` growth |
| **Phases & Assurance** | Phases `001` through `012`, Stage R5.1 closure, and 2027 security, reliability, and performance audit |
| **Storage Engine** | Shadow-paged `4096 B` `B+tree`s (`1 MB` to `256 TB`), dual-zone `4`-slot checkpoint superblocks, reflinks |
| **Security & `RAID`** | `160 B` `ARX-256` superblock header (`3 x 32 B` `BLAKE3` roots), `ChaCha20-Poly1305` `AEAD`, `SWAR` `GF(256)` parity (`<= 16` drives) |
| **Boot & `AI` Primitives** | `65536 B` boot pad, read-only `UEFI` loader, `CAS` dedup, `4096 B` `GGUF` alignment, `Q15` vector index |
| **Stack & Mutation Gates** | `1664 B` max stream stack (`-O2`, `<= 4096 B`), `18/18` strict mutants killed, `21/21` escapes closed |
| **Formal Verification** | `99` `SysML` v2 reqs (`658` symbols), `75` `Z3` `SMT`, `12` `TLA+`, `13` `ESBMC`, `92.2%` line coverage, `0` test waivers |

*Acronyms introduced here: Copy-on-Write (`CoW`), Satisfiability Modulo Theories (`SMT`), Trusted Computing Base (`TCB`).*

---

## Architecture at a Glance

Iron Duke separates deployment targets, interfaces, `AI` workloads, filesystem logic, and storage primitives across five layers.

![Iron Duke Core Architecture](docs/assets/ironduke-architecture.svg)

All `74` headers inside `include/ironduke/` include only `<stddef.h>`, `<stdint.h>`, and sibling `ironduke/` headers.
`Vanguard` enforces the acyclic `12`-module `DAG` defined in [ironduke_architecture.sysml](models/sysml/ironduke_architecture.sysml).

| Module | Phase | Headers | Primary Responsibility |
| :--- | :---: | :---: | :--- |
| `include/ironduke/disk/` | `001` | `8` | `4096 B` geometry, checked arithmetic, sector transport, `4`-slot superblock ring |
| `include/ironduke/security/` | `002` | `7` | `BLAKE3` Merkle digests, `ChaCha20-Poly1305` `AEAD`, key zeroing, `GF(256)` parity |
| `include/ironduke/raid/` | `003` | `6` | `VDEV` pools (`<= 16` drives), split redundancy, `RAID-Z1`–`Z3`, live resilvering |
| `include/ironduke/cow/` | `004` | `6` | Shadow-paged `B+tree`s, refcounted extents, deferred frees, `4 MB` `ARC` cache |
| `include/ironduke/posix/` | `005` | `8` | `POSIX.1-2024` inodes, `B+tree` directories, staged stream I/O, portals, reflinks |
| `include/ironduke/boot/` | `006` | `5` | `128`-entry `GPT` locator, read-only `UEFI` adapter, Boot Environments, handoff wire |
| `include/ironduke/access/` | `007` | `6` | Keyed `BLAKE3` badges, `POSIX.1-2024` `DAC`, dual authority, locks, dual quotas |
| `include/ironduke/cas/` | `008` | `5` | Opt-in `CAS` deduplication, `4096 B` `GGUF` alignment, `4 MB` shared windows |
| `include/ironduke/workspace/` | `009` | `7` | Subvolumes, `O(1)` snapshots, Merkle diffs, agent branches, `send`/`receive` |
| `include/ironduke/meta/` | `010` | `6` | Hash-chained provenance ledger, typed `XATTR` codec, `Q15` vector index |
| `include/ironduke/ipc/` | `011` | `5` | `IronDukeOp` bindings, `8192 B` frames, `blk.elf` adapter, `SMP` lifecycle |
| `include/ironduke/cli/` | `012` | `5` | `irondukectl` routing, rootless `TAR` formatter, diagnostics, exit codes |

---

## What Iron Duke Can Do

For normative rules and wire clauses, see [docs/ironduke-standard.md](docs/ironduke-standard.md).

### 1. Store Crash-Atomic `CoW` Data and Subvolumes

- Manage `1 MB` to `256 TB` volumes with shadow-paged `4096 B` `B+tree`s and dual-zone `4`-slot checkpoint superblocks.
- Create `O(1)` read-only snapshots, writable clones, reflinks, and authenticated `send`/`receive` delta streams.
- Stage stream writes and inline promotions inside `StreamDataPool` so failures preserve prior observable state.

### 2. Protect Data with Cryptography and Self-Healing `RAID`

- Verify data end to end with `256`-bit `BLAKE3` Merkle roots and `ChaCha20-Poly1305` `AEAD` per-subvolume keys.
- Erase encrypted subvolumes immediately through volatile key zeroing.
- Span up to `16` drives across `Single`, `JBOD`, `RAID-0`, `RAID-1`, `RAID-10`, `RAID-Z1`, `RAID-Z2`, and `RAID-Z3`.

### 3. Boot Directly from `GPT` Root Partitions

- Reserve a `65536 B` boot pad ahead of primary metadata for `128`-entry `GPT` tables.
- Load and Merkle-verify `kernel.elf` and servers through a read-only `UEFI` adapter.
- Fall back across Boot Environments while handing `/` directly to `Ring-3` `ironduke.elf`.

### 4. Serve `AI` Artefacts and Isolated Agent Workspaces

- Deduplicate immutable `GGUF` tensors on `4096 B` boundaries inside `4 MB` (`4194304 B`) read-only shared windows.
- Run isolated agent branches with conflict-checked commits and hash-chained provenance ledgers.
- Query deterministic `Q15` vector similarity indexes with zero heap allocation.

### 5. Enforce Attenuated Access, `SMP` `IPC`, and Checked Arithmetic

- Intersect keyed `BLAKE3` capability badges with `POSIX.1-2024` `DAC` permissions, advisory locks, and dual quotas.
- Drive a `4`-worker `SMP` server over `8192 B` `IronDukeOp` frames under `LockRank::CommitExclusive` serialisation.
- Validate range, alignment, ceiling-division, and span arithmetic through `CheckedArithmetic.hpp` with exhaustive status translation.

---

## On-Disk Layout and Data Path

Volumes address `4096 B` logical blocks across four contiguous regions, with every mutation sealed before checkpoint flip.

![On-Disk Layout and Crash-Atomic CoW Flow](docs/assets/ironduke-storage-layout.svg)

- **Boot pad and `GPT` (blocks `0..15`):** Reserves `65536 B` ahead of primary metadata for `128`-entry `GPT` tables and read-only `UEFI` boot loading.
- **Primary superblocks (blocks `16..17`):** Stores checkpoint slots `0` and `1` with a `160 B` `ARX-256`-sealed header carrying `3 x 32 B` `BLAKE3` root digests.
- **Data, metadata, and parity pool (blocks `18..N-3`):** Holds depth-`<= 8` `CoW` `B+tree`s, `ChaCha20-Poly1305` `AEAD` extents, `GF(256)` `RAID-Z` stripes, and `4096 B`-aligned `GGUF` windows.
- **Mirror superblocks (blocks `N-2..N-1`):** Replicates checkpoint slots `2` and `3` at the trailing edge of the volume.

Every mutation stages fresh shadow blocks, encrypts and hashes the payload, writes `RAID-Z` parity, and flips the next slot.
Power loss before that final flip leaves the prior checkpoint root intact and readable.

---

## Verification and Assurance Highlights

Development runs under [Vanguard](https://github.com/JNUK-AI/Vanguard) with `SysML` v2 traceability, `Z3` `SMT` proofs, `TLA+`/`TLC` models, and `ESBMC` checks.
Stage R5.1 added `unsigned-integer-overflow` sanitisers, observer-readback fuzzing, static stack budgets (`4096 B` limit), and curated source mutation testing.

![Vanguard Verification and Assurance Highlights](docs/assets/ironduke-verification-stack.svg)

| Metric | Baseline (`fa654ba`) | Post-Audit (`2027-01-02`) | Gate Result |
| :--- | ---: | ---: | :--- |
| Max stream stack frame (`-O2`) | `20192 B` | `1664 B` (OCI) / `1648 B` (host) | **`<= 4096 B`** |
| Traced `SysML` v2 requirements | `85` | `99` (`12` parents, `87` leaves, `658` symbols) | **`100%` cited, `0` orphans** |
| `ABI` layout constants | `98` | `100` (`16` enums) | **`100%` refined** |
| Formal proof artefacts | `60` `SMT`, `11` `TLA+`, `12` `ESBMC` | `75` `SMT`, `12` `TLA+`, `13` `ESBMC` | **`100/100` passing** |
| Sanitiser and fuzzer targets | `12` `ASan`/`UBSan`, `14` fuzz | `16` `ASan`/`UBSan`/`unsigned`, `19` fuzz | **`35/35` passing** |
| Host coverage (`gcov`) | `93.1%` / `99.8%` / `80.0%` | `92.2%` / `99.4%` / `78.0%` | **`>= 90% / 95% / 70%`** |
| Strict source mutants killed | `0 / 8` | `18 / 18` (`8` stream + `10` audit) | **`100%` killed** |
| Escape records closed | `0` | `21 / 21` (`0` open) | **`escape-check` PASS** |
| Test matrix release gates | `11/11` categories | `78/78` gates (`11/11` categories) | **`0` active test waivers** |

Run the mandatory verification suite from the repository root:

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
python3 tools/vanguard/vanguard.py environment-check .
python3 tools/vanguard/vanguard.py escape-check .
python3 tools/vanguard/vanguard.py assurance-history . build
python3 tools/vanguard/vanguard.py assurance-debt .
python3 tools/vanguard/vanguard.py incident-policy . --check --vanguard-rel tools/vanguard
```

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

---

## Scope and Non-Goals

Iron Duke delivers a verified freestanding storage engine with bounded memory footprints for formal checking.

| Domain | Included in Reference Baseline | Out of Scope |
| :--- | :--- | :--- |
| **Geometry & Memory** | `1 MB`–`256 TB` wire formats, `<= 4 MB` `ARC`/windows, `0 B` heap | Unbounded dynamic memory allocation inside core headers |
| **Working Sets** | `128`-block pools, `64`-node namespaces, `256`-entry allocators, `BlockDevice` callbacks | Multi-gigabyte host-memory caches in `ESBMC` targets |
| **Security & `RAID`** | `BLAKE3`, `ChaCha20-Poly1305`, `GF(256)` `RAID-Z1`–`Z3`, live resilvering | Hardware `HSM` offload, distributed multi-node erasure |
| **Target Integration** | Host `CMake` suites, `irondukectl`, `IronDukeOp` bindings | `QEMU` + `OVMF` guest boot, `Ring-3` `ironduke.elf` static `PIE` link |
| **Assurance Roadmap** | Stages R5 and R5.1 correctness, stack, arithmetic, and mutation gates | Stage R6 persistent disk-image power-loss testing, Stage R7 endurance |

---

## Quick Start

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

`irondukectl` honours `NO_COLOR` and `--no-colour` (or `--no-color`) for monochrome output.
Supported subcommands cover `mkfs`, `subvol`, `snapshot`, `send`, `recv`, `scrub`, `workspace`, `provenance`, `vector`, `bootenv`, and `conformance`.

| Exit Code | Label | Meaning |
| :---: | :--- | :--- |
| `0` | `ok` | Command completed without errors |
| `1` | `usage-error` | Caller passed invalid flags, arguments, or syntax |
| `2` | `integrity-error` | Cryptographic digest, authentication tag, or chain check failed |
| `3` | `conflict-error` | Concurrent state conflict, lock refusal, or entry collision occurred |
| `4` | `storage-fault` | Capacity limit, disconnected device, or flush barrier failed |

---

## Documentation

- Requirements Registry & Phase Plan: [PLAN.md](PLAN.md)
- Normative Specification: [docs/ironduke-standard.md](docs/ironduke-standard.md)
- Agent Engineering Rules: [AGENTS.md](AGENTS.md)
- Acronym Allowlist: [docs/acronym-allowlist.json](docs/acronym-allowlist.json)
- Trusted Computing Base Manifest: [verification/TCB.md](verification/TCB.md)
- 2027 Security, Reliability & Performance Audit Report: [2027-01-02-security-reliability-performance-audit.md](docs/reports/commits/2027-01-02-security-reliability-performance-audit.md)
- Stage R5.1 Correctness Closure Report: [2026-12-26-stage-r5-1-correctness-closure.md](docs/reports/commits/2026-12-26-stage-r5-1-correctness-closure.md)
- Stage R5 Correctness & Overflow Report: [2026-12-26-stage-r5-correctness-and-overflow-gates.md](docs/reports/commits/2026-12-26-stage-r5-correctness-and-overflow-gates.md)
- Phase Reports: `docs/reports/commits/`

---

## Naming and Licence

**`HMS` *Iron Duke* (`1912`):** Iron Duke honours the lead ship of her dreadnought class.
She served as Admiral Sir John Jellicoe's flagship at the **Battle of Jutland (`1916`)**.
At Jutland, *Iron Duke* directed the Grand Fleet battle line through heavy fire while keeping command signals steady and accurate.
This filesystem applies that same resilience by guarding boot integrity, multi-disk pools, and `AI` artefacts against power loss, bit-rot, and tampering.

**Licence:** `Iron Duke` ships under the `MIT` licence. See [LICENSE](LICENSE) for full terms.
