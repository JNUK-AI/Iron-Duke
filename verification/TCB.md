# Trusted Computing Base (`TCB`) Assumptions

This document records the minimal trusted computing base assumptions for **Iron Duke**.

## Summary

`Iron Duke` adds `0 B` to the `VictoriOS` `Ring-0` kernel `TCB`. All geometry validators, superblock codecs, cryptographic primitives, `RAID` routers, and server dispatchers run outside `Ring-0`.

## Platform Assumptions

- `VictoriOS` preserves `512 B` logical sector framing and the `15`-sector (`7680 B`) `blk.elf` `IPC` payload ceiling.
- `VictoriOS` preserves `kMaxSharedRegionPages = 1024` (`4194304 B`) and the `16`-slot `BootInfo::modules[]` table without kernel edits.
- Block devices honour explicit `flush()` cache barriers before returning success.
- Userspace callers cannot forge `VictoriOS` kernel-stamped `IPC` metadata (`badge`, `senderTid`, `senderTgid`).
- `C++23` host compiler toolchains (`clang++`, `g++`), `Z3`, `TLC`, and `ESBMC` form the offline verification toolchain pinned in `verification/toolchain.lock`.
