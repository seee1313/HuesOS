# Local HuesOS patches to LLVM Scudo Standalone

Upstream: `https://github.com/llvm/llvm-project`
Commit: `f2a8f6d8a6de23c5cbab8d50b710ebcf63acfaa8`
Subdir: `compiler-rt/lib/scudo/standalone`
License: `Apache-2.0 WITH LLVM-exception`

Minimal platform-enablement additions (all guarded by `SCUDO_HUESOS`):

1. `platform.h`: define `SCUDO_HUESOS` when `__HUESOS__` or `SCUDO_HUESOS_BUILD` is defined, disable `SCUDO_LINUX` when `SCUDO_HUESOS` is enabled (so host Linux compilers don't pull Linux futex/pthread paths), and bound `SCUDO_MMAP_RANGE_SIZE` to `1ULL << 32` (matching the `< 4 GiB` HuesOS Ring-3 heap window so `FlatByteMap` stays 16 KiB instead of 512 MiB).
2. `mem_map.h`: route `ReservedMemoryT`/`MemMapT` to `ReservedMemoryDefault`/`MemMapDefault` under `SCUDO_HUESOS`.
3. `mutex.h`: include `atomic_u32 M = {};` in `HybridMutex` under `SCUDO_HUESOS` so `HybridMutex` can back onto HuesOS futex wait/wake syscalls.
4. `common.h`: declare empty `struct MapPlatformData {};` under `SCUDO_HUESOS`.
