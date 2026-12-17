#ifndef HUESOS_CUSTOM_SCUDO_CONFIG_H_
#define HUESOS_CUSTOM_SCUDO_CONFIG_H_

// Custom LLVM Scudo Standalone configuration tuned for HuesOS Ring-3
// processes operating inside a reserved 64 MiB virtual heap window
// (`[USER_HEAP_BASE, USER_HEAP_BASE + USER_HEAP_SIZE)` = `0x7000_0000..0x7400_0000`)
// on 512 MiB systems running ~25 concurrent services.
//
// `SizeClassAllocator32` is selected intentionally: the entire HuesOS user
// heap window sits below 4 GiB. `TrustySizeClassMap` (32 B..32 KiB) with
// 32 KiB (`1 << 15`) primary regions keeps per-process baseline overhead
// under ~1 MiB (vs. ~15-19 MiB with `DefaultSizeClassMap` + 256 KiB regions
// + a 4 MiB secondary cache), while `MapAllocatorNoCache` returns freed
// >32 KiB allocations immediately to the kernel PMM via `unmap()`.

namespace scudo {

struct HuesosConfig {
  static const bool MaySupportMemoryTagging = false;
  // Single shared TSD guarded by `HybridMutex` (backed by HuesOS futex
  // syscalls). Requires zero pthread / TLS support and remains thread-safe
  // when user processes spawn threads.
  template <class A> using TSDRegistryT = TSDRegistrySharedT<A, 1U, 1U>;

  struct Primary {
    using SizeClassMap = TrustySizeClassMap;
    static const uptr RegionSizeLog = 15U; // 32 KiB per size-class region.
    static const uptr GroupSizeLog = 15U;
    typedef uptr CompactPtrT;
    static const s32 MinReleaseToOsIntervalMs = 0;
    static const s32 MaxReleaseToOsIntervalMs = 1000;
  };
  template <typename Config> using PrimaryT = SizeClassAllocator32<Config>;

  struct Secondary {
    template <typename Config> using CacheT = MapAllocatorNoCache<Config>;
  };

  template <typename Config> using SecondaryT = MapAllocator<Config>;
};

typedef HuesosConfig Config;
typedef HuesosConfig DefaultConfig;

} // namespace scudo

#endif // HUESOS_CUSTOM_SCUDO_CONFIG_H_
