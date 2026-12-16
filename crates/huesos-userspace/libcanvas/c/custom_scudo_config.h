#ifndef HUESOS_CUSTOM_SCUDO_CONFIG_H_
#define HUESOS_CUSTOM_SCUDO_CONFIG_H_

// Custom LLVM Scudo Standalone configuration tuned for HuesOS Ring-3
// processes operating inside a reserved 64 MiB virtual heap window
// (`[USER_HEAP_BASE, USER_HEAP_BASE + USER_HEAP_SIZE)` = `0x7000_0000..0x7400_0000`).
//
// `SizeClassAllocator32` is selected intentionally: the entire HuesOS user
// heap window sits below 4 GiB, and 256 KiB (`1 << 18`) primary regions are
// allocated lazily on demand instead of reserving multi-GiB primary ranges.

namespace scudo {

struct HuesosConfig {
  static const bool MaySupportMemoryTagging = false;
  // Single shared TSD guarded by `HybridMutex` (backed by HuesOS futex
  // syscalls). Requires zero pthread / TLS support and remains thread-safe
  // when user processes spawn threads.
  template <class A> using TSDRegistryT = TSDRegistrySharedT<A, 1U, 1U>;

  struct Primary {
    using SizeClassMap = DefaultSizeClassMap;
    static const uptr RegionSizeLog = 18U; // 256 KiB per size-class region.
    static const uptr GroupSizeLog = 18U;
    typedef uptr CompactPtrT;
    static const s32 MinReleaseToOsIntervalMs = 0;
    static const s32 MaxReleaseToOsIntervalMs = 1000;
  };
  template <typename Config> using PrimaryT = SizeClassAllocator32<Config>;

  struct Secondary {
    struct Cache {
      static const u32 EntriesArraySize = 32U;
      static const u32 QuarantineSize = 0U;
      static const u32 DefaultMaxEntriesCount = 16U;
      static const uptr DefaultMaxEntrySize = 1UL << 21;        // 2 MiB
      static const uptr DefaultMaxCacheResidentBytes = 4UL << 20; // 4 MiB
      static const s32 MinReleaseToOsIntervalMs = 0;
      static const s32 MaxReleaseToOsIntervalMs = 0;
    };
    template <typename Config> using CacheT = MapAllocatorCache<Config>;
  };

  template <typename Config> using SecondaryT = MapAllocator<Config>;
};

typedef HuesosConfig Config;
typedef HuesosConfig DefaultConfig;

} // namespace scudo

#endif // HUESOS_CUSTOM_SCUDO_CONFIG_H_
