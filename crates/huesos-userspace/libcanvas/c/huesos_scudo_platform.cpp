//===-- huesos_scudo_platform.cpp -------------------------------*- C++ -*-===//
//
// HuesOS Ring-3 platform backend and C ABI bridge for real upstream LLVM
// Scudo Standalone (`third_party/scudo/`).
//
// All OS operations delegate to thin `extern "C"` callbacks supplied by
// `libcanvas/src/heap.rs` (or a host test harness), keeping syscall numbers
// strictly in Rust and eliminating any libc / libstdc++ / TLS / pthread
// dependency.
//
//===----------------------------------------------------------------------===//

#include "platform.h"

#if SCUDO_HUESOS

#include "allocator_config.h"
#include "atomic_helpers.h"
#include "combined.h"
#include "common.h"
#include "mutex.h"
#include "report.h"
#include "string_utils.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern "C" {
// Rust-provided platform callbacks (implemented in `libcanvas/src/heap.rs`).
// `op`: 0 = COMMIT, 1 = DECOMMIT (matches `huesos_abi::heap_op`).
int32_t __huesos_scudo_heap_extend(uint64_t offset, uint64_t len, uint32_t op);
void __huesos_scudo_futex_wait(const volatile uint32_t *word, uint32_t expected);
void __huesos_scudo_futex_wake(const volatile uint32_t *word, uint32_t max_wake);
int32_t __huesos_scudo_random(void *buf, size_t len);
uint64_t __huesos_scudo_monotonic_ns(void);
void __huesos_scudo_log(const char *msg, size_t len);
void __huesos_scudo_abort(void) __attribute__((noreturn));
}

namespace {

constexpr uint32_t kHeapOpCommit = 0;
constexpr uint32_t kHeapOpDecommit = 1;
constexpr size_t kPageSize = 4096;
constexpr size_t kMaxFreeRanges = 2048;

struct FreeRange {
  uint64_t start; // Offset from g_heap_base, page-aligned.
  uint64_t end;   // Exclusive offset from g_heap_base, page-aligned.
};

uint64_t g_heap_base = 0;
uint64_t g_heap_size = 0;
uint8_t g_initialized = 0;

scudo::HybridMutex g_va_mutex;
FreeRange g_free_ranges[kMaxFreeRanges];
size_t g_free_count = 0;

// Guarded by atomic ops so `hues_scudo_stats()` is always safe without
// re-entering allocator locks.
scudo::atomic_u64 g_stat_allocs = {};
scudo::atomic_u64 g_stat_deallocs = {};
scudo::atomic_u64 g_stat_oom = {};
scudo::atomic_u64 g_stat_corrupt = {};
scudo::atomic_u64 g_stat_live_bytes = {};

// Storage for `scudo::Allocator<scudo::Config>` constructed via placement new
// inside `hues_scudo_init()` so we have zero dependency on global C++
// `.init_array` ordering or `operator new` / `__cxa_atexit`.
using HuesosAllocator = scudo::Allocator<scudo::Config>;
alignas(HuesosAllocator) uint8_t g_allocator_storage[sizeof(HuesosAllocator)];
HuesosAllocator *g_allocator = nullptr;

inline uint64_t alignUp(uint64_t v, uint64_t a) {
  return (v + (a - 1)) & ~(a - 1);
}

inline uint64_t alignDown(uint64_t v, uint64_t a) { return v & ~(a - 1); }

bool vaAllocLocked(uint64_t size, uint64_t align, uint64_t *out_offset) {
  if (size == 0 || (size & (kPageSize - 1)) != 0)
    return false;
  if (align < kPageSize)
    align = kPageSize;
  if ((align & (align - 1)) != 0)
    return false;

  // Best-fit over sorted coalesced free intervals minimizes fragmentation
  // inside the fixed 64 MiB virtual heap window while preserving large
  // contiguous spans for 4 MP RGBA (16 MiB) and 8 MiB HTTP buffers.
  size_t best_idx = kMaxFreeRanges;
  uint64_t best_waste = UINT64_MAX;
  uint64_t best_aligned = 0;
  for (size_t i = 0; i < g_free_count; ++i) {
    const uint64_t start = g_free_ranges[i].start;
    const uint64_t end = g_free_ranges[i].end;
    const uint64_t aligned = alignUp(start, align);
    if (aligned < start || aligned > end || (end - aligned) < size)
      continue;
    const uint64_t waste = (end - start) - size;
    if (waste < best_waste) {
      best_waste = waste;
      best_idx = i;
      best_aligned = aligned;
      if (waste == 0)
        break;
    }
  }
  if (best_idx == kMaxFreeRanges)
    return false;

  const uint64_t r_start = g_free_ranges[best_idx].start;
  const uint64_t r_end = g_free_ranges[best_idx].end;
  const uint64_t alloc_end = best_aligned + size;
  const bool has_left = best_aligned > r_start;
  const bool has_right = alloc_end < r_end;

  if (has_left && has_right) {
    if (g_free_count >= kMaxFreeRanges)
      return false;
    for (size_t j = g_free_count; j > best_idx + 1; --j)
      g_free_ranges[j] = g_free_ranges[j - 1];
    g_free_ranges[best_idx] = {r_start, best_aligned};
    g_free_ranges[best_idx + 1] = {alloc_end, r_end};
    ++g_free_count;
  } else if (has_left) {
    g_free_ranges[best_idx] = {r_start, best_aligned};
  } else if (has_right) {
    g_free_ranges[best_idx] = {alloc_end, r_end};
  } else {
    for (size_t j = best_idx; j + 1 < g_free_count; ++j)
      g_free_ranges[j] = g_free_ranges[j + 1];
    --g_free_count;
  }

  *out_offset = best_aligned;
  return true;
}

void vaFreeLocked(uint64_t off, uint64_t size) {
  if (size == 0 || off >= g_heap_size || size > (g_heap_size - off))
    return;
  const uint64_t f_start = off;
  const uint64_t f_end = off + size;

  // Find insertion position keeping `g_free_ranges` sorted by `start`.
  size_t pos = 0;
  while (pos < g_free_count && g_free_ranges[pos].start < f_start)
    ++pos;

  // Coalesce with left and/or right neighbors.
  const bool merge_left =
      pos > 0 && g_free_ranges[pos - 1].end >= f_start;
  const bool merge_right =
      pos < g_free_count && g_free_ranges[pos].start <= f_end;

  if (merge_left && merge_right) {
    if (f_end > g_free_ranges[pos - 1].end)
      g_free_ranges[pos - 1].end = f_end;
    if (g_free_ranges[pos].end > g_free_ranges[pos - 1].end)
      g_free_ranges[pos - 1].end = g_free_ranges[pos].end;
    for (size_t j = pos; j + 1 < g_free_count; ++j)
      g_free_ranges[j] = g_free_ranges[j + 1];
    --g_free_count;
  } else if (merge_left) {
    if (f_end > g_free_ranges[pos - 1].end)
      g_free_ranges[pos - 1].end = f_end;
  } else if (merge_right) {
    if (f_start < g_free_ranges[pos].start)
      g_free_ranges[pos].start = f_start;
    if (f_end > g_free_ranges[pos].end)
      g_free_ranges[pos].end = f_end;
  } else {
    if (g_free_count >= kMaxFreeRanges)
      return;
    for (size_t j = g_free_count; j > pos; --j)
      g_free_ranges[j] = g_free_ranges[j - 1];
    g_free_ranges[pos] = {f_start, f_end};
    ++g_free_count;
  }
}

} // namespace

// Placement new without `<new>`.
inline void *operator new(size_t, void *p) noexcept { return p; }

namespace scudo {

uptr getPageSize() { return kPageSize; }

void NORETURN die() { __huesos_scudo_abort(); }

void *map(void *Addr, uptr Size, const char *UNUSED Name, uptr Flags,
          UNUSED MapPlatformData *Data) {
  if (!g_initialized || Size == 0)
    return nullptr;
  const uint64_t rounded = alignUp(static_cast<uint64_t>(Size), kPageSize);
  if (rounded == 0 || rounded > g_heap_size)
    return nullptr;

  const bool no_access = (Flags & MAP_NOACCESS) != 0;

  if (Addr != nullptr) {
    // Remap inside an already-reserved region (`MemMapDefault::remapImpl`).
    const uint64_t a = reinterpret_cast<uint64_t>(Addr);
    if (a < g_heap_base)
      return nullptr;
    const uint64_t off = a - g_heap_base;
    if (off >= g_heap_size || rounded > (g_heap_size - off))
      return nullptr;
    if ((off & (kPageSize - 1)) != 0)
      return nullptr;
    if (!no_access) {
      if (__huesos_scudo_heap_extend(off, rounded, kHeapOpCommit) != 0)
        return nullptr;
    }
    return Addr;
  }

  uint64_t off = 0;
  {
    ScopedLock L(g_va_mutex);
    if (!vaAllocLocked(rounded, kPageSize, &off)) {
      if (!(Flags & MAP_ALLOWNOMEM))
        reportRawError("Scudo ERROR: virtual heap exhausted\n");
      return nullptr;
    }
  }

  if (!no_access) {
    if (__huesos_scudo_heap_extend(off, rounded, kHeapOpCommit) != 0) {
      ScopedLock L(g_va_mutex);
      vaFreeLocked(off, rounded);
      if (!(Flags & MAP_ALLOWNOMEM))
        reportRawError("Scudo ERROR: heap commit failed\n");
      return nullptr;
    }
  }

  return reinterpret_cast<void *>(g_heap_base + off);
}

void unmap(void *Addr, uptr Size, UNUSED uptr Flags,
           UNUSED MapPlatformData *Data) {
  if (!g_initialized || Addr == nullptr || Size == 0)
    return;
  const uint64_t a = reinterpret_cast<uint64_t>(Addr);
  if (a < g_heap_base)
    return;
  const uint64_t off = a - g_heap_base;
  const uint64_t rounded = alignUp(static_cast<uint64_t>(Size), kPageSize);
  if (off >= g_heap_size || rounded == 0 || rounded > (g_heap_size - off))
    return;
  if ((off & (kPageSize - 1)) != 0)
    return;

  // Return physical frames to the kernel before making the VA span reusable
  // so subsequent allocations observe fresh zeroed pages.
  (void)__huesos_scudo_heap_extend(off, rounded, kHeapOpDecommit);

  ScopedLock L(g_va_mutex);
  vaFreeLocked(off, rounded);
}

void setMemoryPermission(UNUSED uptr Addr, UNUSED uptr Size, UNUSED uptr Flags,
                         UNUSED MapPlatformData *Data) {}

void releasePagesToOS(uptr BaseAddress, uptr Offset, uptr Size,
                      UNUSED MapPlatformData *Data) {
  // HuesOS has no demand paging: `kHeapOpDecommit` unmaps virtual pages rather
  // than lazily refilling them with zeroed frames on access. Per
  // `mem_map_base.h`, `releasePagesToOS` / `releaseAndZeroPagesToOS` must keep
  // virtual mappings present and zero-filled (`Primary32` free-list reuse and
  // `Secondary::Cache` `CachedBlock::Zeroed` both assume this). Physical frame
  // reclamation still occurs in `unmap()`, whose callers re-commit via `map()`.
  if (!g_initialized || Size == 0)
    return;
  const uint64_t raw_start =
      static_cast<uint64_t>(BaseAddress) + static_cast<uint64_t>(Offset);
  const uint64_t raw_end = raw_start + static_cast<uint64_t>(Size);
  if (raw_end < raw_start)
    return;
  const uint64_t start = alignUp(raw_start, kPageSize);
  const uint64_t end = alignDown(raw_end, kPageSize);
  if (end <= start)
    return;
  if (start < g_heap_base || end > (g_heap_base + g_heap_size))
    return;
  memset(reinterpret_cast<void *>(start), 0, static_cast<size_t>(end - start));
}

const char *getEnv(const char *UNUSED Name) { return nullptr; }

// Real futex-backed 3-state mutex (0 = unlocked, 1 = locked, 2 = contended).
bool HybridMutex::tryLock() {
  return atomic_compare_exchange_strong(&M, 0U, 1U, memory_order_acquire) == 0U;
}

void HybridMutex::lockSlow() {
  while (atomic_exchange(&M, 2U, memory_order_acquire) != 0U) {
    __huesos_scudo_futex_wait(
        reinterpret_cast<const volatile uint32_t *>(&M.ValDoNotUse), 2U);
  }
}

void HybridMutex::unlock() {
  if (atomic_exchange(&M, 0U, memory_order_release) == 2U) {
    __huesos_scudo_futex_wake(
        reinterpret_cast<const volatile uint32_t *>(&M.ValDoNotUse), 1U);
  }
}

void HybridMutex::assertHeldImpl() {}

u64 getMonotonicTime() { return __huesos_scudo_monotonic_ns(); }

u64 getMonotonicTimeFast() { return __huesos_scudo_monotonic_ns(); }

u32 getNumberOfCPUs() { return 1U; }

u32 getThreadID() { return 0U; }

bool getRandom(void *Buffer, uptr Length, UNUSED bool Blocking) {
  if (Buffer == nullptr || Length == 0)
    return false;
  return __huesos_scudo_random(Buffer, static_cast<size_t>(Length)) == 0;
}

void outputRaw(const char *Buffer) {
  if (Buffer == nullptr)
    return;
  size_t len = 0;
  while (Buffer[len] != '\0')
    ++len;
  if (len > 0)
    __huesos_scudo_log(Buffer, len);
}

void setAbortMessage(const char *Message) {
  if (Message != nullptr) {
    outputRaw(Message);
    outputRaw("\n");
  }
}

} // namespace scudo

extern "C" {

struct HuesosScudoStats {
  uint64_t allocations;
  uint64_t deallocations;
  uint64_t oom_failures;
  uint64_t corruption_failures;
  uint64_t live_bytes;
};

int32_t hues_scudo_init(uint64_t base, uint64_t size) {
  if (g_initialized)
    return 0;
  // `SizeClassAllocator32` requires all managed addresses to stay below 4 GiB.
  if (base == 0 || size == 0 || (base & (kPageSize - 1)) != 0 ||
      (size & (kPageSize - 1)) != 0 || base + size < base ||
      base + size > 0x100000000ULL) {
    return -1;
  }

  g_heap_base = base;
  g_heap_size = size;
  g_free_ranges[0] = {0, size};
  g_free_count = 1;
  g_initialized = 1;

  g_allocator = new (&g_allocator_storage) HuesosAllocator();
  g_allocator->init();
  return 0;
}

uint8_t hues_scudo_is_initialized(void) { return g_initialized; }

void *hues_scudo_alloc(size_t size, size_t align) {
  if (!g_initialized || g_allocator == nullptr)
    return nullptr;
  if (align == 0)
    align = 1;
  void *ptr = g_allocator->allocate(size, scudo::Chunk::Origin::Malloc, align);
  if (ptr == nullptr) {
    scudo::atomic_fetch_add(&g_stat_oom, 1ULL, scudo::memory_order_relaxed);
    return nullptr;
  }
  const size_t usable = g_allocator->getUsableSize(ptr);
  scudo::atomic_fetch_add(&g_stat_allocs, 1ULL, scudo::memory_order_relaxed);
  scudo::atomic_fetch_add(&g_stat_live_bytes, static_cast<uint64_t>(usable),
                          scudo::memory_order_relaxed);
  return ptr;
}

void hues_scudo_dealloc(void *ptr) {
  if (!g_initialized || g_allocator == nullptr || ptr == nullptr)
    return;
  const size_t usable = g_allocator->getUsableSize(ptr);
  g_allocator->deallocate(ptr, scudo::Chunk::Origin::Malloc);
  scudo::atomic_fetch_add(&g_stat_deallocs, 1ULL, scudo::memory_order_relaxed);
  uint64_t cur =
      scudo::atomic_load(&g_stat_live_bytes, scudo::memory_order_relaxed);
  while (true) {
    const uint64_t next = (cur >= usable) ? (cur - usable) : 0;
    if (scudo::atomic_compare_exchange_strong(&g_stat_live_bytes, cur, next,
                                              scudo::memory_order_relaxed) ==
        cur) {
      break;
    }
    cur = scudo::atomic_load(&g_stat_live_bytes, scudo::memory_order_relaxed);
  }
}

size_t hues_scudo_usable_size(void *ptr) {
  if (!g_initialized || g_allocator == nullptr || ptr == nullptr)
    return 0;
  return static_cast<size_t>(g_allocator->getUsableSize(ptr));
}

void hues_scudo_stats(HuesosScudoStats *out) {
  if (out == nullptr)
    return;
  out->allocations =
      scudo::atomic_load(&g_stat_allocs, scudo::memory_order_relaxed);
  out->deallocations =
      scudo::atomic_load(&g_stat_deallocs, scudo::memory_order_relaxed);
  out->oom_failures =
      scudo::atomic_load(&g_stat_oom, scudo::memory_order_relaxed);
  out->corruption_failures =
      scudo::atomic_load(&g_stat_corrupt, scudo::memory_order_relaxed);
  out->live_bytes =
      scudo::atomic_load(&g_stat_live_bytes, scudo::memory_order_relaxed);
}

// Strong empty definition so shared builds (`libcanvas.so`) do not emit an
// unresolved weak `R_X86_64_GLOB_DAT` relocation for `__scudo_default_options`,
// which `ld-huesos` rejects with "unresolved dynamic symbol".
const char *__scudo_default_options(void) { return ""; }

} // extern "C"

// Stub for non-SSE4.2 builds when compiling `crc32_hw.cpp` is omitted.
// `checksum.cpp` checks CPUID SSE4.2 before calling this, and our build uses
// the portable BSD checksum (`Checksum::BSD`) unless SSE4.2 is enabled.
#if !defined(HUESOS_SCUDO_ENABLE_HW_CRC32)
namespace scudo {
u32 computeHardwareCRC32(u32 Crc, uptr Data) {
  return computeBSDChecksum(Crc, Data);
}
} // namespace scudo
#endif

#endif // SCUDO_HUESOS
