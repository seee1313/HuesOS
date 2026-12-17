#ifndef HUESOS_SCUDO_PLATFORM_TLS_SLOT_H_
#define HUESOS_SCUDO_PLATFORM_TLS_SLOT_H_

#include <stdint.h>

// Single shared TSD slot for `TSDRegistrySharedT<A, 1U, 1U>`.
// Avoiding `thread_local` eliminates any ELF TLS / `__tls_get_addr` runtime
// requirement in both static Ring-3 services and `libcanvas.so`, while
// `HybridMutex` (futex-backed) serializes concurrent callers safely.
namespace scudo {
inline uintptr_t *getPlatformAllocatorTlsSlot() {
  static uintptr_t g_shared_tsd_slot = 0;
  return &g_shared_tsd_slot;
}
} // namespace scudo

#endif // HUESOS_SCUDO_PLATFORM_TLS_SLOT_H_
