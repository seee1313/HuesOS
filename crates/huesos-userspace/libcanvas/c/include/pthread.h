#ifndef HUESOS_SCUDO_FREESTANDING_PTHREAD_H_
#define HUESOS_SCUDO_FREESTANDING_PTHREAD_H_

#include <stdint.h>

typedef uint32_t pthread_once_t;
typedef uint32_t pthread_key_t;
#define PTHREAD_ONCE_INIT 0U
#define PTHREAD_DESTRUCTOR_ITERATIONS 4

// Unused in `HuesosConfig` (which uses `TSDRegistrySharedT`); present solely
// so `allocator_config.h`'s unconditional `#include "tsd_exclusive.h"` parses
// cleanly under `-nostdinc`.
static inline int pthread_key_create(pthread_key_t *key,
                                     void (*dtor)(void *)) {
  (void)key;
  (void)dtor;
  return -1;
}
static inline int pthread_key_delete(pthread_key_t key) {
  (void)key;
  return -1;
}
static inline void *pthread_getspecific(pthread_key_t key) {
  (void)key;
  return 0;
}
static inline int pthread_setspecific(pthread_key_t key, const void *value) {
  (void)key;
  (void)value;
  return -1;
}

static inline int hues_scudo_pthread_once(pthread_once_t *once_control,
                                          void (*init_routine)(void)) {
  if (__atomic_load_n(once_control, __ATOMIC_ACQUIRE) == 2U)
    return 0;
  uint32_t expected = 0U;
  if (__atomic_compare_exchange_n(once_control, &expected, 1U, 0,
                                  __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
    init_routine();
    __atomic_store_n(once_control, 2U, __ATOMIC_RELEASE);
    return 0;
  }
  while (__atomic_load_n(once_control, __ATOMIC_ACQUIRE) != 2U) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause");
#endif
  }
  return 0;
}
#define pthread_once hues_scudo_pthread_once

#endif // HUESOS_SCUDO_FREESTANDING_PTHREAD_H_
