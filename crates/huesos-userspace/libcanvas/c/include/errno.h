#ifndef HUESOS_SCUDO_FREESTANDING_ERRNO_H_
#define HUESOS_SCUDO_FREESTANDING_ERRNO_H_

#ifndef ENOMEM
#define ENOMEM 12
#endif
#ifndef EINVAL
#define EINVAL 22
#endif

// Used only during `flags_parser.cpp` integer parsing in single-threaded init.
static inline int *hues_scudo_errno_ptr(void) {
  static int g_hues_scudo_errno = 0;
  return &g_hues_scudo_errno;
}
#define errno (*hues_scudo_errno_ptr())

#endif // HUESOS_SCUDO_FREESTANDING_ERRNO_H_
