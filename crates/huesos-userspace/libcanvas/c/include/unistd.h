#ifndef HUESOS_SCUDO_FREESTANDING_UNISTD_H_
#define HUESOS_SCUDO_FREESTANDING_UNISTD_H_
// Empty freestanding shim: Scudo Standalone includes <unistd.h> unconditionally
// in `common.h` for `sysconf` on POSIX platforms, unused when `SCUDO_PAGE_SIZE`
// is defined and `SCUDO_HUESOS` is active.
#endif
