#ifndef HUESOS_SCUDO_FREESTANDING_STDLIB_H_
#define HUESOS_SCUDO_FREESTANDING_STDLIB_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline long hues_scudo_strtol(const char *s, char **endptr, int base) {
  while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')
    ++s;
  int neg = 0;
  if (*s == '-') {
    neg = 1;
    ++s;
  } else if (*s == '+') {
    ++s;
  }
  if (base == 0) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
      base = 16;
      s += 2;
    } else if (s[0] == '0') {
      base = 8;
      ++s;
    } else {
      base = 10;
    }
  } else if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    s += 2;
  }
  unsigned long acc = 0;
  while (*s != '\0') {
    int d = -1;
    if (*s >= '0' && *s <= '9')
      d = *s - '0';
    else if (*s >= 'a' && *s <= 'f')
      d = 10 + (*s - 'a');
    else if (*s >= 'A' && *s <= 'F')
      d = 10 + (*s - 'A');
    if (d < 0 || d >= base)
      break;
    acc = acc * (unsigned long)base + (unsigned long)d;
    ++s;
  }
  if (endptr != NULL)
    *endptr = (char *)s;
  return neg ? -(long)acc : (long)acc;
}

static inline unsigned long hues_scudo_strtoul(const char *s, char **endptr,
                                               int base) {
  return (unsigned long)hues_scudo_strtol(s, endptr, base);
}

#define strtol hues_scudo_strtol
#define strtoul hues_scudo_strtoul

void __huesos_scudo_abort(void) __attribute__((noreturn));
static inline void hues_scudo_abort(void) { __huesos_scudo_abort(); }
#define abort hues_scudo_abort

#ifdef __cplusplus
}
#endif

#endif // HUESOS_SCUDO_FREESTANDING_STDLIB_H_
