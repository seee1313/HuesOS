#ifndef HUESOS_SCUDO_FREESTANDING_STRING_H_
#define HUESOS_SCUDO_FREESTANDING_STRING_H_

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Provided by Rust's `compiler-builtins-mem` (in HuesOS) or libc (host test).
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);

// Provided by `huesos_scudo_platform.cpp` with internal names via inline shims
// so we never clash with dynamic-app libc symbols.
static inline size_t hues_scudo_strlen(const char *s) {
  size_t n = 0;
  while (s[n] != '\0')
    ++n;
  return n;
}
static inline size_t hues_scudo_strnlen(const char *s, size_t max_len) {
  size_t n = 0;
  while (n < max_len && s[n] != '\0')
    ++n;
  return n;
}
static inline int hues_scudo_strcmp(const char *a, const char *b) {
  while (*a != '\0' && *a == *b) {
    ++a;
    ++b;
  }
  return (int)(unsigned char)*a - (int)(unsigned char)*b;
}
static inline int hues_scudo_strncmp(const char *a, const char *b, size_t n) {
  size_t i = 0;
  while (i < n && a[i] != '\0' && a[i] == b[i])
    ++i;
  if (i == n)
    return 0;
  return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
}
static inline const char *hues_scudo_strchr(const char *s, int c) {
  const char ch = (char)c;
  for (; *s != '\0'; ++s) {
    if (*s == ch)
      return s;
  }
  return (ch == '\0') ? s : NULL;
}
static inline char *hues_scudo_strncpy(char *dst, const char *src, size_t n) {
  size_t i = 0;
  for (; i < n && src[i] != '\0'; ++i)
    dst[i] = src[i];
  for (; i < n; ++i)
    dst[i] = '\0';
  return dst;
}

#define strlen hues_scudo_strlen
#define strnlen hues_scudo_strnlen
#define strcmp hues_scudo_strcmp
#define strncmp hues_scudo_strncmp
#define strchr hues_scudo_strchr
#define strncpy hues_scudo_strncpy

#ifdef __cplusplus
}
#endif

#endif // HUESOS_SCUDO_FREESTANDING_STRING_H_
