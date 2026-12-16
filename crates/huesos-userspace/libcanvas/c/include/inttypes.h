#ifndef HUESOS_SCUDO_FREESTANDING_INTTYPES_H_
#define HUESOS_SCUDO_FREESTANDING_INTTYPES_H_

#include <stdint.h>

#ifndef PRId64
#define PRId64 "lld"
#endif
#ifndef PRIu64
#define PRIu64 "llu"
#endif
#ifndef PRIx64
#define PRIx64 "llx"
#endif
#ifndef PRIX64
#define PRIX64 "llX"
#endif
#ifndef PRId32
#define PRId32 "d"
#endif
#ifndef PRIu32
#define PRIu32 "u"
#endif
#ifndef PRIx32
#define PRIx32 "x"
#endif
#ifndef PRIX32
#define PRIX32 "X"
#endif

#endif // HUESOS_SCUDO_FREESTANDING_INTTYPES_H_
