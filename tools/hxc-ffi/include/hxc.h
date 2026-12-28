/*
 * hxc.h — C99 ABI for Hues Compression (HxC) v1.
 *
 * Zero-heap, thread-safe, cross-platform (Linux .so/.a, Windows .dll/.lib).
 * All functions fail closed on NULL pointers, bad lengths, bad magic,
 * dictionary mismatches, or CRC32C corruption.
 */
#ifndef HUESOS_HXC_H
#define HUESOS_HXC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#  if defined(HXC_BUILD_DLL)
#    define HXC_API __declspec(dllexport)
#  elif defined(HXC_STATIC)
#    define HXC_API
#  else
#    define HXC_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) && __GNUC__ >= 4
#  define HXC_API __attribute__((visibility("default")))
#else
#  define HXC_API
#endif

/* Status codes returned by hxc_* functions. */
#define HXC_OK                  0
#define HXC_ERR_INCOMPRESSIBLE -1
#define HXC_ERR_INVALID_ARG    -2
#define HXC_ERR_BUFFER_SMALL   -3
#define HXC_ERR_BAD_MAGIC      -4
#define HXC_ERR_BAD_CHECKSUM   -5
#define HXC_ERR_DICT_MISMATCH  -6
#define HXC_ERR_CORRUPT        -7

/* Format version of the HxC wire framing. */
HXC_API uint32_t hxc_version(void);

/* Maximum uncompressed block size supported by this build (bytes). */
HXC_API size_t hxc_max_block_bytes(void);

/* Minimum caller-provided scratch buffer size for compression. */
HXC_API size_t hxc_required_work_compress(size_t input_len);

/* Minimum caller-provided scratch buffer size for decompression. */
HXC_API size_t hxc_required_work_decompress(size_t raw_len);

/* Compute Castagnoli CRC32C over `data[0..len]`. Returns 0 if `data == NULL`. */
HXC_API uint32_t hxc_crc32c(const uint8_t *data, size_t len);

/*
 * Compress one block into an HxC v1 frame with zero heap allocation.
 * On HXC_OK, `*out_written` receives the exact compressed frame byte count
 * (guaranteed strictly smaller than `input_len`).
 */
HXC_API int32_t hxc_compress_block(
    const uint8_t *input,
    size_t input_len,
    uint16_t dict_id,
    const uint8_t *dict_bytes,
    size_t dict_len,
    uint8_t *work,
    size_t work_len,
    uint8_t *out,
    size_t out_len,
    size_t *out_written
);

/*
 * Decompress and verify one HxC v1 frame with zero heap allocation.
 * Verifies magic, version, bounds, dict_id, CRC32C, and decoded length.
 */
HXC_API int32_t hxc_decompress_block(
    const uint8_t *frame,
    size_t frame_len,
    uint16_t dict_id,
    const uint8_t *dict_bytes,
    size_t dict_len,
    uint8_t *work,
    size_t work_len,
    uint8_t *out,
    size_t out_len,
    size_t *out_written
);

/* Byte size required for a checksummed SEK1 seek table covering `block_count` blocks. */
HXC_API size_t hxc_seek_table_bytes(size_t block_count);

/* Encode per-block stored byte sizes into a checksummed SEK1 seek table. */
HXC_API int32_t hxc_encode_seek_table(
    const uint32_t *block_sizes,
    size_t block_count,
    uint32_t uncompressed_block_bytes,
    uint8_t *out,
    size_t out_len,
    size_t *out_written
);

/* Look up `(byte_offset, stored_bytes)` for `block_index` in O(1). */
HXC_API int32_t hxc_seek_block_range(
    const uint8_t *table,
    size_t table_len,
    size_t block_index,
    uint64_t *out_offset,
    uint32_t *out_stored_bytes
);

/* Verify a SEK1 seek table once (magic, bounds, CRC32C) and return its block count. */
HXC_API int32_t hxc_seek_table_verify(
    const uint8_t *table,
    size_t table_len,
    size_t *out_block_count
);

/* O(1) lookup on a table already verified by `hxc_seek_table_verify` (no re-hash). */
HXC_API int32_t hxc_seek_block_range_verified(
    const uint8_t *table,
    size_t table_len,
    size_t block_index,
    uint64_t *out_offset,
    uint32_t *out_stored_bytes
);

#ifdef __cplusplus
}
#endif

#endif /* HUESOS_HXC_H */
