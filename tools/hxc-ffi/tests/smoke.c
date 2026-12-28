#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "hxc.h"

int main(void) {
    assert(hxc_version() == 1);
    assert(hxc_max_block_bytes() == 65536);

    static const uint8_t known[] = "123456789";
    assert(hxc_crc32c(known, 9) == 0xe3069283u);

    uint8_t src[4096];
    for (size_t i = 0; i < 4096 / 8; ++i) {
        uint64_t v = 100000ull + (uint64_t)i * 32ull;
        memcpy(src + i * 8, &v, 8);
    }
    uint8_t work[4096 * 3];
    uint8_t frame[4096];
    size_t written = 0;

    int32_t rc = hxc_compress_block(
        src, sizeof(src), 0, NULL, 0,
        work, sizeof(work), frame, sizeof(frame), &written
    );
    assert(rc == HXC_OK);
    assert(written > 0 && written < 256);

    uint8_t out[4096];
    size_t decoded = 0;
    rc = hxc_decompress_block(
        frame, written, 0, NULL, 0,
        work, hxc_required_work_decompress(sizeof(src)),
        out, sizeof(out), &decoded
    );
    assert(rc == HXC_OK);
    assert(decoded == sizeof(src));
    assert(memcmp(out, src, sizeof(src)) == 0);

    frame[written - 1] ^= 0x01;
    rc = hxc_decompress_block(
        frame, written, 0, NULL, 0,
        work, hxc_required_work_decompress(sizeof(src)),
        out, sizeof(out), &decoded
    );
    assert(rc == HXC_ERR_BAD_CHECKSUM);

    /* SEK1 seek table roundtrip */
    const uint32_t sizes[3] = { 18u, 88u, 4096u };
    uint8_t tbl[512];
    size_t tbl_written = 0;
    assert(hxc_seek_table_bytes(3) <= sizeof(tbl));
    rc = hxc_encode_seek_table(sizes, 3, 4096u, tbl, sizeof(tbl), &tbl_written);
    assert(rc == HXC_OK);

    uint64_t off = 0;
    uint32_t len = 0;
    size_t tbl_blocks = 0;
    assert(hxc_seek_table_verify(tbl, tbl_written, &tbl_blocks) == HXC_OK && tbl_blocks == 3);
    assert(hxc_seek_block_range_verified(tbl, tbl_written, 2, &off, &len) == HXC_OK);
    assert(off == 106ull && len == 4096u);
    assert(hxc_seek_block_range(tbl, tbl_written, 2, &off, &len) == HXC_OK);
    assert(off == 106ull && len == 4096u);

    /* Corrupt SEK1 table must fail closed with HXC_ERR_BAD_CHECKSUM */
    tbl[tbl_written - 1] ^= 0x40;
    assert(hxc_seek_block_range(tbl, tbl_written, 0, &off, &len) == HXC_ERR_BAD_CHECKSUM);

    /* Dictionary round-trip and DictionaryMismatch rejection */
    static const uint8_t dseed[] = "huesos.hxfs.policy=hxc;checksum=crc32c;seek=SEK1;";
    uint8_t dict[1024];
    for (size_t i = 0; i < sizeof(dict); ++i) {
        dict[i] = dseed[i % (sizeof(dseed) - 1)];
    }
    uint8_t cfg[4096];
    for (size_t i = 0; i < sizeof(cfg); ++i) {
        cfg[i] = dseed[i % (sizeof(dseed) - 1)];
    }
    size_t dwritten = 0;
    rc = hxc_compress_block(
        cfg, sizeof(cfg), 7, dict, sizeof(dict),
        work, sizeof(work), frame, sizeof(frame), &dwritten
    );
    assert(rc == HXC_OK && dwritten < sizeof(cfg));
    rc = hxc_decompress_block(
        frame, dwritten, 7, dict, sizeof(dict),
        work, hxc_required_work_decompress(sizeof(cfg)),
        out, sizeof(out), &decoded
    );
    assert(rc == HXC_OK && decoded == sizeof(cfg) && memcmp(out, cfg, sizeof(cfg)) == 0);
    rc = hxc_decompress_block(
        frame, dwritten, 9, dict, sizeof(dict),
        work, hxc_required_work_decompress(sizeof(cfg)),
        out, sizeof(out), &decoded
    );
    assert(rc == HXC_ERR_DICT_MISMATCH);

    printf("hxc-ffi C99 smoke OK (4096 -> %zu bytes, dict -> %zu bytes)\n", written, dwritten);
    return 0;
}
