#!/usr/bin/env python3
"""Measure HxC v1 compression ratio, throughput, dict gain, and SEK1 O(1) seek latency.

Uses ``tools/hxc-ffi/python/hxc_ffi.py`` against the compiled release shared library
(``libhuesos_hxc_ffi.so`` / ``huesos_hxc_ffi.dll``).
"""

from __future__ import annotations

import json
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "hxc-ffi" / "python"))

from hxc_ffi import HXC_ERR_INCOMPRESSIBLE, HxcError, HxcLib  # noqa: E402


def build_patterns(block_bytes: int = 4096) -> list[tuple[str, bytes]]:
    zeros = b"\x00" * block_bytes

    u64_table = b"".join(
        struct.pack("<Q", 10_000 + i * 16) for i in range(block_bytes // 8)
    )

    u16_sparse = b"".join(
        struct.pack("<H", (i % 6) * 256 if (i % 7) else 0xBEEF)
        for i in range(block_bytes // 2)
    )

    cfg_seed = b"huesos.service.storage.hxfs.policy=hxc;checksum=crc32c;seek=SEK1;node=0;\n"
    config_text = (cfg_seed * (block_bytes // len(cfg_seed) + 1))[:block_bytes]

    # Deterministic xorshift64 high-entropy block.
    x = 0xDEAD_BEEF_CAFE_BABE
    rnd = bytearray(block_bytes)
    for i in range(block_bytes):
        x ^= (x << 13) & 0xFFFF_FFFF_FFFF_FFFF
        x ^= (x >> 7) & 0xFFFF_FFFF_FFFF_FFFF
        x ^= (x << 17) & 0xFFFF_FFFF_FFFF_FFFF
        rnd[i] = x & 0xFF
    return [
        ("zeros", zeros),
        ("u64_monotonic", u64_table),
        ("u16_sparse_tbe", u16_sparse),
        ("config_text", config_text),
        ("random", bytes(rnd)),
    ]


def main() -> int:
    as_json = "--json" in sys.argv[1:]
    iters = 50
    hxc = HxcLib()
    dict_seed = b"huesos.service.storage.hxfs.policy=hxc;checksum=crc32c;seek=SEK1;"
    dict_bytes = (dict_seed * 32)[:2048]

    results = []
    block_sizes_for_seek = []
    for name, raw in build_patterns(4096):
        t0 = time.perf_counter()
        comp_bytes = len(raw)
        frame = b""
        for _ in range(iters):
            try:
                frame = hxc.compress_block(raw)
                comp_bytes = len(frame)
            except HxcError as exc:
                if exc.code != HXC_ERR_INCOMPRESSIBLE:
                    raise
                comp_bytes = len(raw)
                frame = b""
        t1 = time.perf_counter()

        dec_mb_s = None
        if frame:
            t2 = time.perf_counter()
            for _ in range(iters):
                out = hxc.decompress_block(frame, len(raw))
                assert out == raw
            t3 = time.perf_counter()
            dec_mb_s = round((len(raw) * iters) / ((t3 - t2) * 1024 * 1024), 2)

        enc_mb_s = round((len(raw) * iters) / ((t1 - t0) * 1024 * 1024), 2)

        dict_bytes_len = None
        if name == "config_text":
            try:
                dframe = hxc.compress_block(raw, dict_id=42, dict_bytes=dict_bytes)
                assert hxc.decompress_block(dframe, len(raw), dict_id=42, dict_bytes=dict_bytes) == raw
                dict_bytes_len = len(dframe)
            except HxcError as exc:
                if exc.code != HXC_ERR_INCOMPRESSIBLE:
                    raise

        block_sizes_for_seek.append(comp_bytes)
        results.append(
            {
                "pattern": name,
                "raw_bytes": len(raw),
                "hxc_bytes": comp_bytes,
                "ratio": round(len(raw) / comp_bytes, 2),
                "hxc_dict_bytes": dict_bytes_len,
                "enc_mb_s": enc_mb_s,
                "dec_mb_s": dec_mb_s,
            }
        )

    # Benchmark O(1) SEK1 seek across 64 blocks (verified once vs per-call CRC).
    seek_sizes = (block_sizes_for_seek * 13)[:64]
    seek_tbl = hxc.encode_seek_table(seek_sizes, 4096)
    seek_iters = 5000
    ts0 = time.perf_counter()
    for i in range(seek_iters):
        off, sz = hxc.seek_block_range(seek_tbl, (i * 17) & 63)
        assert sz > 0 and off >= 0
    ts1 = time.perf_counter()
    seek_ns = round(((ts1 - ts0) / seek_iters) * 1e9, 1)
    assert hxc.verify_seek_table(seek_tbl) == 64
    tv0 = time.perf_counter()
    for i in range(seek_iters):
        off, sz = hxc.seek_block_range_verified(seek_tbl, (i * 17) & 63)
        assert sz > 0 and off >= 0
    tv1 = time.perf_counter()
    seek_verified_ns = round(((tv1 - tv0) / seek_iters) * 1e9, 1)

    summary = {
        "hxc_version": hxc.version(),
        "patterns": results,
        "sek1_64_blocks_table_bytes": len(seek_tbl),
        "sek1_o1_lookup_ns": seek_ns,
        "sek1_verified_lookup_ns": seek_verified_ns,
    }
    if as_json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"HxC v{summary['hxc_version']} benchmark ({iters}x per 4 KiB block)")
        print(f"{'pattern':16s} {'raw':>6s} {'hxc':>6s} {'ratio':>6s} {'dict':>6s} {'enc MB/s':>9s} {'dec MB/s':>9s}")
        for r in results:
            d = "-" if r["hxc_dict_bytes"] is None else str(r["hxc_dict_bytes"])
            dm = "-" if r["dec_mb_s"] is None else f"{r['dec_mb_s']:.2f}"
            print(
                f"{r['pattern']:16s} {r['raw_bytes']:6d} {r['hxc_bytes']:6d} "
                f"{r['ratio']:5.2f}x {d:>6s} {r['enc_mb_s']:9.2f} {dm:>9s}"
            )
        print(
            f"SEK1 64-block table: {len(seek_tbl)} B | "
            f"checked lookup: {seek_ns} ns/op | verified lookup: {seek_verified_ns} ns/op"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
