"""Zero-dependency Python ctypes binding for Hues Compression (HxC) v1 (hxc-ffi).

Loads ``libhuesos_hxc_ffi.so`` (Linux), ``huesos_hxc_ffi.dll`` (Windows), or
``libhuesos_hxc_ffi.dylib`` (macOS) from ``HXC_FFI_LIB`` or the standard Cargo
release directories under ``tools/hxc-ffi/target``.
"""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path
from typing import Optional, Sequence, Tuple

HXC_OK = 0
HXC_ERR_INCOMPRESSIBLE = -1
HXC_ERR_INVALID_ARG = -2
HXC_ERR_BUFFER_SMALL = -3
HXC_ERR_BAD_MAGIC = -4
HXC_ERR_BAD_CHECKSUM = -5
HXC_ERR_DICT_MISMATCH = -6
HXC_ERR_CORRUPT = -7

_ERR_NAMES = {
    HXC_ERR_INCOMPRESSIBLE: "Incompressible",
    HXC_ERR_INVALID_ARG: "InvalidArg",
    HXC_ERR_BUFFER_SMALL: "BufferTooSmall",
    HXC_ERR_BAD_MAGIC: "BadMagic",
    HXC_ERR_BAD_CHECKSUM: "BadChecksum",
    HXC_ERR_DICT_MISMATCH: "DictionaryMismatch",
    HXC_ERR_CORRUPT: "CorruptStream",
}


class HxcError(RuntimeError):
    """Error raised when an ``hxc_*`` C ABI call returns a non-zero status."""

    def __init__(self, code: int, message: Optional[str] = None) -> None:
        self.code = code
        label = _ERR_NAMES.get(code, f"Error({code})")
        super().__init__(message or f"hxc-ffi failed: {label} ({code})")


def _default_lib_candidates() -> list[Path]:
    root = Path(__file__).resolve().parents[1]
    if sys.platform.startswith("win"):
        names = ["huesos_hxc_ffi.dll"]
        triples = ["x86_64-pc-windows-msvc", "x86_64-pc-windows-gnu", ""]
    elif sys.platform == "darwin":
        names = ["libhuesos_hxc_ffi.dylib"]
        triples = ["aarch64-apple-darwin", "x86_64-apple-darwin", ""]
    else:
        names = ["libhuesos_hxc_ffi.so"]
        triples = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", ""]
    out: list[Path] = []
    for triple in triples:
        base = root / "target" / triple / "release" if triple else root / "target" / "release"
        for name in names:
            out.append(base / name)
    return out


def _resolve_library_path(lib_path: Optional[str | os.PathLike[str]]) -> Path:
    if lib_path is not None:
        return Path(lib_path)
    env_override = os.environ.get("HXC_FFI_LIB")
    if env_override:
        return Path(env_override)
    for candidate in _default_lib_candidates():
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "Could not locate libhuesos_hxc_ffi; build tools/hxc-ffi --release or set HXC_FFI_LIB"
    )


class HxcLib:
    """Typed ctypes wrapper around the HxC v1 C99 ABI."""

    def __init__(self, lib_path: Optional[str | os.PathLike[str]] = None) -> None:
        path = _resolve_library_path(lib_path)
        lib = ctypes.CDLL(str(path))
        self._lib = lib

        u8p = ctypes.POINTER(ctypes.c_uint8)
        u32p = ctypes.POINTER(ctypes.c_uint32)
        u64p = ctypes.POINTER(ctypes.c_uint64)
        szp = ctypes.POINTER(ctypes.c_size_t)

        lib.hxc_version.restype = ctypes.c_uint32
        lib.hxc_version.argtypes = []

        lib.hxc_max_block_bytes.restype = ctypes.c_size_t
        lib.hxc_max_block_bytes.argtypes = []

        lib.hxc_required_work_compress.restype = ctypes.c_size_t
        lib.hxc_required_work_compress.argtypes = [ctypes.c_size_t]

        lib.hxc_required_work_decompress.restype = ctypes.c_size_t
        lib.hxc_required_work_decompress.argtypes = [ctypes.c_size_t]

        lib.hxc_crc32c.restype = ctypes.c_uint32
        lib.hxc_crc32c.argtypes = [ctypes.c_char_p, ctypes.c_size_t]

        lib.hxc_compress_block.restype = ctypes.c_int32
        lib.hxc_compress_block.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_uint16, ctypes.c_char_p, ctypes.c_size_t,
            u8p, ctypes.c_size_t,
            u8p, ctypes.c_size_t,
            szp,
        ]

        lib.hxc_decompress_block.restype = ctypes.c_int32
        lib.hxc_decompress_block.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_uint16, ctypes.c_char_p, ctypes.c_size_t,
            u8p, ctypes.c_size_t,
            u8p, ctypes.c_size_t,
            szp,
        ]

        lib.hxc_seek_table_bytes.restype = ctypes.c_size_t
        lib.hxc_seek_table_bytes.argtypes = [ctypes.c_size_t]

        lib.hxc_encode_seek_table.restype = ctypes.c_int32
        lib.hxc_encode_seek_table.argtypes = [
            u32p, ctypes.c_size_t, ctypes.c_uint32,
            u8p, ctypes.c_size_t, szp,
        ]

        lib.hxc_seek_block_range.restype = ctypes.c_int32
        lib.hxc_seek_block_range.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t,
            u64p, u32p,
        ]

        lib.hxc_seek_table_verify.restype = ctypes.c_int32
        lib.hxc_seek_table_verify.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, szp,
        ]

        lib.hxc_seek_block_range_verified.restype = ctypes.c_int32
        lib.hxc_seek_block_range_verified.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t,
            u64p, u32p,
        ]

    def version(self) -> int:
        return int(self._lib.hxc_version())

    def max_block_bytes(self) -> int:
        return int(self._lib.hxc_max_block_bytes())

    def crc32c(self, data: bytes) -> int:
        return int(self._lib.hxc_crc32c(data, len(data)))

    def compress_block(
        self,
        data: bytes,
        *,
        dict_id: int = 0,
        dict_bytes: bytes = b"",
    ) -> bytes:
        work_len = int(self._lib.hxc_required_work_compress(len(data)))
        work = (ctypes.c_uint8 * max(work_len, 1))()
        out = (ctypes.c_uint8 * max(len(data), 1))()
        written = ctypes.c_size_t(0)
        rc = int(
            self._lib.hxc_compress_block(
                data,
                len(data),
                dict_id,
                dict_bytes if dict_id else None,
                len(dict_bytes) if dict_id else 0,
                work,
                len(work),
                out,
                len(out),
                ctypes.byref(written),
            )
        )
        if rc != HXC_OK:
            raise HxcError(rc)
        return bytes(out[: written.value])

    def decompress_block(
        self,
        frame: bytes,
        raw_len: int,
        *,
        dict_id: int = 0,
        dict_bytes: bytes = b"",
    ) -> bytes:
        work_len = int(self._lib.hxc_required_work_decompress(raw_len))
        work = (ctypes.c_uint8 * max(work_len, 1))()
        out = (ctypes.c_uint8 * max(raw_len, 1))()
        written = ctypes.c_size_t(0)
        rc = int(
            self._lib.hxc_decompress_block(
                frame,
                len(frame),
                dict_id,
                dict_bytes if dict_id else None,
                len(dict_bytes) if dict_id else 0,
                work,
                len(work),
                out,
                len(out),
                ctypes.byref(written),
            )
        )
        if rc != HXC_OK:
            raise HxcError(rc)
        return bytes(out[: written.value])

    def encode_seek_table(
        self,
        block_sizes: Sequence[int],
        uncompressed_block_bytes: int = 4096,
    ) -> bytes:
        count = len(block_sizes)
        arr = (ctypes.c_uint32 * max(count, 1))(*block_sizes)
        need = int(self._lib.hxc_seek_table_bytes(count))
        out = (ctypes.c_uint8 * need)()
        written = ctypes.c_size_t(0)
        rc = int(
            self._lib.hxc_encode_seek_table(
                arr,
                count,
                uncompressed_block_bytes,
                out,
                need,
                ctypes.byref(written),
            )
        )
        if rc != HXC_OK:
            raise HxcError(rc)
        return bytes(out[: written.value])

    def seek_block_range(self, table: bytes, block_index: int) -> Tuple[int, int]:
        off = ctypes.c_uint64(0)
        size = ctypes.c_uint32(0)
        rc = int(
            self._lib.hxc_seek_block_range(
                table,
                len(table),
                block_index,
                ctypes.byref(off),
                ctypes.byref(size),
            )
        )
        if rc != HXC_OK:
            raise HxcError(rc)
        return (int(off.value), int(size.value))

    def verify_seek_table(self, table: bytes) -> int:
        count = ctypes.c_size_t(0)
        rc = int(self._lib.hxc_seek_table_verify(table, len(table), ctypes.byref(count)))
        if rc != HXC_OK:
            raise HxcError(rc)
        return int(count.value)

    def seek_block_range_verified(self, table: bytes, block_index: int) -> Tuple[int, int]:
        off = ctypes.c_uint64(0)
        size = ctypes.c_uint32(0)
        rc = int(
            self._lib.hxc_seek_block_range_verified(
                table,
                len(table),
                block_index,
                ctypes.byref(off),
                ctypes.byref(size),
            )
        )
        if rc != HXC_OK:
            raise HxcError(rc)
        return (int(off.value), int(size.value))


def _self_test() -> None:
    import struct

    hxc = HxcLib()
    assert hxc.version() == 1
    assert hxc.max_block_bytes() == 65536
    assert hxc.crc32c(b"123456789") == 0xE3069283

    src = b"".join(struct.pack("<Q", 100000 + i * 32) for i in range(512))
    frame = hxc.compress_block(src)
    assert len(frame) < 256
    assert hxc.decompress_block(frame, len(src)) == src

    # Dictionary round-trip and mismatch check.
    dict_bytes = (b"huesos.hxfs.policy=hxc;seek=SEK1;" * 64)[:2048]
    cfg = (b"huesos.hxfs.policy=hxc;seek=SEK1;node=0;" * 128)[:4096]
    dframe = hxc.compress_block(cfg, dict_id=7, dict_bytes=dict_bytes)
    assert hxc.decompress_block(dframe, len(cfg), dict_id=7, dict_bytes=dict_bytes) == cfg
    try:
        hxc.decompress_block(dframe, len(cfg), dict_id=8, dict_bytes=dict_bytes)
    except HxcError as exc:
        assert exc.code == HXC_ERR_DICT_MISMATCH
    else:
        raise AssertionError("expected DictionaryMismatch")

    # SEK1 round-trip and corruption check.
    tbl = hxc.encode_seek_table([18, 88, 4096, 120])
    assert hxc.seek_block_range(tbl, 2) == (106, 4096)
    assert hxc.seek_block_range(tbl, 3) == (4202, 120)
    bad = bytearray(tbl)
    bad[-1] ^= 0xFF
    try:
        hxc.seek_block_range(bytes(bad), 0)
    except HxcError as exc:
        assert exc.code == HXC_ERR_BAD_CHECKSUM
    else:
        raise AssertionError("expected BadChecksum on corrupt SEK1")

    print(f"hxc_ffi.py self-test OK (4096 -> {len(frame)} B, dict -> {len(dframe)} B)")


if __name__ == "__main__":
    _self_test()
