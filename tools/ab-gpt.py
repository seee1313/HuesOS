#!/usr/bin/env python3
"""GPT surgery for the A/B rollback fault-injection gate (test tooling).

`hide-root` rewrites the HXFS v7 partition entry's type GUID to Microsoft
Basic Data and repairs both CRC32 fields (entry array + primary/backup GPT
headers). The result is a disk that:

* still boots its ESP — the firmware sees a valid GPT with an intact EFI
  System entry, and
* hxfs-service classifies as `GptWithoutRoot` → deterministically
  *unprovisioned* → the `install.auto=1` path fires the installer again,
  which reuses the ESP, flips to the other slot and keeps the previous
  slot as the conf fallback (the real dual-entry upgrade path).

This is the gate's trigger for the *second* install: a fresh install only
ever writes one conf entry, and rollback needs two. The installer itself is
the only product code that can produce the dual-entry conf, and its auto
path is (correctly) gated on an unprovisioned disk — so the gate un-provisions
the disk from the host, exactly the way a damaged partition table would.

The installer then rewrites the whole GPT, so the hiding is temporary by
design. CRC math mirrors the UEFI spec (standard CRC-32, stored
little-endian; the header CRC covers `header_size` bytes with the CRC field
zeroed) and was validated against installer-written images.

Usage:
    ab-gpt.py hide-root <img>
    ab-gpt.py dump <img>
"""

import struct
import sys
import zlib

LBA = 512
GPT_HEADER_LBA = 1

# On-disk (mixed-endian) bytes of GUID_HXFS_V7 = 48584653-0007-4855-4553-4f5356374750.
GUID_HXFS_V7 = bytes.fromhex("534658480700554845534f5356374750")
# Microsoft Basic Data = EBD0A0A2-B9E5-4433-87C0-68B6B72699C7 (a valid,
# widely-known type so firmware never rejects the entry as garbage).
GUID_BASIC_DATA = bytes.fromhex("a2a0d0ebe5b9334487c068b6b72699c7")


def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def fix_header_crc(header):
    """Recompute the header CRC32 (field at offset 16) in place."""
    header_size = struct.unpack_from("<I", header, 12)[0]
    if header_size < 92 or header_size > len(header):
        raise SystemExit("ab-gpt: bad GPT header size")
    region = bytearray(header[:header_size])
    region[16:20] = b"\x00\x00\x00\x00"
    struct.pack_into("<I", header, 16, crc32(bytes(region)))


def read_header(f, lba):
    f.seek(lba * LBA)
    header = bytearray(f.read(LBA))
    if bytes(header[0:8]) != b"EFI PART":
        return None
    return header


def dump(img_path):
    with open(img_path, "rb") as f:
        header = read_header(f, GPT_HEADER_LBA)
        if header is None:
            raise SystemExit("ab-gpt: no primary GPT header")
        entries_lba, = struct.unpack_from("<Q", header, 72)
        count, = struct.unpack_from("<I", header, 80)
        esize, = struct.unpack_from("<I", header, 84)
        ecrc, = struct.unpack_from("<I", header, 88)
        f.seek(entries_lba * LBA)
        arr = f.read(count * esize)
        calc = crc32(arr)
        print(f"entries_lba={entries_lba} count={count} esize={esize}")
        print(f"entries_crc32 stored={ecrc:#010x} calc={calc:#010x} match={calc == ecrc}")
        hcrc, = struct.unpack_from("<I", header, 16)
        h2 = bytearray(header[: struct.unpack_from('<I', header, 12)[0]])
        h2[16:20] = b"\x00\x00\x00\x00"
        hcalc = crc32(bytes(h2))
        print(f"header_crc32 stored={hcrc:#010x} calc={hcalc:#010x} match={hcalc == hcrc}")
        for i in range(count):
            rec = arr[i * esize : (i + 1) * esize]
            if rec[:16] == b"\x00" * 16:
                continue
            first, last = struct.unpack_from("<QQ", rec, 32)
            kind = "HXFS" if rec[:16] == GUID_HXFS_V7 else (
                "ESP" if rec[:16] == bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b") else "other"
            )
            print(f"  entry {i}: {kind} type={rec[:16].hex()} first={first} last={last}")


def hide_root(img_path):
    with open(img_path, "r+b") as f:
        header = read_header(f, GPT_HEADER_LBA)
        if header is None:
            raise SystemExit("ab-gpt: no primary GPT header")
        entries_lba, = struct.unpack_from("<Q", header, 72)
        count, = struct.unpack_from("<I", header, 80)
        esize, = struct.unpack_from("<I", header, 84)
        alt_lba, = struct.unpack_from("<Q", header, 32)

        f.seek(entries_lba * LBA)
        arr = bytearray(f.read(count * esize))
        hidden = 0
        for i in range(count):
            off = i * esize
            if bytes(arr[off : off + 16]) == GUID_HXFS_V7:
                arr[off : off + 16] = GUID_BASIC_DATA
                hidden += 1
        if hidden != 1:
            raise SystemExit(f"ab-gpt: expected exactly 1 HXFS entry, found {hidden}")
        f.seek(entries_lba * LBA)
        f.write(arr)
        struct.pack_into("<I", header, 88, crc32(bytes(arr)))
        fix_header_crc(header)

        # Primary header.
        f.seek(GPT_HEADER_LBA * LBA)
        f.write(header)
        # Backup header: same entry-array CRC + its own header CRC.
        if alt_lba and alt_lba * LBA < _file_size(img_path):
            backup = read_header(f, alt_lba)
            if backup is not None:
                struct.pack_into("<I", backup, 88, crc32(bytes(arr)))
                fix_header_crc(backup)
                f.seek(alt_lba * LBA)
                f.write(backup)
        f.flush()
    print(f"ab-gpt: HXFS entry hidden (type -> Microsoft Basic Data), CRCs repaired")


def _file_size(img_path):
    import os

    return os.path.getsize(img_path)


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    cmd, img = sys.argv[1], sys.argv[2]
    if cmd == "dump":
        dump(img)
    elif cmd == "hide-root":
        hide_root(img)
    else:
        raise SystemExit(f"ab-gpt: unknown command {cmd}")


if __name__ == "__main__":
    main()