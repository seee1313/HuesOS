#!/usr/bin/env python3
"""Decode a HuesOS kernel text log ring dump (`dmesg`).

Input is either the text `dmesg` prints (``[      sequence] L source: text``)
or a raw dump of the on-the-wire records, which is what
``huesos_abi::log_record`` defines and what `huesos-klog` stores:

    offset  size  field
         0     8  sequence    monotonic, starts at 1
         8     1  level       0 info, 1 warn, 2 error, 3 fatal
         9     1  source      0 kern, 1 user, 2 boot
        10     2  text_len    bytes of text that follow
        12     4  crc32       CRC-32/IEEE over bytes 0..12 and the text
        16     n  text        UTF-8 on the wire, never assumed to be

Every record is CRC-checked: a torn record left by a reset mid-write, or a
reader that started in the middle of the ring, is reported instead of being
rendered as plausible text. Sequence gaps mean the ring wrapped and older lines
are gone -- that is the difference between "nothing happened" and "the log lost
the part that mattered".

Usage:
    observation-decode.py --log FILE          # text or binary, auto-detected
    observation-decode.py --log-raw FILE      # force binary records
    observation-decode.py --log FILE --level warn
    observation-decode.py --log FILE --source user
    observation-decode.py --log FILE --grep pci-manager

Stdlib only, matching the rest of ``tools/``.
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
import zlib
from pathlib import Path

HEADER = struct.Struct("<QBBHI")
HEADER_BYTES = HEADER.size
MAX_TEXT_BYTES = 240
MAX_RECORD_BYTES = HEADER_BYTES + MAX_TEXT_BYTES

LEVELS = {0: ("I", "info"), 1: ("W", "warn"), 2: ("E", "error"), 3: ("F", "fatal")}
SOURCES = {0: "kern", 1: "user", 2: "boot"}

TEXT_LINE = re.compile(r"^\[\s*(\d+)\]\s+([IWEF])\s+(\w+):\s?(.*)$")


class Record:
    __slots__ = ("sequence", "level", "source", "text", "valid")

    def __init__(self, sequence: int, level: int, source: int, text: str, valid: bool) -> None:
        self.sequence = sequence
        self.level = level
        self.source = source
        self.text = text
        self.valid = valid


def decode_binary(data: bytes) -> list[Record]:
    records: list[Record] = []
    offset = 0
    while offset + HEADER_BYTES <= len(data):
        sequence, level, source, text_len, crc = HEADER.unpack_from(data, offset)
        end = offset + HEADER_BYTES + text_len
        if text_len == 0 or text_len > MAX_TEXT_BYTES or end > len(data):
            # Not a record boundary: step one header and resync rather than
            # treating the following bytes as text.
            offset += HEADER_BYTES
            continue
        payload = data[offset + HEADER_BYTES : end]
        expected = zlib.crc32(data[offset : offset + 12] + payload) & 0xFFFFFFFF
        valid = crc == expected and sequence != 0 and level in LEVELS and source in SOURCES
        text = payload.decode("utf-8", errors="replace")
        records.append(Record(sequence, level, source, text, valid))
        offset = end
    return records


def decode_text(data: bytes) -> list[Record]:
    records: list[Record] = []
    markers = {marker: level for level, (marker, _) in LEVELS.items()}
    source_ids = {name: ident for ident, name in SOURCES.items()}
    for raw in data.splitlines():
        line = raw.decode("utf-8", errors="replace")
        match = TEXT_LINE.match(line)
        if not match:
            continue
        sequence, marker, source, text = match.groups()
        records.append(
            Record(
                int(sequence),
                markers[marker],
                source_ids.get(source, 1),
                text,
                True,
            )
        )
    return records


def report(records: list[Record], level: int, source: int | None, grep: str | None) -> int:
    shown = 0
    torn = 0
    gaps: list[tuple[int, int]] = []
    previous: int | None = None
    for record in records:
        if previous is not None and record.sequence != previous + 1:
            gaps.append((previous, record.sequence))
        previous = record.sequence
        if not record.valid:
            torn += 1
            continue
        if record.level < level:
            continue
        if source is not None and record.source != source:
            continue
        if grep and grep not in record.text:
            continue
        marker, name = LEVELS[record.level]
        print(f"[{record.sequence:>8}] {marker} {SOURCES[record.source]}: {record.text}")
        shown += 1

    if gaps:
        # A gap is the only evidence that the ring wrapped, so it is reported
        # rather than smoothed over: "the log starts at line 800" is a very
        # different statement from "nothing happened before line 800".
        print(
            f"\n{len(gaps)} sequence gap(s); the ring wrapped and older records were dropped:",
            file=sys.stderr,
        )
        for before, after in gaps[:10]:
            print(f"  after {before} -> {after} ({after - before - 1} missing)", file=sys.stderr)
    if torn:
        print(f"{torn} torn record(s) rejected by CRC", file=sys.stderr)
    print(f"\n{shown} record(s) shown, {len(records)} decoded", file=sys.stderr)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--log", type=Path, help="dmesg dump (text or raw records)")
    parser.add_argument("--log-raw", type=Path, help="dump of raw records, forced binary")
    parser.add_argument(
        "--level",
        default="info",
        choices=[name for _, name in LEVELS.values()],
        help="minimum severity to print",
    )
    parser.add_argument(
        "--source", choices=sorted(SOURCES.values()), help="only records from this origin"
    )
    parser.add_argument("--grep", help="only records whose text contains this substring")
    args = parser.parse_args()

    data: bytes
    binary: bool
    if args.log_raw:
        data = args.log_raw.read_bytes()
        binary = True
    elif args.log:
        data = args.log.read_bytes()
        # Auto-detect: a text dump starts with '[' or whitespace, a raw record
        # dump starts with a little-endian sequence number whose low byte is
        # almost never '['.
        binary = not data.lstrip()[:1] == b"["
    else:
        data = sys.stdin.buffer.read()
        binary = not data.lstrip()[:1] == b"["

    records = decode_binary(data) if binary else decode_text(data)
    if not records:
        print("no records decoded; was this a dmesg dump?", file=sys.stderr)
        return 1

    level = {name: ident for ident, (_, name) in LEVELS.items()}[args.level]
    source = {name: ident for ident, name in SOURCES.items()}.get(args.source) if args.source else None
    return report(records, level, source, args.grep)


if __name__ == "__main__":
    raise SystemExit(main())
