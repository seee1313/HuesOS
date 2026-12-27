#!/usr/bin/env python3
"""Generate shipped .hcr hives from hives/**/*.hrl sources.

This is an independent Python implementation of the .hcr v1 format
(docs/HIVE_FORMAT.md), mirroring crates/huesos-hive/src/{writer,commit,
tree}.rs byte-for-byte for the subset used by the shipped sources
(literal keys, @caps, handle refs, nested hive blocks). It exists so the
committed .hcr artifacts can be regenerated (and cross-checked) without a
Rust toolchain; `hivectl compile` produces identical bytes for the same
sources with --timestamp 0.

Usage: python3 tools/hive/make_hives.py [--check]
  (default) regenerate hives/*.hcr next to their .hrl sources, then
  verify each file by decoding it back and comparing against the source.
  --check   verify only, do not write.
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path

MAGIC = b"HUESHCR1"
VERSION = 1
HEADER_LEN = 96
NODE_SIZE = 64
VALUE_SIZE = 32
COMMIT_SIZE = 128
HASH_LEN = 32
NONE_U32 = 0xFFFFFFFF
FLAG_COMMIT_GRAPH = 1 << 1
NODE_IS_DIR = 1 << 0
KIND_STRING, KIND_INT, KIND_BOOL, KIND_BYTES, KIND_HANDLE, KIND_CAPS, KIND_ENC = range(7)


def fnv1a(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def hash32(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=64).digest()[:HASH_LEN]


# ---------------------------------------------------------------- tree model

class Node:
    def __init__(self, name: str):
        self.name = name
        self.children: dict[str, Node] = {}
        self.values: dict[str, tuple[int, object]] = {}  # name -> (kind, payload)
        self.caps: str | None = None
        self.encrypted = False

    def ensure_dir(self, name: str) -> "Node":
        if name not in self.children:
            self.children[name] = Node(name)
        return self.children[name]

    def set(self, path: str, kind: int, payload):
        parts = [p for p in re.split(r"[/\\]", path) if p]
        if not parts:
            return
        cur = self
        for part in parts[:-1]:
            cur = cur.ensure_dir(part)
        cur.values[parts[-1]] = (kind, payload)

    def flatten(self) -> list[tuple[str, tuple[int, object]]]:
        out: list[tuple[str, tuple[int, object]]] = []

        def rec(node: Node, prefix: str):
            for k in sorted(node.values):
                out.append((f"{prefix}/{k}" if prefix else f"/{k}", node.values[k]))
            for k in sorted(node.children):
                rec(node.children[k], f"{prefix}/{k}" if prefix else f"/{k}")

        rec(self, "")
        out.sort(key=lambda kv: kv[0])
        return out

    def merkle_root(self) -> bytes:
        """Canonical, domain-separated, length-prefixed Blake2b-512/256 Merkle root
        matching hive/crates/hive-core/src/tree.rs byte-for-byte."""
        buf = bytearray()
        buf += b"hive-merkle-v1"

        def push_bytes(b: bytes) -> None:
            buf.extend(struct.pack("<I", len(b)))
            buf.extend(b)

        def hash_into(node: Node, path: str) -> None:
            buf.append(ord("D"))
            push_bytes(path.encode("utf-8"))
            buf.append(1 if node.encrypted else 0)
            if node.caps is not None:
                buf.append(1)
                push_bytes(node.caps.encode("utf-8"))
            else:
                buf.append(0)
            buf.extend(struct.pack("<I", len(node.values)))
            for vname in sorted(node.values):
                kind, payload = node.values[vname]
                buf.append(ord("V"))
                push_bytes(vname.encode("utf-8"))
                buf.append(kind)
                if kind == KIND_INT:
                    buf.extend(struct.pack("<q", payload))
                elif kind == KIND_BOOL:
                    buf.append(1 if payload else 0)
                elif kind in (KIND_STRING, KIND_HANDLE, KIND_CAPS):
                    push_bytes(str(payload).encode("utf-8"))
                else:
                    push_bytes(bytes(payload))
            buf.extend(struct.pack("<I", len(node.children)))
            for cname in sorted(node.children):
                cpath = f"{path}/{cname}" if path else f"/{cname}"
                hash_into(node.children[cname], cpath)

        hash_into(self, "")
        return hashlib.blake2b(buf, digest_size=64).digest()[:HASH_LEN]


KIND_NAMES = {0: "string", 1: "int", 2: "bool", 3: "bytes", 4: "handle", 5: "caps", 6: "encrypted"}


# ------------------------------------------------------------------- writer

def encode_snapshot(tree: Node) -> tuple[bytes, int, int]:
    flat: list[tuple[Node, int]] = []
    queue: list[tuple[Node, int]] = [(tree, NONE_U32)]
    head = 0
    while head < len(queue):
        node, parent = queue[head]
        head += 1
        idx = len(flat)
        flat.append((node, parent))
        for name in sorted(node.children):
            queue.append((node.children[name], idx))

    node_count = len(flat)
    value_count = sum(len(n.values) for n, _ in flat)
    pool_base = node_count * NODE_SIZE + value_count * VALUE_SIZE

    first_value_of = [NONE_U32] * node_count
    v = 0
    for i, (n, _) in enumerate(flat):
        if n.values:
            first_value_of[i] = v
        v += len(n.values)
    first_child_of = [NONE_U32] * node_count
    child_count_of = [0] * node_count
    for ci, (_, parent) in enumerate(flat):
        if parent != NONE_U32:
            if first_child_of[parent] == NONE_U32:
                first_child_of[parent] = ci
            child_count_of[parent] += 1

    pool = bytearray()
    nodes_blob = bytearray()
    values_blob = bytearray()
    for ni, (n, parent) in enumerate(flat):
        name_off = pool_base + len(pool)
        pool += n.name.encode()
        data_off, data_len = 0, 0
        if n.caps is not None:
            data_off = pool_base + len(pool)
            pool += n.caps.encode()
            data_len = len(n.caps.encode())
        flags = 0
        if ni != 0:
            flags |= NODE_IS_DIR
        if n.encrypted:
            flags |= 1 << 1
        if n.caps is not None:
            flags |= 1 << 2
        entry = bytearray(NODE_SIZE)
        struct.pack_into("<Q", entry, 0, fnv1a(n.name.encode()))
        struct.pack_into("<I", entry, 8, name_off)
        struct.pack_into("<H", entry, 12, len(n.name.encode()))
        struct.pack_into("<H", entry, 14, flags)
        struct.pack_into("<I", entry, 16, first_value_of[ni])
        struct.pack_into("<I", entry, 20, first_child_of[ni])
        struct.pack_into("<I", entry, 24, child_count_of[ni])
        struct.pack_into("<I", entry, 28, parent)
        struct.pack_into("<I", entry, 32, data_off)
        struct.pack_into("<I", entry, 36, data_len)
        nodes_blob += entry
        for vname in sorted(n.values):
            kind, payload = n.values[vname]
            vname_off = pool_base + len(pool)
            pool += vname.encode()
            voff, vlen, ival, vflags = 0, 0, 0, 0
            if kind == KIND_STRING:
                voff = pool_base + len(pool)
                pool += str(payload).encode()
                vlen = len(str(payload).encode())
            elif kind == KIND_INT:
                ival = int(payload)
            elif kind == KIND_BOOL:
                ival = 1 if payload else 0
            elif kind == KIND_BYTES:
                voff = pool_base + len(pool)
                pool += bytes(payload)
                vlen = len(bytes(payload))
            elif kind in (KIND_HANDLE, KIND_CAPS):
                voff = pool_base + len(pool)
                pool += str(payload).encode()
                vlen = len(str(payload).encode())
            elif kind == KIND_ENC:
                voff = pool_base + len(pool)
                pool += bytes(payload)
                vlen = len(bytes(payload))
                vflags = 1
            entry = bytearray(VALUE_SIZE)
            struct.pack_into("<I", entry, 0, vname_off)
            struct.pack_into("<H", entry, 4, len(vname.encode()))
            entry[6] = kind
            entry[7] = vflags
            struct.pack_into("<I", entry, 8, voff)
            struct.pack_into("<I", entry, 12, vlen)
            struct.pack_into("<q", entry, 16, ival)
            struct.pack_into("<Q", entry, 24, fnv1a(vname.encode()))
            values_blob += entry
    return bytes(nodes_blob + values_blob + pool), node_count, value_count


def write_hcr(tree: Node, timestamp: int = 0) -> bytes:
    snapshot, node_count, value_count = encode_snapshot(tree)
    merkle = tree.merkle_root()
    parent = bytes(HASH_LEN)
    h = hashlib.blake2b(digest_size=64)
    h.update(b"hive-commit-v1")
    h.update(parent)
    h.update(merkle)
    h.update(struct.pack("<Q", timestamp))
    h.update(snapshot)
    commit_hash = h.digest()[:HASH_LEN]

    out = bytearray()
    out += bytes(HEADER_LEN + COMMIT_SIZE)
    snap_off = len(out)
    out += snapshot

    commit = bytearray(COMMIT_SIZE)
    commit[0:32] = commit_hash
    commit[64:96] = merkle
    struct.pack_into("<Q", commit, 96, timestamp)
    struct.pack_into("<Q", commit, 104, snap_off)
    struct.pack_into("<Q", commit, 112, len(snapshot))
    struct.pack_into("<I", commit, 120, node_count)
    struct.pack_into("<I", commit, 124, value_count)
    out[HEADER_LEN:HEADER_LEN + COMMIT_SIZE] = commit

    header = bytearray(HEADER_LEN)
    header[0:8] = MAGIC
    struct.pack_into("<I", header, 8, VERSION)
    struct.pack_into("<I", header, 12, FLAG_COMMIT_GRAPH)
    struct.pack_into("<I", header, 16, HEADER_LEN)
    struct.pack_into("<I", header, 20, node_count)
    struct.pack_into("<I", header, 24, value_count)
    struct.pack_into("<I", header, 28, 1)   # commit_count
    struct.pack_into("<I", header, 32, 0)   # head_commit
    struct.pack_into("<Q", header, 40, 1)   # generation
    struct.pack_into("<Q", header, 48, timestamp)
    header[56:88] = merkle
    out[0:HEADER_LEN] = header
    return bytes(out)


# --------------------------------------------------------- .hrl subset parse

KEY_RE = re.compile(r'^key\s+"([^"]*)"\s*=\s*(.+?)\s*;\s*$')
HIVE_RE = re.compile(r'^hive\s+([A-Za-z_][A-Za-z0-9_-]*)\s*\{\s*$')
CAPS_RE = re.compile(r'^@caps\(([^()]*)\)$')
HANDLE_RE = re.compile(r'^handle\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*("[^"]*"|[A-Za-z0-9_.\-]+)\s*\)$')
STR_RE = re.compile(r'^"(.*)"$', re.S)


def parse_value(text: str) -> tuple[int, object]:
    text = text.strip()
    m = STR_RE.match(text)
    if m:
        return KIND_STRING, m.group(1)
    if text in ("true", "false"):
        return KIND_BOOL, text == "true"
    m = CAPS_RE.match(text)
    if m:
        inner = m.group(1)
        parts = inner.split(":")
        norm = []
        for p in parts:
            p = p.strip()
            if re.fullmatch(r"0[xX][0-9a-fA-F]+", p):
                norm.append(str(int(p, 16)))
            else:
                norm.append(p)
        return KIND_CAPS, "@caps(" + ":".join(norm) + ")"
    m = HANDLE_RE.match(text)
    if m:
        ident = m.group(2).strip('"')
        return KIND_HANDLE, f"{m.group(1)}:{ident}"
    if re.fullmatch(r"-?(0[xX][0-9a-fA-F]+|[0-9]+)", text):
        return KIND_INT, int(text, 0)
    raise ValueError(f"unsupported .hrl value in shipped subset: {text!r}")


def parse_hrl_subset(src: str) -> Node:
    root = Node("")
    stack: list[Node] = [root]
    for lineno, raw in enumerate(src.splitlines(), 1):
        line = raw.strip()
        # strip // comments outside strings (shipped sources keep them simple)
        if "//" in line and '"' not in line.split("//", 1)[0]:
            line = line.split("//", 1)[0].strip()
        if not line:
            continue
        m = HIVE_RE.match(line)
        if m:
            stack.append(stack[-1].ensure_dir(m.group(1)))
            continue
        if line == "}":
            if len(stack) == 1:
                raise ValueError(f"line {lineno}: unmatched closing brace")
            stack.pop()
            continue
        m = KEY_RE.match(line)
        if m:
            kind, payload = parse_value(m.group(2))
            stack[-1].set(m.group(1), kind, payload)
            continue
        raise ValueError(f"line {lineno}: unsupported shipped-subset syntax: {raw!r}")
    if len(stack) != 1:
        raise ValueError("unterminated hive block")
    return root


# ------------------------------------------------------------------- verify

def u32(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def u64(b: bytes, off: int) -> int:
    return struct.unpack_from("<Q", b, off)[0]


def read_image(data: bytes):
    """Independent reader: validates DAG commit table and returns flat dict + merkle."""
    assert len(data) >= HEADER_LEN, "truncated header"
    assert data[:8] == MAGIC, "bad magic"
    assert u32(data, 8) == VERSION, "bad version"
    commit_count = u32(data, 28)
    head = u32(data, 32)
    assert commit_count >= 1, "no commits"
    assert head < commit_count, "head_commit out of range"
    table_end = HEADER_LEN + commit_count * COMMIT_SIZE
    assert len(data) >= table_end, "truncated commit table"
    seen: set[bytes] = set()
    for ci in range(commit_count):
        cb = HEADER_LEN + ci * COMMIT_SIZE
        chash = data[cb:cb + HASH_LEN]
        phash = data[cb + 32:cb + 64]
        if ci == 0:
            assert phash == bytes(HASH_LEN), "genesis parent must be zero"
        else:
            assert phash in seen, "parent_hash missing from earlier commits"
        assert chash not in seen, "duplicate commit hash"
        seen.add(chash)
    cbase = HEADER_LEN + head * COMMIT_SIZE
    snap_off, snap_len = u64(data, cbase + 104), u64(data, cbase + 112)
    assert snap_off >= table_end and snap_off + snap_len <= len(data), "snapshot out of bounds"
    node_count, value_count = u32(data, cbase + 120), u32(data, cbase + 124)
    snap = data[snap_off:snap_off + snap_len]
    nodes = []
    for i in range(node_count):
        e = snap[i * NODE_SIZE:(i + 1) * NODE_SIZE]
        nodes.append({
            "name_off": u32(e, 8), "name_len": struct.unpack_from("<H", e, 12)[0],
            "flags": struct.unpack_from("<H", e, 14)[0],
            "first_value": u32(e, 16), "first_child": u32(e, 20),
            "child_count": u32(e, 24), "parent": u32(e, 28),
        })
    values = []
    voff_base = node_count * NODE_SIZE
    for i in range(value_count):
        e = snap[voff_base + i * VALUE_SIZE: voff_base + (i + 1) * VALUE_SIZE]
        values.append({
            "name_off": u32(e, 0), "name_len": struct.unpack_from("<H", e, 4)[0],
            "kind": e[6], "data_off": u32(e, 8), "data_len": u32(e, 12),
            "int": struct.unpack_from("<q", e, 16)[0],
        })

    def s(off, ln):
        return snap[off:off + ln].decode()

    def value_range(idx):
        start = nodes[idx]["first_value"]
        if start == NONE_U32:
            return (NONE_U32, NONE_U32)
        end = value_count
        for j in range(idx + 1, node_count):
            if nodes[j]["first_value"] != NONE_U32:
                end = nodes[j]["first_value"]
                break
        return (start, end)

    flat: dict[str, tuple[int, object]] = {}

    def decode_value(ve):
        k = ve["kind"]
        if k == KIND_INT:
            return (k, ve["int"])
        if k == KIND_BOOL:
            return (k, ve["int"] != 0)
        if k in (KIND_BYTES, KIND_ENC):
            return (k, snap[ve["data_off"]:ve["data_off"] + ve["data_len"]])
        return (k, s(ve["data_off"], ve["data_len"]))

    def walk(idx, prefix, depth):
        assert depth <= node_count, "cycle?"
        node = nodes[idx]
        start, end = value_range(idx)
        if start != NONE_U32:
            for vi in range(start, end):
                ve = values[vi]
                flat[f"{prefix}/{s(ve['name_off'], ve['name_len'])}"] = decode_value(ve)
        if node["first_child"] != NONE_U32:
            for i in range(node["child_count"]):
                ci = node["first_child"] + i
                child = nodes[ci]
                cname = s(child["name_off"], child["name_len"])
                walk(ci, f"{prefix}/{cname}", depth + 1)

    walk(0, "", 0)
    return flat, data[56:88]


def check_file(hrl_path: Path, hcr_path: Path, write: bool) -> None:
    tree = parse_hrl_subset(hrl_path.read_text())
    blob = write_hcr(tree, timestamp=0)
    if write:
        hcr_path.write_bytes(blob)
    else:
        assert hcr_path.exists(), f"missing {hcr_path} (run without --check)"
        blob = hcr_path.read_bytes()
    flat, merkle = read_image(blob)
    expected = {p: v for p, v in tree.flatten()}
    assert flat == expected, f"{hcr_path}: decoded tree differs from source\n{flat}\nvs\n{expected}"
    # merkle over the decoded flat set must match the header
    probe = Node("")
    for path, (kind, payload) in expected.items():
        probe.set(path, kind, payload)
    assert probe.merkle_root() == merkle, f"{hcr_path}: merkle mismatch"
    print(f"OK {hrl_path} -> {hcr_path} ({len(blob)} bytes, {len(expected)} keys)")


def main() -> int:
    write = "--check" not in sys.argv
    root = Path(__file__).resolve().parents[2]
    pairs = [
        (root / "hives/init.hrl", root / "hives/init.hcr"),
        (root / "hives/services/services.hrl", root / "hives/services/services.hcr"),
        (root / "hives/drivers/drivers.hrl", root / "hives/drivers/drivers.hcr"),
        (root / "hives/win64/win64.hrl", root / "hives/win64/win64.hcr"),
    ]
    for hrl, hcr in pairs:
        check_file(hrl, hcr, write)
    print("all hives verified" if not write else "all hives regenerated + verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
