#!/usr/bin/env python3
"""win-drv-import — Phase 4 driver import tooling for the HuesOS Windows
driver sandbox (``docs/WINDOWS_DRIVER_SANDBOX_ROADMAP.md`` §Phase 4).

Clean-room tool: it only reads the user-supplied `.sys` / `.inf` files and
writes a local import *bundle*. It never downloads anything (supply policy
Options 1 + optional 2 only — user-dropped files or a read-only scan of a
local Windows DriverStore with an explicit consent prompt).

What it does
------------
1. Parses the PE32+ import table of a `.sys` driver and reports, per DLL,
   the required class stacks (`ndis` / `wdfldr` / `portcls` / `dxgkrnl` /
   core `ntoskrnl`) and the APIs that the current `huesos-win-sys` shim
   does **not** export yet ("missing APIs").
2. Parses the companion `.inf` (generic INF grammar: sections, entries,
   quoted fields, `%Strings%` substitution, arch-suffixed sections) and
   extracts semantically: `[Version]`, models/PCI hardware IDs,
   `CopyFiles` (incl. firmware blobs), `AddReg`/`DelReg` registry seeds,
   `AddService` definitions and `[SourceDisksFiles]`.
3. Writes an import bundle::

       <out>/
           manifest.json     authoritative record (schema v1)
           driver.hrl        HuesOS HIVE source (make_hives subset)
           <name>.inf        copy of the source INF (audit)
           binaries/*.sys    driver binaries (SHA-256 pinned in manifest)
           assets/*          declared firmware/blob files

   `manifest.json` carries SHA-256 of every file, PCI bind IDs, the PE
   import report and `seed_values` in exactly the shape the Rust side
   needs (`SeedValue{subkey, name, reg_type, data}` — `data` as hex), so a
   later wiring step can build a `DriverHiveSpec` without reparsing INF.
4. `--scan-win-store <path>` walks a local DriverStore/FileRepository tree
   read-only, pairs `.inf`+`.sys`, applies the mandatory
   **native > win-sys** check (devices HuesOS already drives natively are
   skipped), and asks for explicit consent per candidate before importing.

Usage
-----
    # Option 1: user dropped driver files locally
    python3 tools/win-drv-import.py path/to/MyDriver.sys path/to/my.inf
    python3 tools/win-drv-import.py path/to/my.inf            # .sys via INF
    python3 tools/win-drv-import.py --out ./bundles/netdrv path/to/my.inf

    # Option 2: read-only DriverStore scan with consent prompts
    python3 tools/win-drv-import.py --scan-win-store /mnt/c/Windows/System32/DriverStore/FileRepository
    python3 tools/win-drv-import.py --scan-win-store <path> --yes --out-root ./bundles

Exit codes: 0 = imported (warnings allowed), 2 = input/usage error.
Output is deterministic (no timestamps unless WIN_DRV_IMPORT_TIMESTAMP
is set in the environment).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

TOOL_NAME = "win-drv-import"
TOOL_VERSION = "1.0.0"
SCHEMA_VERSION = 1

# Class-stack identifiers used in reports/manifests.
STACK_CORE = "core"
STACK_NDIS = "ndis"
STACK_WDFLDR = "wdfldr"
STACK_PORTCLS = "portcls"
STACK_DXGKRNL = "dxgkrnl"

# Windows REG_* types (match huesos_pe::sys_abi).
REG_NONE = 0
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_DWORD_BIG_ENDIAN = 5
REG_LINK = 6
REG_MULTI_SZ = 7
REG_QWORD = 11

REG_TYPE_NAMES = {
    REG_NONE: "REG_NONE",
    REG_SZ: "REG_SZ",
    REG_EXPAND_SZ: "REG_EXPAND_SZ",
    REG_BINARY: "REG_BINARY",
    REG_DWORD: "REG_DWORD",
    REG_DWORD_BIG_ENDIAN: "REG_DWORD_BIG_ENDIAN",
    REG_LINK: "REG_LINK",
    REG_MULTI_SZ: "REG_MULTI_SZ",
    REG_QWORD: "REG_QWORD",
}

# INF AddReg flag bits (low word) and type codes (high word, <<16).
FLG_ADDREG_BIN_TYPE = 0x0001
FLG_ADDREG_NOCLOBBER = 0x0002
FLG_ADDREG_DELVAL = 0x0004
FLG_ADDREG_APPEND = 0x0008
FLG_ADDREG_KEYONLY = 0x0010
FLG_ADDREG_OVERWRITEONLY = 0x0020
# type code -> REG_* (INF encodes 0..7 sequentially, NOT raw REG_* values)
ADDREG_TYPE_MAP = {
    0: REG_SZ,
    1: REG_MULTI_SZ,
    2: REG_EXPAND_SZ,
    3: REG_BINARY,
    4: REG_DWORD,
    5: REG_DWORD_BIG_ENDIAN,
    6: REG_LINK,
    7: REG_NONE,
}

# Hive roots in AddReg format-B entries.
HKCR = 0x8000_0000
HKCU = 0x8000_0001
HKLM = 0x8000_0002
HKU = 0x8000_0003
HKPD = 0x8000_0004
HIVE_ROOTS = {HKCR, HKCU, HKLM, HKU, HKPD}

# Known INF ClassGuid -> HuesOS driver class token.
CLASS_GUID_TO_DRIVER_CLASS = {
    "{4D36E972-E325-11CE-BFC1-08002BE10318}": "net",
    "{4D36E966-E325-11CE-BFC1-08002BE10318}": "audio",
    "{4D36E968-E325-11CE-BFC1-08002BE10318}": "display",
    "{4D36E6A5-E325-11CE-BFC1-08002BE10318}": "storage",
    "{4D36E96F-E325-11CE-BFC1-08002BE10318}": "input",
}

# Devices HuesOS already drives with native Ring-3 hosts. The scan applies
# this table (plus the class rules in `native_preferred_reason`) before any
# consent prompt: native always wins over an imported .sys (Phase 1 lock).
# Keep in sync with driver-manager manifests (hives/drivers/drivers.hrl).
NATIVE_FIRST_PCI_IDS: dict[tuple[int, int], str] = {
    (0x8086, 0x10D3): "native e1000e host (win-sys only via explicit test flag)",
    (0x8086, 0x100E): "native e1000 host",
}

FIRMWARE_SUFFIXES = {
    ".bin", ".fw", ".hex", ".dat", ".rom", ".ucode", ".fwl", ".elf",
    ".fw3", ".sb", ".mbn", ".mdt", ".mcs", ".hexbin",
}

# Snapshot of huesos-win-sys PHASE1_KERNEL_EXPORTS (106 names) used when the
# tool runs outside a HuesOS checkout. Inside a checkout the live catalog
# is parsed from crates/huesos-win-sys/src/lib.rs (see load_supported_exports).
SUPPORTED_EXPORTS_SNAPSHOT = frozenset(
    """
    MmGetSystemRoutineAddress KdDebuggerEnabled KdDebuggerNotPresent
    InitSafeBootMode NtBuildNumber ExAllocatePool ExAllocatePoolWithTag
    ExAllocatePoolWithQuotaTag ExAllocatePool2 ExFreePool ExFreePoolWithTag
    ExInitializeNPagedLookasideList ExDeleteNPagedLookasideList
    ExInitializePagedLookasideList ExDeletePagedLookasideList
    KeGetCurrentIrql KeRaiseIrql KfRaiseIrql KeLowerIrql
    KeRaiseIrqlToDpcLevel KeAcquireSpinLock KeReleaseSpinLock
    KeAcquireSpinLockRaiseToDpc KeInitializeEvent KeSetEvent KeResetEvent
    KeWaitForSingleObject KeInitializeDpc KeInsertQueueDpc KeRemoveQueueDpc
    KeFlushQueuedDpcs KeInitializeTimer KeSetTimerEx KeCancelTimer
    KeStallExecutionProcessor KeEnterCriticalRegion KeLeaveCriticalRegion
    KeBugCheck KeBugCheckEx ExAcquirePushLockExclusive
    ExReleasePushLockExclusive ExAcquirePushLockShared
    ExReleasePushLockShared IoCreateDevice IoDeleteDevice
    IoAttachDeviceToDeviceStack IoDetachDevice IoAllocateIrp IoFreeIrp
    IofCallDriver IofCompleteRequest IoMarkIrpPending IoAllocateMdl
    IoFreeMdl MmBuildMdlForNonPagedPool IoCreateSymbolicLink
    IoDeleteSymbolicLink IoAllocateWorkItem IoQueueWorkItem IoFreeWorkItem
    IoOpenDeviceRegistryKey ZwCreateKey ZwOpenKey ZwClose ZwSetValueKey
    ZwQueryValueKey ZwQueryKey ZwEnumerateKey ZwEnumerateValueKey
    ZwDeleteKey ZwDeleteValueKey ZwFlushKey ZwLoadKey ZwUnloadKey
    RtlCreateRegistryKey RtlWriteRegistryValue RtlQueryRegistryValues
    RtlGetVersion RtlCompareUnicodeString RtlEqualUnicodeString
    RtlHashUnicodeString RtlSecureZeroMemory __C_specific_handler
    __chkstk __security_cookie __security_check_cookie EtwRegister
    EtwWrite WmiTraceMessage READ_PORT_UCHAR WRITE_PORT_UCHAR
    READ_PORT_ULONG WRITE_PORT_ULONG HalGetBusDataByOffset
    HalSetBusDataByOffset WdfVersionBind WdfVersionUnbind
    WdfVersionBindClass WdfVersionUnbindClass WdfLdrQueryInterface
    NdisRegisterMiniportDriver NdisMSetMiniportAttributes
    NdisMIndicateReceiveNetBufferLists NdisMSendNetBufferListsComplete
    NdisAllocateNetBufferListPool NdisFreeNetBufferListPool
    """.split()
)


class ImportToolError(Exception):
    """Fatal import problem (bad input, missing file, ...)."""


class PeParseError(ImportToolError):
    """Malformed or unsupported PE image."""


class InfParseError(ImportToolError):
    """Malformed INF text."""


# --------------------------------------------------------------------------
# PE32+ import parsing
# --------------------------------------------------------------------------

@dataclass
class ImportedFunction:
    name: str | None  # None for ordinal imports
    ordinal: int | None
    hint: int | None

    def label(self) -> str:
        if self.name is not None:
            return self.name
        return f"ordinal:{self.ordinal}"


@dataclass
class ImportedDll:
    name: str
    functions: list[ImportedFunction] = field(default_factory=list)


@dataclass
class PeInfo:
    machine: int
    subsystem: int
    entry_point_rva: int
    image_base: int
    size_of_image: int
    sections: list[str]
    imports: list[ImportedDll]


def _u16(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 2 > len(data):
        raise PeParseError(f"truncated PE: {what}@{off:#x} beyond EOF")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 4 > len(data):
        raise PeParseError(f"truncated PE: {what}@{off:#x} beyond EOF")
    return struct.unpack_from("<I", data, off)[0]


def _u64(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 8 > len(data):
        raise PeParseError(f"truncated PE: {what}@{off:#x} beyond EOF")
    return struct.unpack_from("<Q", data, off)[0]


def _read_cstr(data: bytes, off: int, what: str, limit: int = 4096) -> str:
    if off < 0 or off >= len(data):
        raise PeParseError(f"{what} string @{off:#x} beyond EOF")
    end = data.find(b"\x00", off, off + limit)
    if end < 0:
        raise PeParseError(f"{what} string @{off:#x} is not NUL-terminated")
    return data[off:end].decode("latin-1")


def parse_pe_imports(data: bytes) -> PeInfo:
    """Parse a PE32+ (x64) image's import table. Raises PeParseError."""
    if len(data) < 0x40 or data[0:2] != b"MZ":
        raise PeParseError("not a PE image (missing MZ signature)")
    e_lfanew = _u32(data, 0x3C, "e_lfanew")
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise PeParseError("not a PE image (missing PE signature)")
    coff = e_lfanew + 4
    machine = _u16(data, coff, "machine")
    num_sections = _u16(data, coff + 2, "section count")
    opt_size = _u16(data, coff + 16, "optional header size")
    opt = coff + 20
    magic = _u16(data, opt, "optional header magic")
    if magic != 0x20B:
        raise PeParseError(
            f"unsupported optional-header magic {magic:#x}: expected PE32+ "
            "(0x20b); Windows x64 drivers are PE32+"
        )
    entry_point_rva = _u32(data, opt + 16, "entry point")
    image_base = _u64(data, opt + 24, "image base")
    size_of_image = _u32(data, opt + 56, "size of image")
    subsystem = _u16(data, opt + 68, "subsystem")
    num_dirs = _u32(data, opt + 108, "number of data directories")
    import_rva = import_size = 0
    if num_dirs > 1:
        dirs = opt + 112
        import_rva = _u32(data, dirs + 8, "import directory RVA")
        import_size = _u32(data, dirs + 12, "import directory size")
    _ = import_size

    section_table = opt + opt_size
    sections: list[tuple[str, int, int, int, int]] = []  # name, vsize, va, rawsize, rawptr
    section_names: list[str] = []
    for i in range(num_sections):
        base = section_table + i * 40
        raw_name = data[base:base + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("latin-1", "replace")
        vsize = _u32(data, base + 8, "section virtual size")
        va = _u32(data, base + 12, "section VA")
        rawsize = _u32(data, base + 16, "section raw size")
        rawptr = _u32(data, base + 20, "section raw ptr")
        sections.append((name, vsize, va, rawsize, rawptr))
        section_names.append(name)

    def rva_to_off(rva: int, what: str) -> int:
        for _name, vsize, va, rawsize, rawptr in sections:
            span = max(vsize, rawsize)
            if va <= rva < va + span:
                off = rawptr + (rva - va)
                if off >= len(data):
                    raise PeParseError(f"{what} RVA {rva:#x} maps past EOF")
                return off
        if rva < len(data):
            # Headers region (import data is virtually never here, but be lax).
            return rva
        raise PeParseError(f"{what} RVA {rva:#x} not covered by any section")

    imports: list[ImportedDll] = []
    if import_rva:
        desc_off = rva_to_off(import_rva, "import directory")
        for idx in range(512):
            base = desc_off + idx * 20
            orig_first_thunk = _u32(data, base, "import descriptor")
            _timestamp = _u32(data, base + 4, "import descriptor")
            _fwd = _u32(data, base + 8, "import descriptor")
            name_rva = _u32(data, base + 12, "import descriptor name")
            first_thunk = _u32(data, base + 16, "import descriptor")
            _ = (_timestamp, _fwd)
            if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                break
            dll_name = _read_cstr(
                data, rva_to_off(name_rva, "import DLL name"), "import DLL name"
            )
            thunk_rva = orig_first_thunk or first_thunk
            functions: list[ImportedFunction] = []
            if thunk_rva:
                thunk_off = rva_to_off(thunk_rva, "import thunk array")
                for t in range(8192):
                    val = _u64(data, thunk_off + t * 8, "import thunk")
                    if val == 0:
                        break
                    if val & (1 << 63):
                        functions.append(
                            ImportedFunction(None, val & 0xFFFF, None)
                        )
                    else:
                        hn_off = rva_to_off(val & 0x7FFF_FFFF, "hint/name")
                        hint = _u16(data, hn_off, "import hint")
                        fname = _read_cstr(data, hn_off + 2, "import function name")
                        functions.append(ImportedFunction(fname, None, hint))
                else:
                    raise PeParseError(f"import thunk array for {dll_name} never terminates")
            imports.append(ImportedDll(dll_name, functions))
        else:
            raise PeParseError("import descriptor array never terminates")

    return PeInfo(
        machine=machine,
        subsystem=subsystem,
        entry_point_rva=entry_point_rva,
        image_base=image_base,
        size_of_image=size_of_image,
        sections=section_names,
        imports=imports,
    )


_DLL_STACKS = {
    "ntoskrnl.exe": STACK_CORE,
    "ntkrnlmp.exe": STACK_CORE,
    "ntkrpamp.exe": STACK_CORE,
    "hal.dll": STACK_CORE,
    "ndis.sys": STACK_NDIS,
    "wdfldr.sys": STACK_WDFLDR,
    "portcls.sys": STACK_PORTCLS,
    "ks.sys": STACK_PORTCLS,
    "dxgkrnl.sys": STACK_DXGKRNL,
}

_FUNC_PREFIX_STACKS = [
    ("Wdf", STACK_WDFLDR),
    ("Ndis", STACK_NDIS),
    ("Pc", STACK_PORTCLS),
    ("Portcls", STACK_PORTCLS),
    ("Dxgk", STACK_DXGKRNL),
    ("D3DKM", STACK_DXGKRNL),
]


def classify_dll_stack(dll_name: str, functions: list[ImportedFunction]) -> str:
    """Map an imported DLL to the shim stack that must provide it."""
    lowered = dll_name.lower()
    if lowered in _DLL_STACKS:
        return _DLL_STACKS[lowered]
    for prefix, stack in _FUNC_PREFIX_STACKS:
        if any(f.name and f.name.startswith(prefix) for f in functions):
            return stack
    return f"other:{dll_name}"


def load_supported_exports(script_path: Path | None = None) -> tuple[set[str], str]:
    """Supported shim exports: live catalog when run inside the HuesOS
    checkout, embedded snapshot otherwise."""
    candidates: list[Path] = []
    if script_path is not None:
        candidates.append(
            script_path.resolve().parent.parent
            / "crates" / "huesos-win-sys" / "src" / "lib.rs"
        )
    candidates.append(
        Path.cwd() / "crates" / "huesos-win-sys" / "src" / "lib.rs"
    )
    for cand in candidates:
        try:
            text = cand.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            continue
        start = text.find("PHASE1_KERNEL_EXPORTS")
        if start < 0:
            continue
        end = text.find("\n];", start)
        block = text[start:end if end > start else len(text)]
        names = set(re.findall(r'name:\s*"([^"]+)"', block))
        if len(names) >= 50:
            return names, f"live catalog ({cand})"
    return set(SUPPORTED_EXPORTS_SNAPSHOT), "embedded snapshot (Phase 4)"


def missing_apis(
    pe: PeInfo, supported: set[str]
) -> tuple[dict[str, list[str]], list[str]]:
    """(missing-by-dll for core/wdfldr stacks, required stack list)."""
    missing: dict[str, list[str]] = {}
    stacks: list[str] = []
    for dll in pe.imports:
        stack = classify_dll_stack(dll.name, dll.functions)
        if stack not in stacks:
            stacks.append(stack)
        if stack in (STACK_CORE, STACK_WDFLDR):
            absent = [
                f.label() for f in dll.functions if f.label() not in supported
            ]
            if absent:
                missing[dll.name] = absent
    return missing, stacks


# --------------------------------------------------------------------------
# INF parsing (generic grammar)
# --------------------------------------------------------------------------

@dataclass
class InfEntry:
    key: str | None  # None when the line has no '='
    fields: list[str]
    lineno: int


@dataclass
class InfSection:
    name: str  # original case as first declared
    entries: list[InfEntry] = field(default_factory=list)


@dataclass
class InfDocument:
    source_name: str
    sections: dict[str, InfSection] = field(default_factory=dict)  # lower-name -> section
    strings: dict[str, str] = field(default_factory=dict)  # lower-key -> raw value
    warnings: list[str] = field(default_factory=list)


def decode_inf_bytes(raw: bytes) -> str:
    """INF files are frequently UTF-16LE; accept BOM'd UTF-16 and UTF-8."""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252")


def _strip_inf_comment(line: str) -> str:
    in_quote = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == '"':
            if in_quote and i + 1 < len(line) and line[i + 1] == '"':
                i += 2
                continue
            in_quote = not in_quote
        elif ch == ";" and not in_quote:
            return line[:i]
        i += 1
    return line


def split_inf_fields(text: str) -> list[str]:
    """Split an INF entry RHS on commas outside quotes; unquote fields."""
    fields: list[str] = []
    cur: list[str] = []
    in_quote = False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == '"':
            if in_quote and i + 1 < len(text) and text[i + 1] == '"':
                cur.append('"')
                i += 2
                continue
            in_quote = not in_quote
            i += 1
            continue
        if ch == "," and not in_quote:
            fields.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    fields.append("".join(cur).strip())
    return fields


def _find_unquoted(text: str, needle: str) -> int:
    in_quote = False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == '"':
            in_quote = not in_quote
        elif ch == needle and not in_quote:
            return i
        i += 1
    return -1


def parse_inf(text: str, source_name: str = "<inf>") -> InfDocument:
    """Parse INF text into sections/entries (strings not yet substituted)."""
    doc = InfDocument(source_name=source_name)
    current: InfSection | None = None
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = _strip_inf_comment(raw_line).strip()
        if not line:
            continue
        if line.startswith("["):
            close = line.find("]")
            if close < 0:
                raise InfParseError(f"{source_name}:{lineno}: unterminated section header")
            name = line[1:close].strip()
            if not name:
                raise InfParseError(f"{source_name}:{lineno}: empty section name")
            key = name.lower()
            section = doc.sections.get(key)
            if section is None:
                section = InfSection(name=name)
                doc.sections[key] = section
            current = section
            continue
        if current is None:
            doc.warnings.append(
                f"{source_name}:{lineno}: entry outside any section skipped: {line[:60]!r}"
            )
            continue
        eq = _find_unquoted(line, "=")
        if eq >= 0:
            key_part = line[:eq].strip()
            if len(key_part) >= 2 and key_part.startswith('"') and key_part.endswith('"'):
                key_part = key_part[1:-1]
            entry_key: str | None = key_part
            rhs = line[eq + 1:]
            fields = split_inf_fields(rhs) if rhs.strip() else []
        else:
            entry_key = None
            fields = split_inf_fields(line)
        current.entries.append(InfEntry(entry_key, fields, lineno))

    strings_section = doc.sections.get("strings")
    if strings_section is not None:
        for entry in strings_section.entries:
            if entry.key is not None and entry.fields:
                doc.strings.setdefault(entry.key.lower(), entry.fields[0])
    return doc


_STR_REF_RE = re.compile(r"%([^%]+)%")


def resolve_inf_strings(doc: InfDocument) -> None:
    """Substitute %key% in entry keys/fields using [Strings] (recursive,
    depth-capped). Pure-numeric %NN% dir macros are left untouched."""
    warned: set[str] = set()

    def resolve(value: str, depth: int) -> str:
        if depth > 8 or "%" not in value:
            return value
        sentinel = "\x00"
        text = value.replace("%%", sentinel)

        def repl(match: re.Match[str]) -> str:
            token = match.group(1)
            if token.isdigit():
                return match.group(0)  # %12% style dir macro: keep verbatim
            found = doc.strings.get(token.lower())
            if found is None:
                if token.lower() not in warned:
                    warned.add(token.lower())
                    doc.warnings.append(
                        f"{doc.source_name}: unresolved string %{token}% kept verbatim"
                    )
                return match.group(0)
            return resolve(found, depth + 1)

        return _STR_REF_RE.sub(repl, text).replace(sentinel, "%")

    for section in doc.sections.values():
        if section.name.lower() == "strings":
            continue
        for entry in section.entries:
            if entry.key is not None:
                entry.key = resolve(entry.key, 0)
            entry.fields = [resolve(f, 0) for f in entry.fields]


def section_entries(doc: InfDocument, name: str) -> list[InfEntry]:
    section = doc.sections.get(name.lower())
    return section.entries if section else []


def sections_matching(doc: InfDocument, base: str) -> list[InfSection]:
    """`base` plus arch/qualifier variants (`base.NTamd64`, ...)."""
    lowered = base.lower()
    out = []
    for key, section in doc.sections.items():
        if key == lowered or key.startswith(lowered + "."):
            out.append(section)
    return out


def parse_inf_int(token: str, default: int = 0) -> int:
    token = token.strip()
    if not token:
        return default
    try:
        return int(token, 0)
    except ValueError:
        return default


def _entry_field(entry: InfEntry, idx: int) -> str:
    return entry.fields[idx] if idx < len(entry.fields) else ""


# --- semantic extraction ---------------------------------------------------

@dataclass
class PciHardwareId:
    raw: str
    vendor_id: int | None = None
    device_id: int | None = None
    subvendor_id: int | None = None
    subdevice_id: int | None = None
    revision: int | None = None
    class_code: int | None = None  # CC_xxxxxx (base<<16 | sub<<8 | prog-if)

    def to_json(self) -> dict:
        def hx(v: int | None) -> str | None:
            return f"0x{v:04X}" if v is not None else None

        return {
            "raw": self.raw,
            "vendor_id": hx(self.vendor_id),
            "device_id": hx(self.device_id),
            "subvendor_id": hx(self.subvendor_id),
            "subdevice_id": hx(self.subdevice_id),
            "revision": hx(self.revision)
            if self.revision is None
            else f"0x{self.revision:02X}",
            "class_code": f"0x{self.class_code:06X}"
            if self.class_code is not None
            else None,
        }


_HW_ID_PATTERNS = [
    ("vendor_id", r"VEN_([0-9A-Fa-f]{4})"),
    ("device_id", r"DEV_([0-9A-Fa-f]{4})"),
    ("subvendor_id", r"SUBSYS_([0-9A-Fa-f]{4})[0-9A-Fa-f]{4}"),
    ("subdevice_id", r"SUBSYS_[0-9A-Fa-f]{4}([0-9A-Fa-f]{4})"),
    ("revision", r"REV_([0-9A-Fa-f]{2})"),
    ("class_code", r"CC_([0-9A-Fa-f]{6})"),
]


def parse_hardware_id(raw: str) -> PciHardwareId:
    parsed = PciHardwareId(raw=raw.strip())
    for attr, pattern in _HW_ID_PATTERNS:
        m = re.search(pattern, raw, re.IGNORECASE)
        if m:
            setattr(parsed, attr, int(m.group(1), 16))
    return parsed


@dataclass
class InfModel:
    description: str
    install_section: str
    hardware_ids: list[PciHardwareId]
    compat_ids: list[str]
    exclude_section: str | None


def parse_version_section(doc: InfDocument) -> dict:
    version: dict = {
        "class": None,
        "class_guid": None,
        "provider": None,
        "driver_ver": None,
        "catalog_file": None,
        "signature": None,
    }
    for entry in section_entries(doc, "Version"):
        key = (entry.key or "").lower()
        value = _entry_field(entry, 0)
        if key == "class":
            version["class"] = value or None
        elif key == "classguid":
            version["class_guid"] = value or None
        elif key == "provider":
            version["provider"] = value or None
        elif key == "driverver":
            parts = [f for f in entry.fields if f]
            version["driver_ver"] = {
                "date": parts[0] if len(parts) > 0 else None,
                "version": parts[1] if len(parts) > 1 else None,
            }
        elif key == "catalogfile":
            version["catalog_file"] = value or None
        elif key == "signature":
            version["signature"] = value or None
    if version["class"] is None:
        doc.warnings.append(f"{doc.source_name}: [Version] has no Class= entry")
    return version


def parse_models(doc: InfDocument) -> list[InfModel]:
    models: list[InfModel] = []
    for entry in section_entries(doc, "Manufacturer"):
        if not entry.fields:
            continue
        models_section_name = entry.fields[0].strip()
        # The models section itself may carry arch qualifiers
        # ([Models.NTamd64]); gather every variant.
        model_sections = [
            s for s in sections_matching(doc, models_section_name)
            if not s.name.lower().endswith(".services")
        ]
        model_entries = [e for s in model_sections for e in s.entries]
        for m_entry in model_entries:
            if m_entry.key is None or not m_entry.fields:
                continue
            hw_ids: list[PciHardwareId] = []
            exclude: str | None = None
            for token in m_entry.fields[1:]:
                token = token.strip()
                if not token:
                    continue
                upper = token.upper()
                if (
                    "\\" in token
                    or upper.startswith(("PCI\\", "USB\\", "ACPI\\", "HID\\", "*"))
                ):
                    hw_ids.append(parse_hardware_id(token))
                else:
                    exclude = token
            models.append(
                InfModel(
                    description=m_entry.key,
                    install_section=m_entry.fields[0].strip(),
                    hardware_ids=hw_ids,
                    compat_ids=[h.raw for h in hw_ids[1:]],
                    exclude_section=exclude,
                )
            )
    return models


KNOWN_INSTALL_DIRECTIVES = {
    "copyfiles", "addreg", "delreg", "addservice", "copyinf", "renamefiles",
    "delfiles", "updateinis", "registerdlls", "bitreg", "addinterface",
    "delinterface", "renamedirs", "deldirs", "addobject", "delobject",
    "requiresproperty", "installneedsrestart",
}


def install_sections(doc: InfDocument, install_full_names: list[str]) -> list[InfSection]:
    """All sections belonging to the given install sections: the section
    itself plus qualifier variants (`.NTamd64`, `.HW`, `.Services`, ...)."""
    out: list[InfSection] = []
    for full in install_full_names:
        lowered = full.lower()
        for key, section in doc.sections.items():
            if key == lowered or key.startswith(lowered + "."):
                out.append(section)
    return out


def collect_directive_refs(
    doc: InfDocument, install_full_names: list[str]
) -> dict[str, list[str]]:
    """Directive -> referenced section names, gathered from all arch
    variants of the install sections (deduped, order preserved)."""
    refs: dict[str, list[str]] = {}
    seen_pairs: set[tuple[str, str]] = set()
    for section in install_sections(doc, install_full_names):
        if section.name.lower().endswith(".services"):
            continue  # AddService handled semantically by parse_services
        for entry in section.entries:
            if entry.key is None:
                continue
            directive = entry.key.lower()
            if directive not in KNOWN_INSTALL_DIRECTIVES or directive == "addservice":
                continue
            for token in entry.fields:
                token = token.strip()
                if not token or token.startswith("@"):
                    continue
                # CopyFiles copy-sections and AddReg sections are plain
                # names; flag fields are numeric — keep only name-like
                # tokens that look like section names.
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]*", token):
                    pair = (directive, token.lower())
                    if pair not in seen_pairs:
                        seen_pairs.add(pair)
                        refs.setdefault(directive, []).append(token)
    return refs


def parse_destination_dirs(doc: InfDocument) -> dict[str, dict]:
    dest: dict[str, dict] = {}
    for entry in section_entries(doc, "DestinationDirs"):
        dir_id = parse_inf_int(_entry_field(entry, 0), -1)
        subdir = _entry_field(entry, 1) or None
        key = (entry.key or "DefaultDestDir").lower()
        dest[key] = {"dir_id": dir_id if dir_id >= 0 else None, "subdir": subdir}
    return dest


@dataclass
class DeclaredFile:
    name: str  # as declared (may contain a relative path)
    basename: str
    dest_dir_id: int | None
    dest_subdir: str | None
    role: str  # sys | firmware | other
    source_section: str


def classify_declared_file(name: str) -> str:
    suffix = Path(name.replace("\\", "/")).suffix.lower()
    if suffix == ".sys":
        return "sys"
    if suffix in FIRMWARE_SUFFIXES:
        return "firmware"
    if suffix in (".inf", ".cat", ""):
        return "other"
    return "firmware" if suffix not in (".dll", ".exe") else "other"


def parse_copy_files(
    doc: InfDocument, refs: dict[str, list[str]], dest_dirs: dict[str, dict]
) -> list[DeclaredFile]:
    declared: list[DeclaredFile] = []
    seen: set[tuple[str, str]] = set()
    for section_name in refs.get("copyfiles", []):
        default_dest = dest_dirs.get("defaultdestdir")
        section_dest = dest_dirs.get(section_name.lower())
        for entry in section_entries(doc, section_name):
            fields = entry.fields if entry.key is None else [entry.key, *entry.fields]
            if not fields or not fields[0].strip():
                continue
            fname = fields[0].strip()
            dir_token = fields[2].strip() if len(fields) > 2 else ""
            dir_id = parse_inf_int(dir_token, -1) if dir_token else -1
            if dir_id < 0:
                chosen = section_dest or default_dest
            else:
                chosen = {"dir_id": dir_id, "subdir": fields[3].strip() or None} \
                    if len(fields) > 3 else {"dir_id": dir_id, "subdir": None}
            basename = fname.replace("\\", "/").rstrip("/").split("/")[-1]
            dedupe_key = (basename.lower(), section_name.lower())
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            declared.append(
                DeclaredFile(
                    name=fname,
                    basename=basename,
                    dest_dir_id=chosen["dir_id"] if chosen else None,
                    dest_subdir=chosen["subdir"] if chosen else None,
                    role=classify_declared_file(basename),
                    source_section=section_name,
                )
            )
    return declared


def _decode_addreg_value(
    reg_type: int, flags: int, value_fields: list[str], warnings: list[str], where: str
) -> bytes:
    """Decode AddReg value fields into the raw registry data bytes."""
    if flags & FLG_ADDREG_BIN_TYPE or reg_type in (REG_BINARY, REG_DWORD_BIG_ENDIAN, REG_NONE):
        # Binary-style fields: comma-separated hex bytes (%00, 0x1F, FF).
        if reg_type == REG_DWORD_BIG_ENDIAN and not (flags & FLG_ADDREG_BIN_TYPE):
            raw = parse_inf_int(value_fields[0]) if value_fields else 0
            return struct.pack(">I", raw & 0xFFFF_FFFF)
        out = bytearray()
        for token in value_fields:
            token = token.strip().lstrip("%")
            if not token:
                continue
            try:
                out.append(int(token, 0) & 0xFF)
            except ValueError:
                warnings.append(f"{where}: non-hex binary token {token!r} skipped")
        return bytes(out)
    if reg_type == REG_DWORD:
        raw = parse_inf_int(value_fields[0]) if value_fields else 0
        return struct.pack("<I", raw & 0xFFFF_FFFF)
    if reg_type in (REG_SZ, REG_EXPAND_SZ):
        text = value_fields[0] if value_fields else ""
        return (text + "\x00").encode("utf-16-le")
    if reg_type == REG_MULTI_SZ:
        parts = [f for f in value_fields if f != ""]
        text = "\x00".join(parts) + ("\x00\x00" if parts else "\x00")
        return text.encode("utf-16-le")
    warnings.append(f"{where}: unsupported AddReg type {REG_TYPE_NAMES.get(reg_type, reg_type)}")
    joined = ",".join(value_fields)
    return joined.encode("utf-16-le", "replace")


@dataclass
class SeedRecord:
    subkey: str  # relative to the service key ("" = the service key itself)
    name: str  # "" = default value
    reg_type: int
    data: bytes
    unsupported_in_jail: bool


def _seed_supported(reg_type: int) -> bool:
    # Phase 2 jail mapping (advapi32-compatible): MULTI/EXPAND writes are
    # STATUS_NOT_SUPPORTED; LINK/NONE likewise outside the mapping.
    return reg_type in (REG_SZ, REG_BINARY, REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_QWORD)


def _relative_service_subkey(path: str, service_names: set[str]) -> str | None:
    """Map a full HKLM services path to a jail-relative subkey, if inside
    this driver's own service subtree."""
    normalized = path.replace("/", "\\").strip("\\")
    upper = normalized.upper()
    for svc in service_names:
        prefix = f"SYSTEM\\CURRENTCONTROLSET\\SERVICES\\{svc.upper()}"
        if upper == prefix:
            return ""
        if upper.startswith(prefix + "\\"):
            return normalized[len(prefix) + 1:]
    return None


def parse_addreg_section(
    doc: InfDocument,
    section_name: str,
    service_names: set[str],
    *,
    service_relative: bool,
) -> tuple[list[SeedRecord], list[dict], list[str], list[dict]]:
    """Parse one AddReg section.

    Returns (seeds, deletions, keys_only_paths, outside_jail_refs).
    Format A (service-relative): ``subkey, name, flags, value...``
    Format B (full path): ``hive-root, subkey, name, flags, value...``
    """
    seeds: list[SeedRecord] = []
    deletions: list[dict] = []
    keys_only: list[str] = []
    outside: list[dict] = []
    section = doc.sections.get(section_name.lower())
    if section is None:
        doc.warnings.append(f"{doc.source_name}: AddReg section [{section_name}] not found")
        return seeds, deletions, keys_only, outside

    for entry in section.entries:
        raw_fields = entry.fields
        # Reassemble positional fields: key-part is field 0 in INF grammar
        # when the line used '=' (e.g. `HKLM,System\...\Name,0,...` has no
        # key part — the line starts directly with fields). INF AddReg
        # lines normally have NO '='; when present, key is field 0.
        if entry.key is not None:
            fields = [entry.key, *raw_fields]
        else:
            fields = list(raw_fields)
        if not fields:
            continue
        # Hive root may be symbolic (HKLM) or numeric (0x80000002).
        symbolic_roots = {"HKLM": HKLM, "HKCU": HKCU, "HKCR": HKCR, "HKU": HKU, "HKPD": HKPD}
        first_as_int = symbolic_roots.get(fields[0].strip().upper())
        if first_as_int is None:
            numeric = parse_inf_int(fields[0], -1)
            first_as_int = numeric if numeric in HIVE_ROOTS else -1
        full_path_form = first_as_int in HIVE_ROOTS
        if full_path_form:
            root_name = {HKLM: "HKLM", HKCU: "HKCU", HKCR: "HKCR", HKU: "HKU", HKPD: "HKPD"}[
                first_as_int
            ]
            subkey = fields[1] if len(fields) > 1 else ""
            value_name = fields[2] if len(fields) > 2 else ""
            flags = parse_inf_int(fields[3]) if len(fields) > 3 else 0
            value_fields = fields[4:]
            full_path = f"{root_name}\\{subkey}"
        elif service_relative:
            subkey = fields[0]
            value_name = fields[1] if len(fields) > 1 else ""
            flags = parse_inf_int(fields[2]) if len(fields) > 2 else 0
            value_fields = fields[3:]
            full_path = subkey
        else:
            doc.warnings.append(
                f"{doc.source_name}: [{section_name}]:{entry.lineno}: "
                "AddReg entry without hive root outside service context skipped"
            )
            continue

        type_code = (flags >> 16) & 0xFFFF
        reg_type = ADDREG_TYPE_MAP.get(type_code, REG_SZ)
        if type_code not in ADDREG_TYPE_MAP:
            doc.warnings.append(
                f"{doc.source_name}: [{section_name}]:{entry.lineno}: "
                f"unknown AddReg type code {type_code:#x}, assuming REG_SZ"
            )

        # Resolve the jail-relative seed subkey.
        seed_subkey: str | None
        if full_path_form:
            if first_as_int != HKLM:
                outside.append({"path": full_path, "name": value_name, "reason": "non-HKLM root"})
                continue
            seed_subkey = _relative_service_subkey(subkey, service_names)
            if seed_subkey is None and "DEVICE PARAMETERS" in subkey.upper() \
                    and "\\ENUM\\" in ("\\" + subkey.upper() + "\\"):
                seed_subkey = "Device Parameters"
        else:
            seed_subkey = subkey

        where = f"{doc.source_name}: [{section_name}]:{entry.lineno}"
        if flags & FLG_ADDREG_DELVAL:
            deletions.append(
                {"subkey": seed_subkey if seed_subkey is not None else subkey,
                 "name": value_name, "full_path": full_path}
            )
            continue
        if flags & FLG_ADDREG_KEYONLY:
            keys_only.append(full_path)
            continue
        if seed_subkey is None:
            outside.append({"path": full_path, "name": value_name,
                            "reason": "outside driver jail subtree"})
            continue
        data = _decode_addreg_value(reg_type, flags, value_fields, doc.warnings, where)
        seeds.append(
            SeedRecord(
                subkey=seed_subkey,
                name=value_name,
                reg_type=reg_type,
                data=data,
                unsupported_in_jail=not _seed_supported(reg_type),
            )
        )
    return seeds, deletions, keys_only, outside


@dataclass
class ServiceDef:
    name: str
    flags: int
    service_type: int
    start_type: int
    error_control: int
    binary: str | None
    load_order_group: str | None
    dependencies: list[str]
    addreg_section: str | None
    extra_fields: list[str]


def parse_services(doc: InfDocument, install_full_names: list[str]) -> list[ServiceDef]:
    services: list[ServiceDef] = []
    seen: set[str] = set()
    wanted: set[str] = set()
    for full in install_full_names:
        lowered = full.lower()
        if lowered + ".services" in doc.sections:
            wanted.add(lowered + ".services")
        for key in doc.sections:
            if key.startswith(lowered + ".") and key.endswith(".services"):
                wanted.add(key)
    for key in doc.sections:
        if key not in wanted:
            continue
        section = doc.sections[key]
        for entry in section.entries:
            if entry.key is None or (entry.key or "").lower() != "addservice":
                continue
            fields = entry.fields
            if not fields:
                continue
            name = fields[0].strip()
            if name.lower() in seen:
                continue
            seen.add(name.lower())
            # Fields after LoadOrderGroup: dependencies..., AddReg section?,
            # EventLog section? — the first token naming an existing
            # section is the AddReg section; tokens after it are ignored.
            dependencies: list[str] = []
            addreg_section: str | None = None
            for token in fields[7:]:
                token = token.strip()
                if not token:
                    continue
                if addreg_section is None and token.lower() in doc.sections:
                    addreg_section = token
                elif addreg_section is None:
                    dependencies.append(token)
            services.append(
                ServiceDef(
                    name=name,
                    flags=parse_inf_int(_entry_field(entry, 1)),
                    service_type=parse_inf_int(_entry_field(entry, 2)),
                    start_type=parse_inf_int(_entry_field(entry, 3)),
                    error_control=parse_inf_int(_entry_field(entry, 4)),
                    binary=_entry_field(entry, 5).strip() or None,
                    load_order_group=_entry_field(entry, 6).strip() or None,
                    dependencies=dependencies,
                    addreg_section=addreg_section,
                    extra_fields=fields,
                )
            )
    return services


def parse_source_disks(doc: InfDocument) -> dict[str, dict]:
    disks: dict[str, dict] = {}
    for entry in section_entries(doc, "SourceDisksFiles"):
        fields = entry.fields if entry.key is None else [entry.key, *entry.fields]
        if not fields:
            continue
        fname = fields[0].strip()
        disks[fname.lower()] = {
            "checksum": _entry_field_raw(fields, 1),
            "size": parse_inf_int(_entry_field_raw(fields, 2), -1) or None,
            "tag_or_cab": _entry_field_raw(fields, 4),
            "disk_id": parse_inf_int(_entry_field_raw(fields, 5), -1) or None,
            "subdir": _entry_field_raw(fields, 6),
        }
    return disks


def _entry_field_raw(fields: list[str], idx: int) -> str:
    return fields[idx] if idx < len(fields) else ""


def native_preferred_reason(hw_ids: list[PciHardwareId]) -> str | None:
    """Mandatory native > win-sys check. Returns a reason when a native
    HuesOS host already owns this device class/ID, else None."""
    for hw in hw_ids:
        if (
            hw.vendor_id is not None
            and hw.device_id is not None
            and (hw.vendor_id, hw.device_id) in NATIVE_FIRST_PCI_IDS
        ):
            return NATIVE_FIRST_PCI_IDS[(hw.vendor_id, hw.device_id)]
        if hw.class_code is not None:
            base_class = (hw.class_code >> 16) & 0xFF
            sub_class = (hw.class_code >> 8) & 0xFF
            if base_class == 0x0C and sub_class == 0x03:
                return "USB host controller (class 0C03): stays native"
            if base_class == 0x01 and sub_class == 0x08 and ((hw.class_code >> 0) & 0xFF) == 0x02:
                return "NVMe controller (class 010802): stays native"
    return None


# --------------------------------------------------------------------------
# Bundle building
# --------------------------------------------------------------------------

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sanitize_driver_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_\-]+", "-", raw.strip()).strip("-").lower()
    if not cleaned:
        cleaned = "driver"
    if cleaned[0].isdigit():
        cleaned = "drv-" + cleaned
    return cleaned[:48].rstrip("-") or "driver"


def guess_driver_class(
    version: dict, stacks: list[str], service: ServiceDef | None
) -> str:
    guid = (version.get("class_guid") or "").upper()
    if guid in CLASS_GUID_TO_DRIVER_CLASS:
        return CLASS_GUID_TO_DRIVER_CLASS[guid]
    class_name = (version.get("class") or "").strip().lower()
    if class_name in ("net", "nettrans", "network"):
        return "net"
    if class_name in ("media", "audio"):
        return "audio"
    if class_name in ("display",):
        return "display"
    if STACK_NDIS in stacks:
        return "net"
    if STACK_PORTCLS in stacks:
        return "audio"
    if STACK_DXGKRNL in stacks:
        return "display"
    _ = service
    return "other"


def find_declared_file(inf_dir: Path, declared_name: str) -> Path | None:
    """Locate a CopyFiles-declared file near the INF (exact, then basename
    search one level of subdirectories)."""
    rel = declared_name.replace("\\", "/")
    direct = inf_dir / rel
    if direct.is_file():
        return direct
    basename = Path(rel).name
    direct2 = inf_dir / basename
    if direct2.is_file():
        return direct2
    for candidate in sorted(inf_dir.rglob(basename)):
        return candidate
    return None


def _hrl_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def render_driver_hrl(manifest: dict) -> str:
    """Render the bundle's driver.hrl in the make_hives-supported subset
    (string/int/bool literals only). manifest.json stays authoritative
    for exact seed bytes; binary seeds render as hex strings."""
    driver = manifest["driver"]
    lines: list[str] = [
        "// Generated by tools/win-drv-import.py — do not edit by hand.",
        "// Source of truth: manifest.json in this bundle (seed bytes,",
        "// SHA-256 pins, import report). Binary registry seeds render",
        "// here as hex strings for audit; exact bytes live in the manifest.",
        "",
        f"hive {driver['id']} {{",
        f'    key "/sys" = "{_hrl_escape(driver["sys_file"])}";',
        '    key "/kind" = "win-sys";',
        f'    key "/class" = "{_hrl_escape(driver["class"])}";',
        f'    key "/sha256" = "{driver["sha256"]}";',
    ]
    for idx, bind in enumerate(manifest["bind"]["pci"]):
        prefix = f"/bind/pci{idx}"
        if bind["vendor_id"]:
            lines.append(f'    key "{prefix}/vendor" = {bind["vendor_id"]};')
        if bind["device_id"]:
            lines.append(f'    key "{prefix}/device" = {bind["device_id"]};')
    service = manifest.get("service")
    if service:
        lines.append("    hive service {")
        lines.append(f'        key "/name" = "{_hrl_escape(service["name"])}";')
        lines.append(f'        key "/type" = {service["type"]};')
        lines.append(f'        key "/start" = {service["start"]};')
        lines.append("    }")
    seeds = [s for s in manifest["seed_values"] if not s["unsupported_in_jail"]]
    if seeds:
        lines.append("    hive seed {")
        for seed in seeds:
            subkey = seed["subkey"].strip("\\").replace("\\", "/")
            name = seed["name"] if seed["name"] else "@"
            path = f"/{subkey}/{name}" if subkey else f"/{name}"
            if seed["reg_type_name"] == "REG_DWORD":
                value = str(struct.unpack("<I", bytes.fromhex(seed["data_hex"])[:4])[0]) \
                    if len(seed["data_hex"]) >= 8 else "0"
                lines.append(f'        key "{_hrl_escape(path)}" = {value};')
            elif seed["reg_type_name"] == "REG_SZ":
                raw = bytes.fromhex(seed["data_hex"])
                text = raw.decode("utf-16-le", "replace").rstrip("\x00")
                lines.append(f'        key "{_hrl_escape(path)}" = "{_hrl_escape(text)}";')
            elif seed["reg_type_name"] == "REG_BINARY":
                lines.append(f"        // {path} (REG_BINARY hex)")
                lines.append(
                    f'        key "{_hrl_escape(path)}" = "{seed["data_hex"]}";'
                )
            else:
                lines.append(f"        // {path} ({seed['reg_type_name']} hex)")
                lines.append(
                    f'        key "{_hrl_escape(path)}" = "{seed["data_hex"]}";'
                )
        lines.append("    }")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


@dataclass
class ImportRequest:
    sys_path: Path | None
    inf_path: Path | None
    out_dir: Path
    force: bool = False
    supported_exports: set[str] = field(default_factory=lambda: set(SUPPORTED_EXPORTS_SNAPSHOT))
    exports_source: str = "embedded snapshot (Phase 4)"


def build_bundle(req: ImportRequest) -> dict:
    """Import one driver into req.out_dir; returns the manifest dict."""
    warnings: list[str] = []

    inf_doc: InfDocument | None = None
    version: dict = {"class": None, "class_guid": None, "provider": None,
                     "driver_ver": None, "catalog_file": None, "signature": None}
    models: list[InfModel] = []
    services: list[ServiceDef] = []
    declared: list[DeclaredFile] = []
    seeds: list[SeedRecord] = []
    deletions: list[dict] = []
    keys_only: list[str] = []
    outside_refs: list[dict] = []
    dest_dirs: dict[str, dict] = {}
    source_disks: dict[str, dict] = {}
    install_fulls: list[str] = []
    directive_refs: dict[str, list[str]] = {}

    if req.inf_path is not None:
        if not req.inf_path.is_file():
            raise ImportToolError(f"INF file not found: {req.inf_path}")
        inf_doc = parse_inf(
            decode_inf_bytes(req.inf_path.read_bytes()),
            source_name=req.inf_path.name,
        )
        resolve_inf_strings(inf_doc)
        warnings.extend(inf_doc.warnings)
        version = parse_version_section(inf_doc)
        models = parse_models(inf_doc)
        install_fulls = []
        for model in models:
            if model.install_section not in install_fulls:
                install_fulls.append(model.install_section)
        if not install_fulls:
            # No [Manufacturer] models: fall back to any *.Services sections
            # so partial INFs still import their service definitions.
            for section in inf_doc.sections.values():
                if section.name.lower().endswith(".services"):
                    install_fulls.append(section.name[: -len(".Services")])
            if not install_fulls:
                warnings.append("INF declares no models; service/copy extraction limited")
        directive_refs = collect_directive_refs(inf_doc, install_fulls)
        dest_dirs = parse_destination_dirs(inf_doc)
        declared = parse_copy_files(inf_doc, directive_refs, dest_dirs)
        services = parse_services(inf_doc, install_fulls)
        service_names = {s.name.lower() for s in services}
        # AddReg seeds: service-parameter sections first (the AddService
        # AddReg-section argument), then install-level AddReg sections.
        addreg_sections: list[tuple[str, bool]] = []
        for svc in services:
            if svc.addreg_section:
                addreg_sections.append((svc.addreg_section, True))
        for name in directive_refs.get("addreg", []):
            addreg_sections.append((name, False))
        seen_sections: set[tuple[str, bool]] = set()
        for section_name, relative in addreg_sections:
            marker = (section_name.lower(), relative)
            if marker in seen_sections:
                continue
            seen_sections.add(marker)
            s, d, k, o = parse_addreg_section(
                inf_doc, section_name, service_names, service_relative=relative
            )
            seeds.extend(s)
            deletions.extend(d)
            keys_only.extend(k)
            outside_refs.extend(o)
        source_disks = parse_source_disks(inf_doc)
        if outside_refs:
            warnings.append(
                f"{len(outside_refs)} registry reference(s) outside the driver "
                "jail subtree recorded but not seeded"
            )

    # --- resolve .sys binaries -------------------------------------------
    inf_dir = req.inf_path.parent if req.inf_path else req.sys_path.parent if req.sys_path else Path(".")
    sys_files: list[Path] = []
    if req.sys_path is not None:
        if not req.sys_path.is_file():
            raise ImportToolError(f"driver binary not found: {req.sys_path}")
        sys_files.append(req.sys_path)
    primary_service = services[0] if services else None
    if primary_service and primary_service.binary:
        binary_name = primary_service.binary.replace("%10%", "").replace("%12%", "")
        binary_name = binary_name.replace("\\", "/").rstrip("/").split("/")[-1]
        located = find_declared_file(inf_dir, binary_name)
        if located is not None and located not in sys_files:
            sys_files.insert(0, located)
    for decl in declared:
        if decl.role == "sys":
            located = find_declared_file(inf_dir, decl.name)
            if located is not None and located not in sys_files:
                sys_files.append(located)
    if not sys_files:
        raise ImportToolError(
            "no .sys binary found (not passed explicitly and none declared "
            "by the INF could be located next to it)"
        )
    primary_sys = sys_files[0]
    if primary_sys.suffix.lower() != ".sys":
        warnings.append(f"primary binary {primary_sys.name} does not have a .sys suffix")

    # --- PE report ---------------------------------------------------------
    pe_data = primary_sys.read_bytes()
    pe = parse_pe_imports(pe_data)
    missing, stacks = missing_apis(pe, req.supported_exports)
    if pe.subsystem != 1:
        warnings.append(
            f"{primary_sys.name}: PE subsystem is {pe.subsystem}, expected 1 "
            "(IMAGE_SUBSYSTEM_NATIVE kernel driver)"
        )

    # --- driver identity ---------------------------------------------------
    raw_id = (primary_service.name if primary_service else None) or primary_sys.stem
    driver_id = sanitize_driver_id(raw_id)
    driver_class = guess_driver_class(version, stacks, primary_service)

    # --- output bundle -------------------------------------------------------
    out_dir = req.out_dir
    if out_dir.exists() and any(out_dir.iterdir()) and not req.force:
        raise ImportToolError(
            f"output directory {out_dir} already exists and is not empty "
            "(use --force to overwrite)"
        )
    if req.force and out_dir.exists():
        shutil.rmtree(out_dir)
    binaries_dir = out_dir / "binaries"
    assets_dir = out_dir / "assets"
    binaries_dir.mkdir(parents=True, exist_ok=True)
    assets_dir.mkdir(parents=True, exist_ok=True)

    files_manifest: list[dict] = []

    def copy_in(src: Path, dest: Path, role: str) -> dict:
        data = src.read_bytes()
        dest.write_bytes(data)
        entry = {
            "path": dest.relative_to(out_dir).as_posix(),
            "role": role,
            "size": len(data),
            "sha256": sha256_hex(data),
        }
        files_manifest.append(entry)
        return entry

    sys_entries: dict[str, dict] = {}
    for sys_path in sys_files:
        entry = copy_in(sys_path, binaries_dir / sys_path.name, "sys")
        sys_entries[sys_path.name.lower()] = entry

    for decl in declared:
        if decl.role != "firmware":
            continue
        located = find_declared_file(inf_dir, decl.name)
        if located is None:
            warnings.append(
                f"declared file {decl.name!r} (from [{decl.source_section}]) "
                "not found next to the INF; not copied"
            )
            continue
        if located.name.lower() in sys_entries:
            continue
        copy_in(located, assets_dir / located.name, "firmware")

    if req.inf_path is not None:
        copy_in(req.inf_path, out_dir / req.inf_path.name, "inf")

    primary_entry = sys_entries.get(primary_sys.name.lower())
    if primary_entry is None:
        raise ImportToolError(f"internal: primary sys {primary_sys.name} not copied")

    pci_binds: list[dict] = []
    acpi_ids: list[str] = []
    seen_hw: set[str] = set()
    for model in models:
        for hw in model.hardware_ids:
            if hw.raw.lower() in seen_hw:
                continue
            seen_hw.add(hw.raw.lower())
            if hw.vendor_id is not None or hw.device_id is not None or hw.class_code is not None:
                pci_binds.append(hw.to_json())
            elif hw.raw.upper().startswith(("ACPI\\", "*")):
                acpi_ids.append(hw.raw)

    manifest: dict = {
        "schema": SCHEMA_VERSION,
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "driver": {
            "id": driver_id,
            "class": driver_class,
            "sys_file": primary_entry["path"],
            "inf_file": req.inf_path.name if req.inf_path else None,
            "sha256": primary_entry["sha256"],
        },
        "files": files_manifest,
        "bind": {
            "pci": pci_binds,
            "acpi_ids": acpi_ids,
            "class_guid": version.get("class_guid"),
            "class_name": version.get("class"),
        },
        "service": None
        if primary_service is None
        else {
            "name": primary_service.name,
            "flags": primary_service.flags,
            "type": primary_service.service_type,
            "start": primary_service.start_type,
            "error_control": primary_service.error_control,
            "binary": primary_service.binary,
            "load_order_group": primary_service.load_order_group,
            "dependencies": primary_service.dependencies,
        },
        "seed_values": [
            {
                "subkey": s.subkey,
                "name": s.name,
                "reg_type": s.reg_type,
                "reg_type_name": REG_TYPE_NAMES.get(s.reg_type, str(s.reg_type)),
                "data_hex": s.data.hex(),
                "unsupported_in_jail": s.unsupported_in_jail,
            }
            for s in seeds
        ],
        "registry_deletions": deletions,
        "registry_keys_only": keys_only,
        "registry_outside_jail": outside_refs,
        "pe": {
            "machine": f"0x{pe.machine:04X}",
            "subsystem": pe.subsystem,
            "is_native_driver_subsystem": pe.subsystem == 1,
            "entry_point_rva": f"0x{pe.entry_point_rva:08X}",
            "image_base": f"0x{pe.image_base:X}",
            "sections": pe.sections,
            "imports": [
                {
                    "dll": dll.name,
                    "stack": classify_dll_stack(dll.name, dll.functions),
                    "functions": [f.label() for f in dll.functions],
                }
                for dll in pe.imports
            ],
            "required_stacks": stacks,
            "missing_apis": missing,
            "exports_source": req.exports_source,
        },
        "inf": {
            "version": version,
            "models": [
                {
                    "description": m.description,
                    "install_section": m.install_section,
                    "hardware_ids": [h.to_json() for h in m.hardware_ids],
                    "exclude_section": m.exclude_section,
                }
                for m in models
            ],
            "declared_files": [
                {
                    "name": d.name,
                    "basename": d.basename,
                    "role": d.role,
                    "dest_dir_id": d.dest_dir_id,
                    "dest_subdir": d.dest_subdir,
                    "source_section": d.source_section,
                }
                for d in declared
            ],
            "source_disks_files": source_disks,
            "destination_dirs": dest_dirs,
            "directive_refs": directive_refs,
            "sections": [s.name for s in (inf_doc.sections.values() if inf_doc else [])],
        },
        "warnings": warnings,
    }
    timestamp = os.environ.get("WIN_DRV_IMPORT_TIMESTAMP")
    if timestamp:
        manifest["generated_at"] = timestamp

    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (out_dir / "driver.hrl").write_text(
        render_driver_hrl(manifest), encoding="utf-8"
    )
    return manifest


# --------------------------------------------------------------------------
# DriverStore scan (Option 2)
# --------------------------------------------------------------------------

@dataclass
class ScanCandidate:
    inf_path: Path
    sys_path: Path | None
    description: str
    pci_ids: list[PciHardwareId]
    native_reason: str | None


def scan_win_store(root: Path) -> list[ScanCandidate]:
    """Read-only walk: pair every .inf with a .sys in the same tree."""
    candidates: list[ScanCandidate] = []
    if not root.is_dir():
        raise ImportToolError(f"scan root is not a directory: {root}")
    for inf_path in sorted(root.rglob("*.inf")) + sorted(root.rglob("*.INF")):
        # rglob is case-sensitive on some filesystems; dedupe below.
        candidates.append(_candidate_for_inf(inf_path))
    # Dedupe (case-variant globs can double-list on case-insensitive FS).
    seen: set[Path] = set()
    unique: list[ScanCandidate] = []
    for cand in candidates:
        key = cand.inf_path.resolve()
        if key in seen:
            continue
        seen.add(key)
        unique.append(cand)
    return unique


def _candidate_for_inf(inf_path: Path) -> ScanCandidate:
    try:
        doc = parse_inf(decode_inf_bytes(inf_path.read_bytes()), source_name=inf_path.name)
        resolve_inf_strings(doc)
    except (OSError, InfParseError, UnicodeDecodeError):
        return ScanCandidate(inf_path, None, inf_path.name, [], None)
    models = parse_models(doc)
    pci_ids: list[PciHardwareId] = []
    for model in models:
        pci_ids.extend(model.hardware_ids)
    services = parse_services(doc, [m.install_section for m in models])
    sys_path: Path | None = None
    wanted: list[str] = []
    if services and services[0].binary:
        wanted.append(
            services[0].binary.replace("%10%", "").replace("%12%", "")
            .replace("\\", "/").rstrip("/").split("/")[-1]
        )
    wanted.append(inf_path.stem + ".sys")
    for name in wanted:
        found = find_declared_file(inf_path.parent, name)
        if found is not None:
            sys_path = found
            break
    if sys_path is None:
        siblings = sorted(inf_path.parent.glob("*.sys")) + sorted(inf_path.parent.glob("*.SYS"))
        if siblings:
            sys_path = siblings[0]
    description = models[0].description if models else inf_path.stem
    return ScanCandidate(
        inf_path=inf_path,
        sys_path=sys_path,
        description=description,
        pci_ids=pci_ids,
        native_reason=native_preferred_reason(pci_ids),
    )


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def print_report(manifest: dict, out_dir: Path) -> None:
    driver = manifest["driver"]
    missing_total = sum(len(v) for v in manifest["pe"]["missing_apis"].values())
    print(f"driver:      {driver['id']} (class {driver['class']})")
    print(f"sys:         {driver['sys_file']} sha256={driver['sha256'][:16]}…")
    print(f"stacks:      {', '.join(manifest['pe']['required_stacks']) or '(none)'}")
    print(f"missing APIs:{missing_total}")
    for dll, funcs in sorted(manifest["pe"]["missing_apis"].items()):
        print(f"  {dll}: {', '.join(funcs[:8])}" + (" …" if len(funcs) > 8 else ""))
    print(f"seeds:       {len(manifest['seed_values'])} registry value(s)")
    print(f"bundle:      {out_dir}")
    for warning in manifest["warnings"]:
        print(f"warning: {warning}")


def _classify_inputs(paths: list[str]) -> tuple[Path | None, Path | None]:
    sys_path: Path | None = None
    inf_path: Path | None = None
    for raw in paths:
        path = Path(raw)
        suffix = path.suffix.lower()
        if suffix == ".sys":
            if sys_path is not None:
                raise ImportToolError("only one .sys may be imported at a time")
            sys_path = path
        elif suffix == ".inf":
            if inf_path is not None:
                raise ImportToolError("only one .inf may be imported at a time")
            inf_path = path
        else:
            raise ImportToolError(f"unsupported input {raw!r} (expected .sys and/or .inf)")
    return sys_path, inf_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Import a Windows .sys driver into a HuesOS sandbox bundle "
        "(Phase 4 import tooling; local files only, no downloads).",
    )
    parser.add_argument("inputs", nargs="*", help=".sys and/or .inf paths (one driver)")
    parser.add_argument("--out", type=Path, default=None,
                        help="bundle output directory (single-driver mode)")
    parser.add_argument("--out-root", type=Path, default=None,
                        help="root directory for scanned bundles (scan mode)")
    parser.add_argument("--scan-win-store", type=Path, default=None,
                        help="read-only scan of a Windows DriverStore/FileRepository tree")
    parser.add_argument("--yes", action="store_true",
                        help="import every eligible scan candidate without prompting")
    parser.add_argument("--force", action="store_true",
                        help="overwrite an existing bundle directory")
    parser.add_argument("--allow-native-overlap", action="store_true",
                        help="also offer devices that have a native HuesOS host")
    args = parser.parse_args(argv)

    supported, exports_source = load_supported_exports(Path(__file__))

    try:
        if args.scan_win_store is not None:
            if args.inputs:
                raise ImportToolError("--scan-win-store cannot be combined with file inputs")
            out_root = args.out_root or Path("win-drivers")
            candidates = scan_win_store(args.scan_win_store)
            eligible = [
                c for c in candidates
                if c.sys_path is not None
                and (args.allow_native_overlap or c.native_reason is None)
            ]
            skipped_native = [
                c for c in candidates
                if c.native_reason is not None and not args.allow_native_overlap
            ]
            for cand in skipped_native:
                print(f"skip (native-first): {cand.description} — {cand.native_reason}")
            imported = 0
            for cand in eligible:
                if not args.yes:
                    answer = input(
                        f"Import {cand.inf_path} ({cand.description})? [y/N] "
                    ).strip().lower()
                    if answer not in ("y", "yes"):
                        print("  declined")
                        continue
                driver_id = sanitize_driver_id(cand.sys_path.stem if cand.sys_path else cand.inf_path.stem)
                manifest = build_bundle(
                    ImportRequest(
                        sys_path=cand.sys_path,
                        inf_path=cand.inf_path,
                        out_dir=out_root / driver_id,
                        force=args.force,
                        supported_exports=supported,
                        exports_source=exports_source,
                    )
                )
                imported += 1
                print_report(manifest, out_root / driver_id)
                print()
            print(f"scan complete: {imported} imported, "
                  f"{len(skipped_native)} skipped (native-first), "
                  f"{len(candidates) - len(eligible) - len(skipped_native)} not importable")
            return 0

        if not args.inputs:
            parser.error("give a .sys/.inf to import, or use --scan-win-store")
        sys_path, inf_path = _classify_inputs(args.inputs)
        out_dir = args.out
        if out_dir is None:
            seed = (sys_path or inf_path)
            stem = seed.stem if seed else "driver"
            out_dir = Path("win-drivers") / sanitize_driver_id(stem)
        manifest = build_bundle(
            ImportRequest(
                sys_path=sys_path,
                inf_path=inf_path,
                out_dir=out_dir,
                force=args.force,
                supported_exports=supported,
                exports_source=exports_source,
            )
        )
        print_report(manifest, out_dir)
        return 0
    except ImportToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
