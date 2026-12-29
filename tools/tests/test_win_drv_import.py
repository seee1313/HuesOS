#!/usr/bin/env python3
"""Tests for tools/win-drv-import.py (Phase 4 import tooling).

Zero proprietary binaries: builds synthetic PE32+ images and INFs in temp
dirs and exercises PE import parsing/classification, INF semantic
extraction (models, CopyFiles, AddReg seeds, AddService), bundle writing
(manifest + .hrl validated against the make_hives subset parser) and the
read-only DriverStore scan with its native-first + consent gates.

Run:  python3 -m unittest discover -s tools/tests
"""

from __future__ import annotations

import hashlib
import importlib.util
import struct
import sys
import tempfile
import unittest
from pathlib import Path


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses resolve types via sys.modules
    spec.loader.exec_module(module)
    return module


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TOOL_PATH = REPO_ROOT / "tools" / "win-drv-import.py"
imp = _load_module("win_drv_import", TOOL_PATH)


def build_synthetic_pe(imports, subsystem=1):
    """Minimal PE32+ image.

    imports: list of (dll_name, [funcname | ("ord", n), ...])
    Layout: headers 0x200, .text @0x200, .rdata @0x400 (imports live here).
    """
    rdata_rva = 0x2000
    data = bytearray(0x800)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    coff = 0x84
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, 2, 0, 0, 0, 240, 0x0022)
    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 16, 0x1000)          # entry point
    struct.pack_into("<Q", data, opt + 24, 0x140000000)     # image base
    struct.pack_into("<I", data, opt + 32, 0x1000)          # section alignment
    struct.pack_into("<I", data, opt + 36, 0x200)           # file alignment
    struct.pack_into("<I", data, opt + 56, 0x3000)          # size of image
    struct.pack_into("<I", data, opt + 60, 0x200)           # size of headers
    struct.pack_into("<H", data, opt + 68, subsystem)
    struct.pack_into("<I", data, opt + 108, 16)             # num directories
    struct.pack_into("<II", data, opt + 112 + 8, rdata_rva, 0x200)  # import dir

    def write_section(off, name, vsize, va, rawsize, rawptr):
        data[off:off + len(name)] = name
        struct.pack_into("<IIII", data, off + 8, vsize, va, rawsize, rawptr)

    write_section(opt + 240, b".text", 0x10, 0x1000, 0x200, 0x200)
    write_section(opt + 240 + 40, b".rdata", 0x400, 0x2000, 0x400, 0x400)

    def file_off(rva):
        return 0x400 + (rva - rdata_rva)

    def align8(v):
        return (v + 7) & ~7

    cursor = align8((len(imports) + 1) * 20)
    descriptors = []
    thunk_blobs = []
    for dll_name, funcs in imports:
        ilt_rel = cursor
        cursor += 8 * (len(funcs) + 1)
        iat_rel = cursor
        cursor += 8 * (len(funcs) + 1)
        name_rel = cursor
        cursor += len(dll_name) + 1
        hn_rels = []
        for fn in funcs:
            if isinstance(fn, tuple):
                hn_rels.append(None)
            else:
                hn_rels.append(cursor)
                cursor += 2 + len(fn) + 1
        cursor = align8(cursor)
        descriptors.append((rdata_rva + ilt_rel, rdata_rva + name_rel, rdata_rva + iat_rel))
        values = []
        for fn, hn_rel in zip(funcs, hn_rels):
            if isinstance(fn, tuple):
                values.append((1 << 63) | fn[1])
            else:
                values.append(rdata_rva + hn_rel)
        values.append(0)
        thunk_blobs.append((ilt_rel, values))
        thunk_blobs.append((iat_rel, values))
        # dll name + hint/name strings
        data[file_off(rdata_rva + name_rel):file_off(rdata_rva + name_rel) + len(dll_name)] = dll_name.encode()
        for fn, hn_rel in zip(funcs, hn_rels):
            if hn_rel is None:
                continue
            off = file_off(rdata_rva + hn_rel)
            struct.pack_into("<H", data, off, 0)
            data[off + 2:off + 2 + len(fn)] = fn.encode()

    for i, (oft, name_rva, ft) in enumerate(descriptors):
        struct.pack_into("<IIIII", data, file_off(rdata_rva) + i * 20, oft, 0, 0, name_rva, ft)
    for rel, values in thunk_blobs:
        for j, val in enumerate(values):
            struct.pack_into("<Q", data, file_off(rdata_rva + rel) + j * 8, val)
    return bytes(data)


SAMPLE_INF = """\
; TestNet synthetic INF (clean-room test fixture)
[Version]
Signature="$Windows NT$"
Class=Net
ClassGuid={4D36E972-E325-11CE-BFC1-08002BE10318}
Provider=%ProviderName%
DriverVer=01/02/2026,1.2.3.4
CatalogFile=TestNet.cat

[Manufacturer]
%ProviderName% = TestNetModels, NTx86.10.0

[TestNetModels.NTamd64]
%TestNetDesc% = TestNet.Install, PCI\\VEN_8086&DEV_15B8&SUBSYS_00000000&REV_02, PCI\\VEN_8086&DEV_15B8

[SourceDisksNames.amd64]
1 = %DiskDesc%

[SourceDisksFiles]
TestNet.sys=1
firmware.bin=1,,4096

[DestinationDirs]
DefaultDestDir = 12

[TestNet.Install.NTamd64]
CopyFiles = TestNet.CopyFiles
AddReg = TestNet.AddReg

[TestNet.Install.NTamd64.Services]
AddService = TestNet,0x00000002,1,3,1,TestNet.sys,,,TestNet.Service.AddReg

[TestNet.CopyFiles]
TestNet.sys
firmware.bin

[TestNet.AddReg]
HKLM,"SYSTEM\\CurrentControlSet\\Services\\TestNet\\Parameters",NicTimeout,0x00040000,5000
HKLM,"SYSTEM\\CurrentControlSet\\Services\\TestNet\\Parameters",Mode,0x00000000,"auto"
HKLM,"SYSTEM\\CurrentControlSet\\Services\\TestNet",SignatureBlob,0x00030000,0xDE,0xAD,0xBE,0xEF
HKLM,"SYSTEM\\CurrentControlSet\\Services\\TestNet\\Parameters",LegacyList,0x00010000,"a","b"
HKLM,"SYSTEM\\CurrentControlSet\\Services\\TestNet\\Parameters",OldValue,0x00000004

[TestNet.Service.AddReg]
Parameters,DriverMode,0x00000000,"dma"
,Flags,0x00040000,7

[Strings]
ProviderName="TestVend"
TestNetDesc="TestVend TestNet Adapter"
DiskDesc="TestNet install disk"
"""

USB_INF = """\
[Version]
Signature="$Windows NT$"
Class=USB
Provider="TestVend"
DriverVer=01/02/2026,1.0.0

[Manufacturer]
TestVend = UsbModels

[UsbModels.NTamd64]
%UsbDesc% = Usb.Install, PCI\\VEN_8086&DEV_8C31&CC_0C0300

[Usb.Install.NTamd64]

[Usb.Install.NTamd64.Services]
AddService = Usb3,0x00000002,1,3,1,Usb3.sys

[Strings]
UsbDesc="Test USB 3.0 Controller"
"""

FIRMWARE_BYTES = b"\x01\x02\x03\x04firmware-blob"


def write_driver_tree(root: Path) -> tuple[Path, Path]:
    """Create TestNet.sys (synthetic PE) + TestNet.inf + firmware.bin."""
    root.mkdir(parents=True, exist_ok=True)
    pe_bytes = build_synthetic_pe([
        ("ntoskrnl.exe", ["ExAllocatePool2", "KeBugCheckEx", "NotARealFunction"]),
        ("NDIS.SYS", ["NdisMSetMiniportAttributes"]),
        ("WdfLdr.sys", ["WdfVersionBind"]),
    ])
    sys_path = root / "TestNet.sys"
    sys_path.write_bytes(pe_bytes)
    inf_path = root / "TestNet.inf"
    inf_path.write_text(SAMPLE_INF, encoding="utf-8")
    (root / "firmware.bin").write_bytes(FIRMWARE_BYTES)
    return sys_path, inf_path


class PeParsingTests(unittest.TestCase):
    def test_imports_stacks_and_missing(self):
        pe_bytes = build_synthetic_pe([
            ("ntoskrnl.exe", ["ExAllocatePool2", "KeBugCheckEx", "NotARealFunction"]),
            ("NDIS.SYS", ["NdisMSetMiniportAttributes"]),
            ("WdfLdr.sys", ["WdfVersionBind"]),
        ])
        pe = imp.parse_pe_imports(pe_bytes)
        self.assertEqual(pe.subsystem, 1)
        self.assertEqual(pe.machine, 0x8664)
        self.assertEqual([d.name for d in pe.imports],
                         ["ntoskrnl.exe", "NDIS.SYS", "WdfLdr.sys"])
        self.assertEqual([f.label() for f in pe.imports[0].functions],
                         ["ExAllocatePool2", "KeBugCheckEx", "NotARealFunction"])
        missing, stacks = imp.missing_apis(pe, set(imp.SUPPORTED_EXPORTS_SNAPSHOT))
        self.assertEqual(set(stacks), {"core", "ndis", "wdfldr"})
        self.assertEqual(missing, {"ntoskrnl.exe": ["NotARealFunction"]})

    def test_ordinal_import(self):
        pe = imp.parse_pe_imports(build_synthetic_pe([
            ("ntoskrnl.exe", [("ord", 42), "KeBugCheck"]),
        ]))
        funcs = pe.imports[0].functions
        self.assertIsNone(funcs[0].name)
        self.assertEqual(funcs[0].ordinal, 42)
        self.assertEqual(funcs[0].label(), "ordinal:42")
        missing, _ = imp.missing_apis(pe, set(imp.SUPPORTED_EXPORTS_SNAPSHOT))
        self.assertEqual(missing, {"ntoskrnl.exe": ["ordinal:42"]})

    def test_pe32_magic_rejected(self):
        data = bytearray(build_synthetic_pe([]))
        struct.pack_into("<H", data, 0x98, 0x10B)  # PE32 magic
        with self.assertRaisesRegex(imp.PeParseError, "PE32\\+"):
            imp.parse_pe_imports(bytes(data))

    def test_truncated_pe_errors_cleanly(self):
        data = build_synthetic_pe([("ntoskrnl.exe", ["KeBugCheck"])])
        with self.assertRaises(imp.PeParseError):
            imp.parse_pe_imports(data[:120])
        with self.assertRaises(imp.PeParseError):
            imp.parse_pe_imports(b"definitely not a PE")

    def test_live_catalog_and_snapshot_fallback(self):
        live, source = imp.load_supported_exports(TOOL_PATH)
        self.assertGreaterEqual(len(live), 100)
        self.assertIn("live", source)
        with tempfile.TemporaryDirectory() as td:
            old_cwd = Path.cwd()
            self.addCleanup(lambda: None)
            import os
            os.chdir(td)
            try:
                snap, snap_source = imp.load_supported_exports(
                    Path("/nonexistent/tools/win-drv-import.py")
                )
            finally:
                os.chdir(old_cwd)
            self.assertIn("snapshot", snap_source)
            self.assertIn("ExAllocatePool2", snap)
            self.assertGreaterEqual(len(snap), 100)


class InfParsingTests(unittest.TestCase):
    def parse_sample(self):
        doc = imp.parse_inf(SAMPLE_INF, source_name="TestNet.inf")
        imp.resolve_inf_strings(doc)
        return doc

    def test_version_and_models(self):
        doc = self.parse_sample()
        version = imp.parse_version_section(doc)
        self.assertEqual(version["class"], "Net")
        self.assertEqual(version["provider"], "TestVend")  # %Strings% resolved
        self.assertEqual(version["driver_ver"]["version"], "1.2.3.4")
        models = imp.parse_models(doc)
        self.assertEqual(len(models), 1)
        self.assertEqual(models[0].description, "TestVend TestNet Adapter")
        self.assertEqual(models[0].install_section, "TestNet.Install")
        hw = models[0].hardware_ids[0]
        self.assertEqual(hw.vendor_id, 0x8086)
        self.assertEqual(hw.device_id, 0x15B8)
        self.assertEqual(hw.subvendor_id, 0x0000)
        self.assertEqual(hw.revision, 0x02)
        self.assertEqual(len(models[0].compat_ids), 1)

    def test_utf16_inf_decodes(self):
        doc = imp.parse_inf(
            imp.decode_inf_bytes(SAMPLE_INF.encode("utf-16")), source_name="x.inf"
        )
        self.assertIn("version", doc.sections)
        doc8 = imp.parse_inf(
            imp.decode_inf_bytes(SAMPLE_INF.encode("utf-8")), source_name="x.inf"
        )
        self.assertIn("version", doc8.sections)

    def test_addreg_decode_and_seeds(self):
        doc = self.parse_sample()
        services = imp.parse_services(doc, ["TestNet.Install"])
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0].name, "TestNet")
        self.assertEqual(services[0].start_type, 3)
        self.assertEqual(services[0].binary, "TestNet.sys")

        seeds, deletions, _keys, outside = imp.parse_addreg_section(
            doc, "TestNet.AddReg", {"testnet"}, service_relative=False
        )
        by_name = {s.name: s for s in seeds}
        self.assertEqual(by_name["NicTimeout"].subkey, "Parameters")
        self.assertEqual(by_name["NicTimeout"].reg_type, imp.REG_DWORD)
        self.assertEqual(by_name["NicTimeout"].data, struct.pack("<I", 5000))
        self.assertEqual(by_name["Mode"].reg_type, imp.REG_SZ)
        self.assertEqual(by_name["Mode"].data, "auto\x00".encode("utf-16-le"))
        self.assertEqual(by_name["SignatureBlob"].reg_type, imp.REG_BINARY)
        self.assertEqual(by_name["SignatureBlob"].data, bytes.fromhex("DEADBEEF"))
        self.assertTrue(by_name["LegacyList"].unsupported_in_jail)
        self.assertEqual([d["name"] for d in deletions], ["OldValue"])
        self.assertEqual(outside, [])

        svc_seeds, _, _, _ = imp.parse_addreg_section(
            doc, "TestNet.Service.AddReg", {"testnet"}, service_relative=True
        )
        svc_by_name = {s.name: s for s in svc_seeds}
        self.assertEqual(svc_by_name["DriverMode"].subkey, "Parameters")
        self.assertEqual(svc_by_name["DriverMode"].data, "dma\x00".encode("utf-16-le"))
        self.assertEqual(svc_by_name["Flags"].subkey, "")
        self.assertEqual(svc_by_name["Flags"].data, struct.pack("<I", 7))

    def test_copyfiles_and_destination_dirs(self):
        doc = self.parse_sample()
        refs = imp.collect_directive_refs(doc, ["TestNet.Install"])
        self.assertIn("TestNet.CopyFiles", refs["copyfiles"])
        self.assertIn("TestNet.AddReg", refs["addreg"])
        dest_dirs = imp.parse_destination_dirs(doc)
        declared = imp.parse_copy_files(doc, refs, dest_dirs)
        by_base = {d.basename: d for d in declared}
        self.assertEqual(by_base["TestNet.sys"].role, "sys")
        self.assertEqual(by_base["firmware.bin"].role, "firmware")
        self.assertEqual(by_base["TestNet.sys"].dest_dir_id, 12)


class BundleTests(unittest.TestCase):
    def test_build_bundle_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sys_path, inf_path = write_driver_tree(root / "src")
            out = root / "bundle"
            manifest = imp.build_bundle(imp.ImportRequest(
                sys_path=sys_path, inf_path=inf_path, out_dir=out,
                supported_exports=set(imp.SUPPORTED_EXPORTS_SNAPSHOT),
            ))
            self.assertEqual(manifest["driver"]["id"], "testnet")
            self.assertEqual(manifest["driver"]["class"], "net")
            bind = manifest["bind"]["pci"][0]
            self.assertEqual(bind["vendor_id"], "0x8086")
            self.assertEqual(bind["device_id"], "0x15B8")
            self.assertEqual(
                manifest["driver"]["sha256"],
                hashlib.sha256(sys_path.read_bytes()).hexdigest(),
            )
            self.assertEqual(set(manifest["pe"]["required_stacks"]),
                             {"core", "ndis", "wdfldr"})
            self.assertEqual(manifest["pe"]["missing_apis"],
                             {"ntoskrnl.exe": ["NotARealFunction"]})
            seeds = {s["name"]: s for s in manifest["seed_values"]}
            self.assertEqual(seeds["NicTimeout"]["data_hex"],
                             struct.pack("<I", 5000).hex())
            self.assertTrue(seeds["LegacyList"]["unsupported_in_jail"])

            # Bundle layout on disk.
            self.assertTrue((out / "manifest.json").is_file())
            self.assertTrue((out / "binaries" / "TestNet.sys").is_file())
            self.assertEqual((out / "assets" / "firmware.bin").read_bytes(),
                             FIRMWARE_BYTES)
            self.assertTrue((out / "TestNet.inf").is_file())

            # .hrl renders and parses under the make_hives subset grammar.
            hrl_text = (out / "driver.hrl").read_text(encoding="utf-8")
            self.assertIn('key "/bind/pci0/vendor" = 0x8086;', hrl_text)
            self.assertIn('key "/Parameters/NicTimeout" = 5000;', hrl_text)
            self.assertNotIn("LegacyList", hrl_text)  # unsupported seed: manifest-only
            make_hives = _load_module(
                "make_hives", REPO_ROOT / "tools" / "hive" / "make_hives.py"
            )
            make_hives.parse_hrl_subset(hrl_text)  # must not raise

    def test_bundle_requires_sys(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inf_path = root / "TestNet.inf"
            inf_path.write_text(SAMPLE_INF, encoding="utf-8")
            with self.assertRaises(imp.ImportToolError):
                imp.build_bundle(imp.ImportRequest(
                    sys_path=None, inf_path=inf_path, out_dir=root / "out",
                ))

    def test_bundle_refuses_existing_out_without_force(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sys_path, inf_path = write_driver_tree(root / "src")
            out = root / "bundle"
            req = imp.ImportRequest(sys_path=sys_path, inf_path=inf_path, out_dir=out)
            imp.build_bundle(req)
            with self.assertRaises(imp.ImportToolError):
                imp.build_bundle(req)
            req.force = True
            imp.build_bundle(req)  # force rebuild succeeds


class ScanTests(unittest.TestCase):
    def make_store(self, root: Path) -> Path:
        store = root / "FileRepository"
        write_driver_tree(store / "testnet.inf_amd64_abc")
        usb_dir = store / "usb3.inf_amd64_def"
        usb_dir.mkdir(parents=True)
        (usb_dir / "Usb3.sys").write_bytes(build_synthetic_pe([
            ("ntoskrnl.exe", ["KeBugCheck"]),
        ]))
        (usb_dir / "Usb3.inf").write_text(USB_INF, encoding="utf-8")
        return store

    def test_scan_pairs_and_native_first(self):
        with tempfile.TemporaryDirectory() as td:
            store = self.make_store(Path(td))
            candidates = imp.scan_win_store(store)
            self.assertEqual(len(candidates), 2)
            by_desc = {c.description: c for c in candidates}
            self.assertIsNotNone(by_desc["TestVend TestNet Adapter"].sys_path)
            self.assertIsNone(by_desc["TestVend TestNet Adapter"].native_reason)
            usb = by_desc["Test USB 3.0 Controller"]
            self.assertIsNotNone(usb.native_reason)
            self.assertIn("USB", usb.native_reason)

    def test_scan_cli_yes_imports_only_eligible(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = self.make_store(root)
            out_root = root / "bundles"
            rc = imp.main(["--scan-win-store", str(store),
                           "--out-root", str(out_root), "--yes"])
            self.assertEqual(rc, 0)
            self.assertTrue((out_root / "testnet" / "manifest.json").is_file())
            self.assertFalse((out_root / "usb3").exists())

    def test_scan_cli_consent_decline(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = self.make_store(root)
            out_root = root / "bundles"
            import builtins
            original = builtins.input
            builtins.input = lambda prompt="": "n"
            try:
                rc = imp.main(["--scan-win-store", str(store),
                               "--out-root", str(out_root)])
            finally:
                builtins.input = original
            self.assertEqual(rc, 0)
            self.assertFalse((out_root / "testnet").exists())

    def test_scan_cli_allow_native_overlap(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = self.make_store(root)
            out_root = root / "bundles"
            rc = imp.main(["--scan-win-store", str(store),
                           "--out-root", str(out_root), "--yes",
                           "--allow-native-overlap"])
            self.assertEqual(rc, 0)
            self.assertTrue((out_root / "usb3" / "manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
