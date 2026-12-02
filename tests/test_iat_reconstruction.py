"""Independent pefile readback of the stdlib-only import writer."""
import hashlib
import json
import struct
import unittest

import pefile

import test_mapped_dump
from test_advanced import minimal_pe
from winarch_mcp.pe_reconstruction import reconstruct


class IATTests(unittest.TestCase):
    setUp = test_mapped_dump.MappedDumpTests.setUp
    metadata = test_mapped_dump.MappedDumpTests.metadata
    snapshot = test_mapped_dump.MappedDumpTests.snapshot
    def fixture(self):
        source = self.root/"source.exe"
        minimal_pe(source, b"\xc3")
        with pefile.PE(str(source)) as pe:
            raw = bytearray(pe.get_memory_mapped_image().ljust(0x2000, b"\0"))
        struct.pack_into("<I", raw, 0x178+36, 0xc0000040)
        # Two aliases, a second named function, and an ordinal-only export.
        struct.pack_into("<IIII", raw, 0x1100, 0x71001000, 0x71002000, 0x71003000, 0x71001111)
        writer, metadata = self.snapshot(raw)
        metadata.update(pid=42, export_inventory_authority="remote_process_eat_at_snapshot",
                        runtime_modules=[{"name": "fixture.dll", "BaseAddress": "0x71000000",
                                          "SizeOfImage": 0x10000, "pid": 42, "coverage": "complete_eat",
                                          "exports": [
                                              {"rva": 0x1000, "address": "0x71001000",
                                               "names": ["Alias", "Named"], "ordinal": 1},
                                              {"rva": 0x2000, "address": "0x71002000",
                                               "names": ["Other"], "ordinal": 2},
                                              {"rva": 0x3000, "address": "0x71003000",
                                               "names": [], "ordinal": 9},
                                              {"rva": 0x4000, "forwarder": "other.Forward",
                                               "names": ["Forward"], "ordinal": 10}]}])
        meta = writer.path.with_suffix(".json")
        meta.write_text(json.dumps(metadata), encoding="utf8")
        return writer.path, meta, metadata

    def test_import_names_ordinals_checksum_and_original_slots(self):
        raw, meta, _ = self.fixture()
        output = self.root/"rebuilt.dll"
        report = reconstruct(raw, meta, output, True)
        self.assertEqual(report["import_count"], 3)
        self.assertEqual(report["pointer_match_count"], 3)
        self.assertEqual(len(report["pointer_matches"][0]["aliases"]), 2)
        self.assertEqual(output.read_bytes()[0x1100:0x1110], raw.read_bytes()[0x1100:0x1110])
        with pefile.PE(str(output)) as pe:
            self.assertTrue(pe.verify_checksum())
            self.assertEqual(pe.sections[-1].Name.rstrip(b"\0"), b".wa_iat")
            dll = pe.DIRECTORY_ENTRY_IMPORT[0]
            self.assertEqual(dll.dll, b"fixture.dll")
            self.assertEqual({i.name or i.ordinal for i in dll.imports}, {b"Alias", b"Other", 9})
            self.assertTrue(all(i.address >= 0x602000 for i in dll.imports))
        with self.assertRaisesRegex(ValueError, "already exists"):
            reconstruct(raw, meta, output, True)

    def test_old_metadata_and_no_matches_do_not_fabricate_imports(self):
        raw, meta, metadata = self.fixture()
        metadata.pop("runtime_modules")
        meta.write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError, "Missing same-process"):
            reconstruct(raw, meta, self.root/"old.dll", True)
        _, _, metadata = self.fixture_in_other_directory()
        metadata["runtime_modules"][0]["exports"] = []
        meta.write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError, "No exact"):
            reconstruct(raw, meta, self.root/"empty.dll", True)
        self.assertFalse((self.root/"empty.dll").exists())

    def fixture_in_other_directory(self):
        prior = self.root
        self.root = prior/"second"
        self.root.mkdir()
        try:
            return self.fixture()
        finally:
            self.root = prior

    def test_invalid_export_pid_and_header_space_refused(self):
        raw, meta, metadata = self.fixture()
        metadata["runtime_modules"][0]["pid"] = 99
        meta.write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError, "pid mismatch"):
            reconstruct(raw, meta, self.root/"bad.dll", True)
        metadata["runtime_modules"][0]["pid"] = 42
        data = bytearray(raw.read_bytes())
        data[0x1a0] = 1  # occupied next section header
        raw.write_bytes(data)
        metadata["sha256"] = hashlib.sha256(data).hexdigest()
        meta.write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError, "section-header"):
            reconstruct(raw, meta, self.root/"full.dll", True)

    def test_executable_coincidences_are_not_promoted_to_imports(self):
        raw, meta, metadata = self.fixture()
        data = bytearray(raw.read_bytes())
        struct.pack_into("<I", data, 0x178+36, 0x60000020)
        raw.write_bytes(data)
        metadata["sha256"] = hashlib.sha256(data).hexdigest()
        meta.write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError, "data sections"):
            reconstruct(raw, meta, self.root/"code-coincidence.dll", True)

    def test_system_driver_dll_exports_are_supported(self):
        raw, meta, metadata = self.fixture()
        metadata["runtime_modules"][0]["name"] = "fixture.drv"
        meta.write_text(json.dumps(metadata))
        output = self.root/"driver-import.dll"
        report = reconstruct(raw, meta, output, True)
        self.assertEqual(report["import_count"], 3)
        with pefile.PE(str(output)) as pe:
            self.assertEqual(pe.DIRECTORY_ENTRY_IMPORT[0].dll, b"fixture.drv")

    def test_redirected_pointer_requires_int_name_and_captured_export(self):
        raw, meta, metadata = self.fixture()
        data = bytearray(raw.read_bytes())
        struct.pack_into("<I", data, 0x98+92, 16)
        struct.pack_into("<II", data, 0x98+104, 0x1180, 40)
        struct.pack_into("<IIIII", data, 0x1180, 0x11c0, 0, 0, 0x11e0, 0x110c)
        struct.pack_into("<II", data, 0x11c0, 0x11d0, 0)
        data[0x11d0:0x11d8] = b"\0\0Other\0"
        data[0x11e0:0x11ec] = b"fixture.dll\0"
        raw.write_bytes(data)
        metadata["sha256"] = hashlib.sha256(data).hexdigest()
        meta.write_text(json.dumps(metadata))
        output = self.root/"redirect.dll"
        result = reconstruct(raw, meta, output, True)
        redirected = next(m for m in result["pointer_matches"] if m["slot_rva"] == 0x110c)
        self.assertEqual(redirected["confidence"], "declared_import_with_runtime_redirect")
        self.assertFalse(redirected["pointer_value_matches_export"])
        self.assertEqual(redirected["selected_export"]["name"], "Other")
        self.assertEqual(result["runtime_export_coverage"]["declared_redirected_imports"], 1)
        self.assertEqual(output.read_bytes()[0x110c:0x1110], data[0x110c:0x1110])


if __name__ == "__main__":
    unittest.main()
