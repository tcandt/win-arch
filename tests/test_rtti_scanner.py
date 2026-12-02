"""RTTI graph, x86 operands and section/seed admission on an owned PE fixture."""
import json
from pathlib import Path
import struct
import tempfile
import unittest

from winarch_mcp.adapters.rtti_scanner import scan, classify
from winarch_mcp.adapters.ghidra import prepare_section_scope, headless_analysis_completed


def rtti_fixture(path):
    raw = bytearray(0x1a00)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 0x3c, 0x80)
    raw[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", raw, 0x84, 0x14c, 3, 0, 0, 0, 224, 0x102)
    opt = 0x98
    struct.pack_into("<H", raw, opt, 0x10b)
    for at, value in [(16, 0x1000), (28, 0x400000), (32, 0x1000), (36, 0x200),
                      (56, 0x4000), (60, 0x200), (92, 16)]:
        struct.pack_into("<I", raw, opt+at, value)
    struct.pack_into("<H", raw, opt+68, 3)
    sections = [(b".text", 0x1000, 0x200, 0x200, 0x60000020),
                (b".rdata", 0x2000, 0x600, 0x400, 0x40000040),
                (b".vmp0", 0x3000, 0x1000, 0xa00, 0x60000020)]
    for index, (name, rva, size, offset, flags) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", raw, 0x178+index*40, name, size, rva,
                         size, offset, 0, 0, 0, 0, flags)
    raw[0x200:0x20b] = b"\x55\x8b\xec\x68"+struct.pack("<I", 0x402200)+b"\x83\xc4\x04"
    raw[0x20b:0x20d] = b"\x5d\xc3"
    raw[0x220:0x227] = bytes.fromhex("558bec33c05dc3")
    def put(at, value):
        raw[0x400+at:0x400+at+len(value)] = value
    put(0, struct.pack("<II", 0x402400, 0)+b".?AVCapture@Auto@@\0")
    put(0x60, struct.pack("<II", 0x402400, 0)+b".?AVexception@std@@\0")
    put(0x100, struct.pack("<IIIII", 0, 0, 0, 0x402000, 0x402140))
    put(0x140, struct.pack("<IIII", 0, 0, 1, 0x402160))
    put(0x160, struct.pack("<I", 0x402180))
    put(0x180, struct.pack("<IIIIII", 0x402000, 0, 0, 0xffffffff, 0, 0))
    put(0x1c0, struct.pack("<IIII", 0x402100, 0x401000, 0x401020, 0x403000))
    put(0x200, b"360AutoExt.dll\0")
    put(0x260, "Window Capture UI\0".encode("utf-16-le"))
    put(0x2c0, b"password=fake_fixture_value\0")
    raw[0xa00:] = bytes(range(256))*16
    path.write_bytes(raw)
    return path


class RTTITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.target = rtti_fixture(self.root/"fixture.dll")

    def test_rtti_topology_and_text_only_virtual_methods(self):
        result = scan(self.target, self.root/"scan")
        classes = json.loads((self.root/"scan/rtti_classes.json").read_text(encoding="utf8"))["classes"]
        custom = next(c for c in classes if c["classification"] == "business_candidate")
        self.assertEqual(custom["name"], "Auto::Capture")
        self.assertEqual(result["vftable_count"], 1)
        self.assertEqual([m["va"] for m in custom["vftables"][0]["methods"]], ["0x401000", "0x401020"])
        self.assertEqual(next(c for c in classes if c["name"] == "std::exception")["classification"], "third_party")

    def test_strings_xrefs_and_sensitive_values(self):
        scan(self.target, self.root/"scan")
        strings = json.loads((self.root/"scan/strings_catalog.json").read_text(encoding="utf8"))["strings"]
        extension = next(s for s in strings if s["value"] == "360AutoExt.dll")
        self.assertEqual(extension["direct_references"][0]["instruction_va"], "0x401003")
        self.assertEqual(extension["direct_references"][0]["function_entry_candidate"], "0x401000")
        self.assertTrue(any(s["encoding"] == "utf-16-le" and s["value"] == "Window Capture UI" for s in strings))
        self.assertTrue(any(s["redacted"] for s in strings))
        self.assertNotIn("fake_fixture_value", (self.root/"scan/strings_catalog.json").read_text(encoding="utf8"))

    def test_locator_signature_and_mfc_names_are_not_business_proof(self):
        raw = bytearray(self.target.read_bytes())
        struct.pack_into("<I", raw, 0x500, 1)
        self.target.write_bytes(raw)
        self.assertEqual(scan(self.target, self.root/"scan")["vftable_count"], 0)
        self.assertEqual(classify("CMFCAutoHideBar")[0], "third_party")
        self.assertEqual(classify("ATL::CComObjectRootBase")[0], "third_party")
        self.assertEqual(classify("invalid window size")[0], "third_party")
        self.assertEqual(classify("MFCButton_CursorType")[0], "third_party")

    def test_scope_normalizes_va_rva_and_refuses_vmp_seeds(self):
        policy, seeds = prepare_section_scope(self.target, [".text", ".rdata"], True,
                                             ["va:0x401000", "rva:0x1020", "0x401000"])
        self.assertEqual([s["rva"] for s in seeds], [0x1000, 0x1020])
        self.assertFalse(next(s for s in policy if s["name"] == ".vmp0")["allowed"])
        with self.assertRaisesRegex(ValueError, "outside allowed"):
            prepare_section_scope(self.target, [".text"], True, ["rva:0x3000"])
        with self.assertRaises(ValueError):
            prepare_section_scope(self.target, [], True, [])

    def test_utf16_offsets_after_surrogate_pair_match_original_bytes(self):
        raw = bytearray(self.target.read_bytes())
        raw[0x650:0x656] = b"\x3d\xd8\x00\xde\x00\x00"
        self.target.write_bytes(raw)
        scan(self.target, self.root/"scan")
        strings = json.loads((self.root/"scan/strings_catalog.json").read_text(encoding="utf8"))["strings"]
        target = next(s for s in strings if s["value"] == "Window Capture UI")
        self.assertEqual(target["va"], "0x402260")
        self.assertEqual(bytes(raw[0x660:0x682]).decode("utf-16-le"), target["value"])

    def test_analysis_timeout_beyond_preview_is_not_reported_as_complete(self):
        stdout, stderr = self.root/"stdout.log", self.root/"stderr.log"
        stdout.write_text("x"*40000+"\nREPORT: Analysis timed out at 180 seconds.\n")
        stderr.write_text("")
        result = {"ok": True, "stdout": "x"*32768, "stderr": "", "output_truncated": True}
        self.assertIs(headless_analysis_completed(result, stdout, stderr), False)
        stdout.write_text("REPORT: Analysis succeeded for file: fixture.dll\n")
        self.assertIs(headless_analysis_completed(result, stdout, stderr), True)
        self.assertIsNone(headless_analysis_completed(result))


if __name__ == "__main__":
    unittest.main()
