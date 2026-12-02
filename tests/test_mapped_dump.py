"""Capture coverage and PE reconstruction must not manufacture missing memory."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import pefile

from winarch_mcp.mapped_dump import SnapshotWriter, reconstruct_mapped_pe
from test_advanced import minimal_pe


class MappedDumpTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def metadata(self, data, captured=True):
        return {"kind": "raw_mapped_memory", "image_size": len(data),
                "BaseAddress": "0x600000", "captured_bytes": len(data) if captured else 4096,
                "pages": [{"offset": i, "size": min(4096, len(data) - i),
                           "status": "captured" if captured or i == 0 else "unreadable"}
                          for i in range(0, len(data), 4096)]}

    def snapshot(self, data):
        writer = SnapshotWriter(self.root / "capture")
        self.addCleanup(writer.close)
        for offset in range(0, len(data), 4096):
            chunk = data[offset:offset + 4096]
            writer.chunk(offset, len(chunk), chunk)
        return writer, writer.finish(self.metadata(data))

    def test_complete_snapshot_and_rebuilt_section_bytes(self):
        original = self.root / "original.exe"
        code = bytes.fromhex("b878563412c3")
        minimal_pe(original, code)
        before = original.read_bytes()
        with pefile.PE(str(original)) as pe:
            image = pe.get_memory_mapped_image().ljust(pe.OPTIONAL_HEADER.SizeOfImage, b"\0")
        writer, snapshot = self.snapshot(image)
        self.assertTrue(snapshot["complete_image"])
        self.assertEqual(snapshot["sha256"], hashlib.sha256(image).hexdigest())
        output = self.root / "rebuilt.dll"
        report = reconstruct_mapped_pe(writer.path, writer.path.with_suffix(".json"), output)
        with pefile.PE(str(output)) as pe:
            self.assertEqual(pe.OPTIONAL_HEADER.ImageBase, 0x600000)
            self.assertEqual(pe.sections[0].PointerToRawData, pe.sections[0].VirtualAddress)
            self.assertEqual(pe.get_data(0x1000, len(code)), code)
            self.assertTrue(pe.verify_checksum())
        self.assertEqual(report["iat_reconstruction"], "not_performed")
        self.assertFalse(report["oep_recovered"])
        self.assertEqual(original.read_bytes(), before)
        with self.assertRaises(ValueError):
            reconstruct_mapped_pe(writer.path, writer.path.with_suffix(".json"), output)

    def test_missing_or_duplicate_chunks_cannot_be_published(self):
        data = bytes(8192)
        writer = SnapshotWriter(self.root / "partial")
        self.addCleanup(writer.close)
        writer.chunk(0, 4096, data[:4096])
        with self.assertRaises(ValueError):
            writer.chunk(0, 4096, data[:4096])
        with self.assertRaises(ValueError):
            writer.finish(self.metadata(data))
        self.assertFalse(writer.path.exists())
        self.assertTrue(writer.partial.exists())

    def test_unreadable_pages_remain_partial_and_refuse_reconstruction(self):
        data = bytes(8192)
        writer = SnapshotWriter(self.root / "holes")
        self.addCleanup(writer.close)
        writer.chunk(0, 4096, data[:4096])
        result = writer.finish(self.metadata(data, False))
        self.assertFalse(result["complete_image"])
        self.assertEqual(writer.path.stat().st_size, 8192)
        with self.assertRaises(ValueError):
            reconstruct_mapped_pe(writer.path, writer.path.with_suffix(".json"), self.root / "out.dll")

    def test_digest_mismatch_and_malformed_pe_refuse_output(self):
        writer, snapshot = self.snapshot(bytes(8192))
        output = self.root / "invalid.dll"
        with self.assertRaisesRegex(ValueError, "headers"):
            reconstruct_mapped_pe(writer.path, writer.path.with_suffix(".json"), output)
        metadata = writer.path.with_suffix(".json")
        snapshot["sha256"] = "0" * 64
        metadata.write_text(json.dumps(snapshot), encoding="utf8")
        with self.assertRaisesRegex(ValueError, "digest"):
            reconstruct_mapped_pe(writer.path, metadata, output)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
