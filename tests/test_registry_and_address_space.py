"""Phase 03 & 04 tests: Unified Engine Registry and Unified BinaryAddressSpace (PE32, PE64, ELF32, ELF64, errors)."""

from __future__ import annotations

import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from winarch_mcp.address_space import AddressMappingError, BinaryAddressSpace
from winarch_mcp.adapters.disasm import disassemble
from winarch_mcp.config import load_config
from winarch_mcp.engine_registry import EngineRegistry


def _make_minimal_elf64(entry_vaddr: int = 0x401000, code: bytes = b"\x48\x31\xc0\xc3", file_offset: int = 0x1000) -> bytes:
    """Build a valid minimal ELF64 x86-64 executable with one PT_LOAD segment at file_offset."""
    ehdr_size = 64
    phdr_size = 56
    # ELF64 Header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,          # ET_EXEC
        0x3E,       # EM_X86_64
        1,          # EV_CURRENT
        entry_vaddr,
        ehdr_size,  # e_phoff
        0,          # e_shoff (stripped!)
        0,          # e_flags
        ehdr_size,
        phdr_size,
        1,          # e_phnum
        0, 0, 0,
    )
    # PT_LOAD segment mapping vaddr=entry_vaddr at file_offset
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,              # PT_LOAD
        5,              # PF_R | PF_X
        file_offset,    # p_offset
        entry_vaddr,    # p_vaddr
        entry_vaddr,    # p_paddr
        len(code),      # p_filesz
        len(code) + 0x200,  # p_memsz (includes virtual-only tail!)
        0x1000,         # p_align
    )
    blob = bytearray(ehdr + phdr)
    blob.extend(b"\x00" * (file_offset - len(blob)))
    blob.extend(code)
    return bytes(blob)


def _make_minimal_elf32(entry_vaddr: int = 0x08048100, code: bytes = b"\x31\xc0\xc3", file_offset: int = 0x100) -> bytes:
    """Build a valid minimal ELF32 x86 executable with one PT_LOAD segment."""
    ehdr_size = 52
    phdr_size = 32
    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIIIIIHHHHHH",
        2,          # ET_EXEC
        0x03,       # EM_386
        1,          # EV_CURRENT
        entry_vaddr,
        ehdr_size,  # e_phoff
        0,          # e_shoff
        0,
        ehdr_size,
        phdr_size,
        1,
        0, 0, 0,
    )
    phdr = struct.pack(
        "<IIIIIIII",
        1,              # PT_LOAD
        file_offset,    # p_offset
        entry_vaddr,    # p_vaddr
        entry_vaddr,    # p_paddr
        len(code),      # p_filesz
        len(code) + 64, # p_memsz
        5,              # PF_R | PF_X
        0x1000,         # p_align
    )
    blob = bytearray(ehdr + phdr)
    blob.extend(b"\x00" * (file_offset - len(blob)))
    blob.extend(code)
    return bytes(blob)


class EngineRegistryTests(unittest.TestCase):
    def test_registry_distinguishes_third_party_and_internal(self):
        cfg = load_config()
        reg = EngineRegistry(cfg)
        mat = reg.capability_matrix(live_probe=False)
        self.assertGreaterEqual(mat["third_party_engines"], 20)
        self.assertGreaterEqual(mat["internal_analyzers"], 2)
        self.assertIn("PE", mat["by_format"])
        self.assertIn("ELF", mat["by_format"])
        self.assertIn("APK", mat["by_format"])
        lief_info = reg.get_engine("lief", live_probe=True)
        self.assertIsNotNone(lief_info)
        self.assertEqual(lief_info["health_status"], "L3_CALLABLE")


class BinaryAddressSpaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    @unittest.skipUnless(os.name == "nt", "PE64 live binary test")
    def test_pe64_entry_and_roundtrip_mapping(self):
        space = BinaryAddressSpace.from_file(sys.executable)
        self.assertIn(space.format_name, {"PE32", "PE32+"})
        ep = space.resolve_entry_point()
        self.assertEqual(ep["mapping_status"], "VERIFIED")
        self.assertTrue(ep["executable"])
        # Roundtrip VA -> RVA -> file_offset -> VA
        foff = int(ep["file_offset"], 16)
        back = space.resolve_file_offset(foff)
        self.assertEqual(back["va"], ep["va"])
        self.assertEqual(back["rva"], ep["rva"])

    def test_elf64_entry_point_uses_e_entry_and_pt_load_not_offset_zero(self):
        elf_path = self.root / "mini64.elf"
        # xor rax, rax (48 31 c0); ret (c3) placed at file_offset 0x1000, NOT offset 0!
        elf_path.write_bytes(_make_minimal_elf64(entry_vaddr=0x401000, code=b"\x48\x31\xc0\xc3", file_offset=0x1000))
        space = BinaryAddressSpace.from_file(elf_path)
        self.assertEqual(space.format_name, "ELF64")
        self.assertEqual(space.architecture, "x64")
        ep = space.resolve_entry_point()
        self.assertEqual(ep["va"], "0x401000")
        self.assertEqual(ep["file_offset"], "0x1000")

        dis = disassemble(target=elf_path, size=16)
        self.assertTrue(dis["ok"], dis)
        self.assertEqual(dis["base_address"], "0x401000")
        self.assertEqual(dis["address_provenance"]["file_offset"], "0x1000")
        self.assertEqual([i["mnemonic"] for i in dis["instructions"]], ["xor", "ret"])

        # Virtual-only tail beyond p_filesz MUST raise AddressMappingError
        with self.assertRaises(AddressMappingError):
            space.resolve_va(0x401050)

    def test_elf32_entry_point_mapping_and_disasm(self):
        elf_path = self.root / "mini32.elf"
        elf_path.write_bytes(_make_minimal_elf32(entry_vaddr=0x08048100, code=b"\x31\xc0\xc3", file_offset=0x100))
        dis = disassemble(target=elf_path, size=16)
        self.assertTrue(dis["ok"], dis)
        self.assertEqual(dis["arch"], "x86")
        self.assertEqual(dis["base_address"], "0x8048100")
        self.assertEqual([i["mnemonic"] for i in dis["instructions"]], ["xor", "ret"])

    def test_invalid_addresses_and_malformed_headers_rejected(self):
        bad = self.root / "corrupt.bin"
        bad.write_bytes(b"NOT_A_BINARY_HEADER_AT_ALL_0000")
        with self.assertRaises(AddressMappingError):
            BinaryAddressSpace.from_file(bad)
        res = disassemble(target=bad)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"]["code"], "address_mapping_error")

        elf_path = self.root / "mini64_err.elf"
        elf_path.write_bytes(_make_minimal_elf64())
        space = BinaryAddressSpace.from_file(elf_path)
        with self.assertRaises(AddressMappingError):
            space.resolve_va(0xDEAD0000)
        with self.assertRaises(AddressMappingError):
            space.resolve_file_offset(9999999)
        with self.assertRaises(AddressMappingError):
            space.resolve_rva(-1)


if __name__ == "__main__":
    unittest.main()
