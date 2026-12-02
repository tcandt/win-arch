"""Unified Binary Address Space normalization for PE32, PE32+, ELF32, ELF64, and Mach-O."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .workspace import file_sha256

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None  # type: ignore[assignment]

try:
    import lief
except ImportError:  # pragma: no cover
    lief = None  # type: ignore[assignment]


@dataclass
class SectionMapping:
    name: str
    vaddr: int          # virtual address (for PE: image_base + rva; for ELF/Mach-O: segment/section vaddr)
    rva: int            # offset from image_base
    virtual_size: int
    file_offset: int
    raw_size: int
    executable: bool
    writable: bool


class AddressMappingError(ValueError):
    """Raised when a binary address or file offset cannot be validly mapped."""


class BinaryAddressSpace:
    """Canonical VA <-> RVA <-> File Offset mapping with full provenance across PE/ELF/Mach-O."""

    def __init__(
        self,
        path: str | Path,
        *,
        format_name: str,
        architecture: str,
        bitness: int,
        endianness: str,
        image_base: int,
        entry_va: int | None,
        file_size: int,
        sha256: str,
        sections: list[SectionMapping],
    ) -> None:
        self.path = Path(path).resolve()
        self.format_name = format_name
        self.architecture = architecture
        self.bitness = bitness
        self.endianness = endianness
        self.image_base = image_base
        self.entry_va = entry_va
        self.file_size = file_size
        self.sha256 = sha256
        self.sections = sections

    @classmethod
    def from_file(cls, target: str | Path) -> "BinaryAddressSpace":
        path = Path(target).expanduser().resolve(strict=True)
        if not path.is_file():
            raise AddressMappingError(f"Target is not a regular file: {path}")
        size = path.stat().st_size
        if size < 16:
            raise AddressMappingError(f"File too small ({size} bytes) to contain a valid binary header.")
        with path.open("rb") as fh:
            head = fh.read(64)
        digest = file_sha256(path)

        if head[:2] == b"MZ":
            return cls._load_pe(path, size, digest)
        if head[:4] == b"\x7fELF":
            return cls._load_elf(path, size, digest)
        if head[:4] in {
            b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
        }:
            return cls._load_macho(path, size, digest)
        raise AddressMappingError("Unsupported or unrecognized binary format (expected PE, ELF, or Mach-O).")

    @classmethod
    def _load_pe(cls, path: Path, size: int, digest: str) -> "BinaryAddressSpace":
        if pefile is None:
            raise AddressMappingError("pefile is required for PE address normalization.")
        try:
            with pefile.PE(str(path), fast_load=True) as pe:
                machine = pe.FILE_HEADER.Machine
                arch = {
                    0x14C: "x86",
                    0x8664: "x64",
                    0xAA64: "arm64",
                    0x1C4: "thumb",
                    0x1C0: "arm",
                }.get(machine)
                if arch is None:
                    raise AddressMappingError(f"Unsupported PE machine type: 0x{machine:04x}")
                bitness = 64 if pe.OPTIONAL_HEADER.Magic == 0x20B else 32
                image_base = int(pe.OPTIONAL_HEADER.ImageBase)
                ep_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
                entry_va = (image_base + ep_rva) if ep_rva else None
                sections: list[SectionMapping] = []
                for sec in pe.sections:
                    name = sec.Name.rstrip(b"\0").decode("ascii", "replace")
                    rva = int(sec.VirtualAddress)
                    vsize = max(int(sec.Misc_VirtualSize), int(sec.SizeOfRawData))
                    foff = int(sec.PointerToRawData)
                    rsize = int(sec.SizeOfRawData)
                    chars = int(sec.Characteristics)
                    sections.append(SectionMapping(
                        name=name,
                        vaddr=image_base + rva,
                        rva=rva,
                        virtual_size=vsize,
                        file_offset=foff,
                        raw_size=rsize,
                        executable=bool(chars & 0x20000000),
                        writable=bool(chars & 0x80000000),
                    ))
                return cls(
                    path,
                    format_name="PE32+" if bitness == 64 else "PE32",
                    architecture=arch,
                    bitness=bitness,
                    endianness="little",
                    image_base=image_base,
                    entry_va=entry_va,
                    file_size=size,
                    sha256=digest,
                    sections=sections,
                )
        except pefile.PEFormatError as exc:
            raise AddressMappingError(f"Malformed PE header: {exc}") from exc

    @classmethod
    def _load_elf(cls, path: Path, size: int, digest: str) -> "BinaryAddressSpace":
        raw = path.read_bytes()
        if len(raw) < 52:
            raise AddressMappingError("Truncated ELF header.")
        ei_class = raw[4]
        ei_data = raw[5]
        if ei_class not in (1, 2) or ei_data not in (1, 2):
            raise AddressMappingError(f"Invalid ELF class ({ei_class}) or data encoding ({ei_data}).")
        endian = "<" if ei_data == 1 else ">"
        endian_name = "little" if ei_data == 1 else "big"
        bitness = 64 if ei_class == 2 else 32

        if bitness == 64:
            if len(raw) < 64:
                raise AddressMappingError("Truncated ELF64 header.")
            _, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
                struct.unpack(f"{endian}HHIQQQIHHHHHH", raw[16:64])
            )
        else:
            _, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
                struct.unpack(f"{endian}HHIIIIIHHHHHH", raw[16:52])
            )

        arch = {
            0x03: "x86",
            0x3E: "x64",
            0x28: "arm",
            0xB7: "arm64",
            0x08: "mips" if bitness == 32 else "mips64",
        }.get(e_machine)
        if arch is None:
            raise AddressMappingError(f"Unsupported ELF e_machine: 0x{e_machine:04x}")

        # Parse PT_LOAD segments for exact VA <-> file_offset translation
        pt_loads: list[tuple[int, int, int, int, int]] = []  # (vaddr, memsz, offset, filesz, flags)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + e_phentsize > len(raw):
                break
            if bitness == 64:
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz = struct.unpack(
                    f"{endian}IIQQQQQ", raw[off : off + 48],
                )
            else:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags = struct.unpack(
                    f"{endian}IIIIIII", raw[off : off + 28],
                )
            if p_type == 1:  # PT_LOAD
                pt_loads.append((p_vaddr, p_memsz, p_offset, p_filesz, p_flags))

        if not pt_loads:
            raise AddressMappingError("ELF binary has no PT_LOAD segments; cannot map virtual addresses.")

        image_base = min(seg[0] for seg in pt_loads)
        sections: list[SectionMapping] = []

        # Also parse section headers if present so we can report accurate section names
        shstr = b""
        if e_shoff and e_shnum and e_shstrndx < e_shnum:
            str_hdr_off = e_shoff + e_shstrndx * e_shentsize
            if str_hdr_off + e_shentsize <= len(raw):
                if bitness == 64:
                    _, _, _, _, sh_off, sh_sz = struct.unpack(f"{endian}IIQQQQ", raw[str_hdr_off : str_hdr_off + 40])
                else:
                    _, _, _, _, sh_off, sh_sz = struct.unpack(f"{endian}IIIIII", raw[str_hdr_off : str_hdr_off + 24])
                shstr = raw[sh_off : sh_off + sh_sz]

        if e_shoff and e_shnum:
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                if off + e_shentsize > len(raw):
                    break
                if bitness == 64:
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack(
                        f"{endian}IIQQQQ", raw[off : off + 40],
                    )
                else:
                    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack(
                        f"{endian}IIIIII", raw[off : off + 24],
                    )
                if sh_addr == 0 and sh_size == 0:
                    continue
                if sh_addr == 0:
                    continue  # non-allocated section
                name_end = shstr.find(b"\x00", sh_name) if sh_name < len(shstr) else -1
                name = shstr[sh_name:name_end].decode("ascii", "replace") if name_end != -1 else f"sec_{i}"
                is_nobits = sh_type == 8  # SHT_NOBITS (.bss)
                sections.append(SectionMapping(
                    name=name or f"sec_{i}",
                    vaddr=sh_addr,
                    rva=sh_addr - image_base,
                    virtual_size=sh_size,
                    file_offset=sh_offset,
                    raw_size=0 if is_nobits else sh_size,
                    executable=bool(sh_flags & 0x4),  # SHF_EXECINSTR
                    writable=bool(sh_flags & 0x1),
                ))

        # If stripped of section headers, fall back to PT_LOAD segment mappings
        if not sections:
            for idx, (vaddr, memsz, foff, filesz, flags) in enumerate(pt_loads):
                sections.append(SectionMapping(
                    name=f"PT_LOAD_{idx}",
                    vaddr=vaddr,
                    rva=vaddr - image_base,
                    virtual_size=memsz,
                    file_offset=foff,
                    raw_size=filesz,
                    executable=bool(flags & 0x1),  # PF_X
                    writable=bool(flags & 0x2),
                ))

        return cls(
            path,
            format_name="ELF64" if bitness == 64 else "ELF32",
            architecture=arch,
            bitness=bitness,
            endianness=endian_name,
            image_base=image_base,
            entry_va=e_entry if e_entry else None,
            file_size=size,
            sha256=digest,
            sections=sections,
        )

    @classmethod
    def _load_macho(cls, path: Path, size: int, digest: str) -> "BinaryAddressSpace":
        if lief is None:
            raise AddressMappingError("LIEF is required for Mach-O address normalization.")
        parsed = lief.parse(str(path))
        if parsed is None or not isinstance(parsed, lief.MachO.Binary):
            raise AddressMappingError("Failed to parse Mach-O binary via LIEF.")
        cpu = str(parsed.header.cpu_type).upper()
        if "X86_64" in cpu:
            arch, bitness = "x64", 64
        elif "X86" in cpu:
            arch, bitness = "x86", 32
        elif "ARM64" in cpu:
            arch, bitness = "arm64", 64
        elif "ARM" in cpu:
            arch, bitness = "arm", 32
        else:
            raise AddressMappingError(f"Unsupported Mach-O CPU type: {cpu}")

        image_base = int(parsed.imagebase) if hasattr(parsed, "imagebase") else 0
        entry_va = int(parsed.entrypoint) if parsed.has_entrypoint else None
        sections: list[SectionMapping] = []
        for sec in parsed.sections:
            vaddr = int(sec.virtual_address)
            fsize = int(sec.size) if int(sec.offset) > 0 else 0
            seg_initprot = int(sec.segment.init_protection) if sec.segment is not None else 0
            sections.append(SectionMapping(
                name=f"{sec.segment_name},{sec.name}" if sec.segment_name else sec.name,
                vaddr=vaddr,
                rva=vaddr - image_base,
                virtual_size=int(sec.size),
                file_offset=int(sec.offset),
                raw_size=fsize,
                executable=bool(seg_initprot & 0x4),
                writable=bool(seg_initprot & 0x2),
            ))
        if not sections:
            raise AddressMappingError("Mach-O binary contains no mapped sections.")
        return cls(
            path,
            format_name="Mach-O",
            architecture=arch,
            bitness=bitness,
            endianness="little",
            image_base=image_base,
            entry_va=entry_va,
            file_size=size,
            sha256=digest,
            sections=sections,
        )

    def _find_section_by_va(self, va: int) -> SectionMapping | None:
        for sec in self.sections:
            if sec.vaddr <= va < sec.vaddr + sec.virtual_size:
                return sec
        return None

    def _find_section_by_offset(self, offset: int) -> SectionMapping | None:
        for sec in self.sections:
            if sec.raw_size > 0 and sec.file_offset <= offset < sec.file_offset + sec.raw_size:
                return sec
        return None

    def va_to_rva(self, va: int) -> int:
        if va < self.image_base:
            raise AddressMappingError(f"VA {hex(va)} is below image_base {hex(self.image_base)}.")
        return va - self.image_base

    def rva_to_va(self, rva: int) -> int:
        if rva < 0:
            raise AddressMappingError(f"RVA must be non-negative: {rva}")
        return self.image_base + rva

    def resolve_va(self, va: int, *, require_executable: bool = False) -> dict[str, Any]:
        """Resolve a virtual address into canonical provenance + file_offset."""
        sec = self._find_section_by_va(va)
        if sec is None:
            raise AddressMappingError(f"Virtual address {hex(va)} is not mapped to any section.")
        delta = va - sec.vaddr
        if sec.raw_size == 0 or delta >= sec.raw_size:
            raise AddressMappingError(
                f"Virtual address {hex(va)} in section '{sec.name}' is virtual-only (not backed on disk)."
            )
        foff = sec.file_offset + delta
        if foff < 0 or foff >= self.file_size:
            raise AddressMappingError(f"Computed file offset {hex(foff)} is out of file bounds ({self.file_size} bytes).")
        if require_executable and not sec.executable:
            raise AddressMappingError(f"Address {hex(va)} is in non-executable section '{sec.name}'.")
        return {
            "module_sha256": self.sha256,
            "format": self.format_name,
            "address_kind": "va",
            "rva": hex(va - self.image_base),
            "va": hex(va),
            "file_offset": hex(foff),
            "file_offset_int": foff,
            "image_base": hex(self.image_base),
            "section": sec.name,
            "architecture": self.architecture,
            "bitness": self.bitness,
            "endianness": self.endianness,
            "executable": sec.executable,
            "max_readable_bytes": min(sec.raw_size - delta, self.file_size - foff),
            "mapping_status": "VERIFIED",
        }

    def resolve_rva(self, rva: int, *, require_executable: bool = False) -> dict[str, Any]:
        if rva < 0:
            raise AddressMappingError(f"RVA cannot be negative: {rva}")
        info = self.resolve_va(self.image_base + rva, require_executable=require_executable)
        info["address_kind"] = "rva"
        return info

    def resolve_file_offset(self, offset: int, *, require_executable: bool = False) -> dict[str, Any]:
        if offset < 0 or offset >= self.file_size:
            raise AddressMappingError(f"File offset {hex(offset)} is out of range (file size {self.file_size} bytes).")
        sec = self._find_section_by_offset(offset)
        if sec is None:
            raise AddressMappingError(f"File offset {hex(offset)} does not fall inside any mapped section.")
        if require_executable and not sec.executable:
            raise AddressMappingError(f"File offset {hex(offset)} is in non-executable section '{sec.name}'.")
        delta = offset - sec.file_offset
        va = sec.vaddr + delta
        return {
            "module_sha256": self.sha256,
            "format": self.format_name,
            "address_kind": "file_offset",
            "rva": hex(va - self.image_base),
            "va": hex(va),
            "file_offset": hex(offset),
            "file_offset_int": offset,
            "image_base": hex(self.image_base),
            "section": sec.name,
            "architecture": self.architecture,
            "bitness": self.bitness,
            "endianness": self.endianness,
            "executable": sec.executable,
            "max_readable_bytes": min(sec.raw_size - delta, self.file_size - offset),
            "mapping_status": "VERIFIED",
        }

    def resolve_entry_point(self, *, require_executable: bool = True) -> dict[str, Any]:
        if self.entry_va is None:
            raise AddressMappingError(f"Binary ({self.format_name}) has no entry point address (e.g. library without entry).")
        info = self.resolve_va(self.entry_va, require_executable=require_executable)
        info["address_kind"] = "entry_point"
        return info

    def normalize_any_address(self, addr: int) -> dict[str, Any]:
        """Accept either a VA (inside mapped sections) or an RVA (relative to image_base)."""
        if self._find_section_by_va(addr) is not None:
            return self.resolve_va(addr)
        if self._find_section_by_va(self.image_base + addr) is not None:
            return self.resolve_rva(addr)
        raise AddressMappingError(f"Address {hex(addr)} is neither a valid VA nor RVA in {self.path.name}.")

    def read_mapped_bytes(self, provenance: dict[str, Any], size: int) -> bytes:
        foff = int(provenance["file_offset_int"])
        readable = min(size, int(provenance["max_readable_bytes"]))
        if readable <= 0:
            return b""
        with self.path.open("rb") as fh:
            fh.seek(foff)
            return fh.read(readable)
