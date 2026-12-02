"""Multi-architecture disassembly and machine-code comparison powered by Capstone."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .common import failure, target_file

try:
    import capstone
except ImportError:  # pragma: no cover
    capstone = None  # type: ignore[assignment]

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None  # type: ignore[assignment]


ARCH_MODES: dict[str, tuple[str, str]] = {
    "x86": ("CS_ARCH_X86", "CS_MODE_32"),
    "x64": ("CS_ARCH_X86", "CS_MODE_64"),
    "x86_16": ("CS_ARCH_X86", "CS_MODE_16"),
    "arm": ("CS_ARCH_ARM", "CS_MODE_ARM"),
    "thumb": ("CS_ARCH_ARM", "CS_MODE_THUMB"),
    "arm64": ("CS_ARCH_ARM64", "CS_MODE_ARM"),
    "mips": ("CS_ARCH_MIPS", "CS_MODE_MIPS32"),
    "mips64": ("CS_ARCH_MIPS", "CS_MODE_MIPS64"),
}


def _parse_int(value: str | int | None, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, int):
        return value
    text = value.strip()
    if not text:
        return default
    return int(text, 16) if text.lower().startswith("0x") else int(text, 0)


def _auto_detect_arch_and_bytes(
    path: Path, rva: str | None, file_offset: int | None, size: int, arch: str,
) -> tuple[str, bytes, int]:
    raw = path.read_bytes()
    if raw[:2] == b"MZ" and pefile is not None:
        try:
            with pefile.PE(data=raw, fast_load=True) as pe:
                detected_arch = arch
                if arch == "auto":
                    machine = pe.FILE_HEADER.Machine
                    detected_arch = {
                        0x14C: "x86",
                        0x8664: "x64",
                        0xAA64: "arm64",
                        0x1C4: "thumb",
                    }.get(machine, "x64")
                image_base = pe.OPTIONAL_HEADER.ImageBase
                if file_offset is not None:
                    off = file_offset
                    base_va = image_base + (pe.get_rva_from_offset(off) or off)
                else:
                    target_rva = (
                        _parse_int(rva) if rva is not None else pe.OPTIONAL_HEADER.AddressOfEntryPoint
                    )
                    if target_rva >= image_base and target_rva < image_base + pe.OPTIONAL_HEADER.SizeOfImage:
                        target_rva -= image_base
                    off = pe.get_offset_from_rva(target_rva)
                    base_va = image_base + target_rva
                return detected_arch, raw[off : off + size], base_va
        except (pefile.PEFormatError, ValueError):
            pass

    if raw[:4] == b"\x7fELF":
        ei_class = raw[4] if len(raw) > 4 else 2
        e_machine = int.from_bytes(raw[18:20], "little") if len(raw) >= 20 else 0x3E
        detected_arch = arch
        if arch == "auto":
            detected_arch = {
                0x03: "x86",
                0x3E: "x64",
                0x28: "arm",
                0xB7: "arm64",
                0x08: "mips",
            }.get(e_machine, "x64" if ei_class == 2 else "x86")
        off = file_offset if file_offset is not None else _parse_int(rva, 0)
        return detected_arch, raw[off : off + size], off

    detected_arch = "x64" if arch == "auto" else arch
    off = file_offset if file_offset is not None else _parse_int(rva, 0)
    return detected_arch, raw[off : off + size], off


def disassemble(
    *,
    target: str | Path | None = None,
    hex_bytes: str | None = None,
    arch: str = "auto",
    rva: str | None = None,
    file_offset: int | None = None,
    base_address: str | None = None,
    size: int = 256,
    max_instructions: int = 200,
    syntax: str = "intel",
) -> dict[str, Any]:
    """Disassemble a binary region or raw hex machine code via Capstone."""
    if capstone is None:
        return failure(
            "dependency_missing",
            "Capstone is not installed. Run: pip install capstone",
            missing="capstone",
        )
    if not target and not hex_bytes:
        return failure("invalid_argument", "Provide either 'target' file path or 'hex_bytes'.")
    if not 1 <= size <= 65536:
        return failure("invalid_argument", "size must be between 1 and 65536 bytes.")
    if not 1 <= max_instructions <= 5000:
        return failure("invalid_argument", "max_instructions must be between 1 and 5000.")

    try:
        if hex_bytes is not None:
            cleaned = "".join(hex_bytes.replace("0x", "").split())
            code = bytes.fromhex(cleaned)
            resolved_arch = "x64" if arch == "auto" else arch.lower()
            resolved_base = _parse_int(base_address, 0)
            source_desc = "hex_bytes"
        else:
            path = target_file(target or "")
            resolved_arch, code, auto_base = _auto_detect_arch_and_bytes(
                path, rva, file_offset, size, arch.lower(),
            )
            resolved_base = _parse_int(base_address, auto_base) if base_address else auto_base
            source_desc = str(path)
    except (OSError, ValueError) as exc:
        return failure("invalid_input", str(exc))

    if resolved_arch not in ARCH_MODES:
        return failure(
            "invalid_argument",
            f"Unsupported arch '{resolved_arch}'. Choose from: {', '.join(ARCH_MODES)}.",
        )

    arch_attr, mode_attr = ARCH_MODES[resolved_arch]
    md = capstone.Cs(getattr(capstone, arch_attr), getattr(capstone, mode_attr))
    if resolved_arch in {"x86", "x64", "x86_16"} and syntax.lower() == "att":
        md.syntax = capstone.CS_OPT_SYNTAX_ATT

    instructions: list[dict[str, Any]] = []
    for insn in md.disasm(code, resolved_base):
        instructions.append({
            "address": hex(insn.address),
            "bytes": insn.bytes.hex(),
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
            "size": insn.size,
        })
        if len(instructions) >= max_instructions:
            break

    return {
        "ok": True,
        "available": True,
        "engine": "capstone",
        "engine_version": getattr(capstone, "__version__", "unknown"),
        "source": source_desc,
        "arch": resolved_arch,
        "base_address": hex(resolved_base),
        "bytes_read": len(code),
        "instruction_count": len(instructions),
        "instructions": instructions,
    }
