"""Multi-architecture disassembly powered by Capstone + Unified BinaryAddressSpace."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..address_space import AddressMappingError, BinaryAddressSpace
from .common import failure, target_file

try:
    import capstone
except ImportError:  # pragma: no cover
    capstone = None  # type: ignore[assignment]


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
    """Disassemble a binary region (via BinaryAddressSpace) or raw hex bytes via Capstone.

    Phase 04 rules:
    - For binary targets (PE/ELF/Mach-O), entry points and RVAs/offsets are resolved strictly
      through BinaryAddressSpace (e_entry + PT_LOAD for ELF, segment mapping for Mach-O,
      section RVA/VA for PE). No silent fallback to offset 0 on malformed/unmapped binaries!
    - Every file-backed disassembly returns complete address provenance.
    """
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

    provenance: dict[str, Any] | None = None
    endianness = "little"

    try:
        if hex_bytes is not None:
            cleaned = "".join(hex_bytes.replace("0x", "").split())
            code = bytes.fromhex(cleaned)
            resolved_arch = "x64" if arch == "auto" else arch.lower()
            resolved_base = _parse_int(base_address, 0)
            source_desc = "hex_bytes"
        else:
            path = target_file(target or "")
            addr_space = BinaryAddressSpace.from_file(path)
            endianness = addr_space.endianness
            resolved_arch = addr_space.architecture if arch == "auto" else arch.lower()
            if file_offset is not None:
                provenance = addr_space.resolve_file_offset(file_offset)
            elif rva is not None:
                val = _parse_int(rva)
                provenance = addr_space.normalize_any_address(val)
            else:
                provenance = addr_space.resolve_entry_point(require_executable=True)
            code = addr_space.read_mapped_bytes(provenance, size)
            resolved_base = _parse_int(base_address, int(provenance["va"], 16)) if base_address else int(provenance["va"], 16)
            source_desc = str(path)
    except AddressMappingError as exc:
        return failure("address_mapping_error", str(exc), status="FAILED")
    except (OSError, ValueError) as exc:
        return failure("invalid_input", str(exc), status="FAILED")

    if resolved_arch not in ARCH_MODES:
        return failure(
            "unsupported_architecture",
            f"Unsupported arch '{resolved_arch}'. Choose from: {', '.join(ARCH_MODES)}.",
            status="UNSUPPORTED",
        )

    arch_attr, mode_attr = ARCH_MODES[resolved_arch]
    mode = getattr(capstone, mode_attr)
    if endianness == "big" and hasattr(capstone, "CS_MODE_BIG_ENDIAN"):
        mode |= capstone.CS_MODE_BIG_ENDIAN
    md = capstone.Cs(getattr(capstone, arch_attr), mode)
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

    result: dict[str, Any] = {
        "ok": True,
        "available": True,
        "status": "SUCCESS",
        "engine": "capstone",
        "engine_version": getattr(capstone, "__version__", "unknown"),
        "output_level": "LEVEL_A_ORIGINAL_EVIDENCE",
        "source": source_desc,
        "arch": resolved_arch,
        "endianness": endianness,
        "base_address": hex(resolved_base),
        "bytes_read": len(code),
        "instruction_count": len(instructions),
        "instructions": instructions,
    }
    if provenance is not None:
        result["address_provenance"] = {k: v for k, v in provenance.items() if k != "file_offset_int"}
    return result
