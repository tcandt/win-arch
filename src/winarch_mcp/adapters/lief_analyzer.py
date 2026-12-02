"""Universal binary analysis (PE, ELF, Mach-O) powered by LIEF."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..workspace import file_sha256
from .common import failure, target_file

try:
    import lief
except ImportError:  # pragma: no cover - optional runtime dependency
    lief = None  # type: ignore[assignment]


def _pe_details(binary: Any, max_imports: int, max_exports: int) -> dict[str, Any]:
    opt = binary.optional_header
    hdr = binary.header
    dll_chars = int(opt.dll_characteristics)
    mitigations = {
        "aslr": bool(dll_chars & 0x0040),
        "high_entropy_va": bool(dll_chars & 0x0020),
        "nx_dep": bool(dll_chars & 0x0100),
        "no_seh": bool(dll_chars & 0x0400),
        "guard_cf": bool(dll_chars & 0x4000),
        "force_integrity": bool(dll_chars & 0x0080),
        "appcontainer": bool(dll_chars & 0x1000),
    }

    imports: list[dict[str, Any]] = []
    import_dlls: list[str] = []
    total_imports = 0
    for lib in binary.imports:
        import_dlls.append(lib.name)
        for entry in lib.entries:
            total_imports += 1
            if len(imports) < max_imports:
                imports.append({
                    "dll": lib.name,
                    "name": entry.name or None,
                    "ordinal": entry.ordinal if entry.is_ordinal else None,
                    "iat_address": hex(entry.iat_address),
                })

    exports: list[dict[str, Any]] = []
    total_exports = 0
    if binary.has_exports:
        exp = binary.get_export()
        exp_entries = list(exp.entries)
        total_exports = len(exp_entries)
        for entry in exp_entries[:max_exports]:
            exports.append({
                "name": entry.name or None,
                "ordinal": entry.ordinal,
                "rva": hex(entry.address),
                "is_forwarded": bool(entry.is_forwarded),
            })

    sections = [{
        "name": sec.name,
        "virtual_address": hex(sec.virtual_address),
        "virtual_size": sec.virtual_size,
        "raw_size": sec.sizeof_raw_data,
        "entropy": round(float(sec.entropy), 4),
        "characteristics": hex(int(sec.characteristics)),
    } for sec in binary.sections]

    rich_entries: list[dict[str, Any]] = []
    if binary.has_rich_header:
        for item in list(binary.rich_header.entries)[:64]:
            rich_entries.append({
                "id": item.id,
                "build_id": item.build_id,
                "count": item.count,
            })

    tls_callbacks: list[str] = []
    if binary.has_tls and binary.tls is not None:
        tls_callbacks = [hex(cb) for cb in list(binary.tls.callbacks)[:32]]

    signatures: list[dict[str, Any]] = []
    if binary.has_signatures:
        for sig in list(binary.signatures)[:8]:
            signers = [str(s.issuer) for s in list(sig.signers)[:4]]
            signatures.append({
                "version": sig.version,
                "digest_algorithm": str(sig.digest_algorithm),
                "signers": signers,
            })

    return {
        "format": "PE",
        "machine": str(hdr.machine),
        "bitness": 64 if str(opt.magic).endswith("PE32_PLUS") else 32,
        "image_base": hex(opt.imagebase),
        "entry_point": hex(binary.entrypoint),
        "subsystem": str(opt.subsystem),
        "has_debug": bool(binary.has_debug),
        "has_resources": bool(binary.has_resources),
        "has_tls": bool(binary.has_tls),
        "has_relocations": bool(binary.has_relocations),
        "has_exceptions": bool(binary.has_exceptions),
        "has_signatures": bool(binary.has_signatures),
        "overlay_size": len(binary.overlay) if binary.overlay else 0,
        "mitigations": mitigations,
        "sections": sections,
        "import_dlls": sorted(set(import_dlls)),
        "imports": imports,
        "import_count": total_imports,
        "imports_truncated": total_imports > len(imports),
        "exports": exports,
        "export_count": total_exports,
        "exports_truncated": total_exports > len(exports),
        "rich_header": rich_entries,
        "tls_callbacks": tls_callbacks,
        "signatures": signatures,
    }


def _elf_details(binary: Any, max_imports: int, max_exports: int) -> dict[str, Any]:
    hdr = binary.header
    mitigations = {
        "pie": bool(binary.is_pie),
        "nx": bool(binary.has_nx),
        "has_relro": any("GNU_RELRO" in str(seg.type) for seg in binary.segments),
        "bind_now": any(
            "BIND_NOW" in str(getattr(d, "tag", "")) or "FLAGS_1" in str(getattr(d, "tag", ""))
            for d in binary.dynamic_entries
        ),
        "stack_canary": any("__stack_chk_fail" in s.name for s in binary.imported_symbols),
    }
    imported_syms = list(binary.imported_symbols)
    exported_syms = list(binary.exported_symbols)
    sections = [{
        "name": sec.name,
        "virtual_address": hex(sec.virtual_address),
        "size": sec.size,
        "offset": hex(sec.file_offset),
        "entropy": round(float(sec.entropy), 4),
        "type": str(sec.type),
    } for sec in binary.sections]
    return {
        "format": "ELF",
        "machine": str(hdr.machine_type),
        "bitness": 64 if "CLASS64" in str(hdr.identity_class) else 32,
        "endianness": str(hdr.identity_data),
        "file_type": str(hdr.file_type),
        "entry_point": hex(binary.entrypoint),
        "interpreter": binary.interpreter if binary.has_interpreter else None,
        "libraries": list(binary.libraries),
        "mitigations": mitigations,
        "sections": sections,
        "imports": [{"name": s.name, "value": hex(s.value)} for s in imported_syms[:max_imports]],
        "import_count": len(imported_syms),
        "imports_truncated": len(imported_syms) > max_imports,
        "exports": [{"name": s.name, "value": hex(s.value)} for s in exported_syms[:max_exports]],
        "export_count": len(exported_syms),
        "exports_truncated": len(exported_syms) > max_exports,
    }


def _macho_details(binary: Any, max_imports: int, max_exports: int) -> dict[str, Any]:
    hdr = binary.header
    imported = list(binary.imported_symbols)
    exported = list(binary.exported_symbols)
    sections = [{
        "name": sec.name,
        "segment": sec.segment_name,
        "virtual_address": hex(sec.virtual_address),
        "size": sec.size,
        "entropy": round(float(sec.entropy), 4),
    } for sec in binary.sections]
    return {
        "format": "Mach-O",
        "cpu_type": str(hdr.cpu_type),
        "file_type": str(hdr.file_type),
        "entry_point": hex(binary.entrypoint) if binary.has_entrypoint else None,
        "libraries": [lib.name for lib in binary.libraries],
        "has_code_signature": bool(binary.has_code_signature),
        "is_pie": bool(binary.is_pie),
        "has_nx": bool(binary.has_nx),
        "sections": sections,
        "imports": [{"name": s.name, "value": hex(s.value)} for s in imported[:max_imports]],
        "import_count": len(imported),
        "imports_truncated": len(imported) > max_imports,
        "exports": [{"name": s.name, "value": hex(s.value)} for s in exported[:max_exports]],
        "export_count": len(exported),
        "exports_truncated": len(exported) > max_exports,
    }


def inspect_binary_lief(
    target: str | Path, max_imports: int = 500, max_exports: int = 500,
) -> dict[str, Any]:
    """Parse PE, ELF, or Mach-O headers, sections, imports, exports, and mitigations via LIEF."""
    if lief is None:
        return failure(
            "dependency_missing",
            "LIEF is not installed. Run: pip install lief",
            missing="lief",
        )
    if not 1 <= max_imports <= 10000:
        return failure("invalid_argument", "max_imports must be between 1 and 10000.")
    if not 1 <= max_exports <= 10000:
        return failure("invalid_argument", "max_exports must be between 1 and 10000.")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    parsed = lief.parse(str(path))
    if parsed is None:
        return failure(
            "unsupported_format",
            "LIEF could not parse this file as PE, ELF, or Mach-O.",
            target=str(path),
        )

    if isinstance(parsed, lief.PE.Binary):
        details = _pe_details(parsed, max_imports, max_exports)
    elif isinstance(parsed, lief.ELF.Binary):
        details = _elf_details(parsed, max_imports, max_exports)
    elif isinstance(parsed, lief.MachO.Binary):
        details = _macho_details(parsed, max_imports, max_exports)
    else:
        return failure("unsupported_format", f"Unhandled LIEF binary type: {type(parsed).__name__}")

    return {
        "ok": True,
        "available": True,
        "engine": "lief",
        "engine_version": getattr(lief, "__version__", "unknown"),
        "target": str(path),
        "sha256": file_sha256(path),
        "size": path.stat().st_size,
        "binary": details,
    }
