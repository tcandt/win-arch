"""PE headers, bounded imports, runtime signs, and optional Detect It Easy."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pefile

from ..config import AppConfig
from ..workspace import file_sha256
from .common import failure, missing_tool, run_command, target_file


def inspect_pe(
    target: str | Path, config: AppConfig, max_imports: int = 500, max_exports: int = 500,
) -> dict[str, Any]:
    """Inspect an on-disk PE without loading or executing its code."""
    if not 1 <= max_imports <= 10000:
        return failure("invalid_argument", "max_imports must be between 1 and 10000.")
    if not 1 <= max_exports <= 10000:
        return failure("invalid_argument", "max_exports must be between 1 and 10000.")
    try:
        path = target_file(target)
        with pefile.PE(str(path), fast_load=True) as pe:
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            ])
            imports: list[dict[str, Any]] = []
            dlls: set[str] = set()
            total = 0
            for directory, delayed in [("DIRECTORY_ENTRY_IMPORT", False),
                                       ("DIRECTORY_ENTRY_DELAY_IMPORT", True)]:
                for entry in getattr(pe, directory, []):
                    dll = entry.dll.decode("utf-8", "replace")
                    dlls.add(dll)
                    for symbol in entry.imports:
                        total += 1
                        if len(imports) < max_imports:
                            imports.append({
                                "dll": dll, "name": symbol.name.decode("utf-8", "replace")
                                if symbol.name else None, "ordinal": symbol.ordinal,
                                "iat_address": hex(symbol.address), "delay_load": delayed,
                            })
            machine = pe.FILE_HEADER.Machine
            export_directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
            export_symbols = export_directory.symbols if export_directory else []
            exports = [{
                "name": entry.name.decode("utf-8", "replace") if entry.name else None,
                "ordinal": entry.ordinal, "rva": hex(entry.address),
                "address": hex(pe.OPTIONAL_HEADER.ImageBase + entry.address),
                "forwarder": entry.forwarder.decode("utf-8", "replace") if entry.forwarder else None,
            } for entry in export_symbols[:max_exports]]
            clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
            signs: list[dict[str, str]] = []
            if clr.VirtualAddress and clr.Size:
                signs.append({"runtime": ".NET/CLI", "basis": "CLR data directory present",
                              "confidence": "observed"})
            for dll in sorted(dlls):
                name = dll.lower()
                runtime = ("CPython" if name.startswith("python") and name.endswith(".dll")
                           else "Microsoft C/C++ runtime" if name.startswith(("vcruntime", "msvcp"))
                           else None)
                if runtime:
                    signs.append({"runtime": runtime, "basis": f"imports {dll}",
                                  "confidence": "inferred"})
            details = {
                "architecture": {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64",
                                 0xA641: "ARM64EC", 0x1C4: "ARM"}.get(machine, "unknown"),
                "machine": f"0x{machine:04x}",
                "bitness": 64 if pe.OPTIONAL_HEADER.Magic == 0x20B else 32,
                "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
                "subsystem": pe.OPTIONAL_HEADER.Subsystem,
                "timestamp_raw": pe.FILE_HEADER.TimeDateStamp,
                "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
                "is_dotnet": bool(clr.VirtualAddress and clr.Size),
                "linker_version": f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}."
                                  f"{pe.OPTIONAL_HEADER.MinorLinkerVersion}",
                "runtime_signs": signs, "import_dlls": sorted(dlls),
                "imports": imports, "import_count": total, "imports_truncated": total > len(imports),
                "exports": exports, "export_count": len(export_symbols),
                "exports_truncated": len(export_symbols) > len(exports),
                "sections": [{"name": section.Name.rstrip(b"\0").decode("ascii", "replace"),
                              "virtual_address": hex(section.VirtualAddress),
                              "virtual_size": section.Misc_VirtualSize,
                              "raw_size": section.SizeOfRawData,
                              "entropy": round(section.get_entropy(), 4),
                              "characteristics": hex(section.Characteristics)}
                             for section in pe.sections],
                "parser_warnings": pe.get_warnings(),
            }
        diec = config.tool_path("diec")
        die_result = (run_command([str(diec), "-j", str(path)], timeout=config.process_timeout)
                      if diec.is_file() else missing_tool(diec))
        if die_result.get("ok") and not die_result.get("output_truncated"):
            try:
                die_result["data"] = json.loads(die_result["stdout"])
                del die_result["stdout"]
            except (ValueError, KeyError):
                pass
        return {"ok": True, "available": True, "target": str(path),
                "sha256": file_sha256(path), "size": path.stat().st_size,
                "pe": details, "diec": die_result,
                "limitations": ["Compiler identity requires DIE evidence; linker/runtime signs are clues.",
                                "PE timestamps may be reproducible-build values or modified."]}
    except (OSError, ValueError, pefile.PEFormatError) as exc:
        return failure("invalid_target", str(exc), target=str(target))
