"""Windows PE resource extraction (built-in pefile extractor + optional Resource Hacker CLI)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pefile

from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, missing_tool, run_command, target_file

RT_NAMES = {
    1: "RT_CURSOR",
    2: "RT_BITMAP",
    3: "RT_ICON",
    4: "RT_MENU",
    5: "RT_DIALOG",
    6: "RT_STRING",
    7: "RT_FONTDIR",
    8: "RT_FONT",
    9: "RT_ACCELERATOR",
    10: "RT_RCDATA",
    11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR",
    14: "RT_GROUP_ICON",
    16: "RT_VERSION",
    17: "RT_DLGINCLUDE",
    19: "RT_PLUGPLAY",
    20: "RT_VXD",
    21: "RT_ANICURSOR",
    22: "RT_ANIICON",
    23: "RT_HTML",
    24: "RT_MANIFEST",
}


def _extract_version_info(pe: pefile.PE) -> dict[str, Any]:
    info: dict[str, Any] = {}
    if hasattr(pe, "VS_FIXEDFILEINFO") and pe.VS_FIXEDFILEINFO:
        ffi = pe.VS_FIXEDFILEINFO[0]
        info["file_version"] = (
            f"{(ffi.FileVersionMS >> 16) & 0xFFFF}.{ffi.FileVersionMS & 0xFFFF}."
            f"{(ffi.FileVersionLS >> 16) & 0xFFFF}.{ffi.FileVersionLS & 0xFFFF}"
        )
        info["product_version"] = (
            f"{(ffi.ProductVersionMS >> 16) & 0xFFFF}.{ffi.ProductVersionMS & 0xFFFF}."
            f"{(ffi.ProductVersionLS >> 16) & 0xFFFF}.{ffi.ProductVersionLS & 0xFFFF}"
        )
    strings: dict[str, str] = {}
    for fileinfo in getattr(pe, "FileInfo", []):
        entries = fileinfo if isinstance(fileinfo, list) else [fileinfo]
        for entry in entries:
            if getattr(entry, "Key", b"") == b"StringFileInfo":
                for st in getattr(entry, "StringTable", []):
                    for k, v in st.entries.items():
                        key = k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)
                        val = v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)
                        strings[key] = val
    if strings:
        info["strings"] = strings
    return info


def extract_resources(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    backend: str = "auto",
    dump_files: bool = True,
    max_entries: int = 500,
) -> dict[str, Any]:
    """Extract Windows PE resources (VersionInfo, Manifest XML, Dialogs, RCDATA, Icons)."""
    if backend not in {"auto", "pefile", "resource_hacker"}:
        return failure("invalid_argument", "backend must be 'auto', 'pefile', or 'resource_hacker'.")
    if not 1 <= max_entries <= 5000:
        return failure("invalid_argument", "max_entries must be between 1 and 5000.")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    rh_bin = config.tool_path("resource_hacker")
    if backend == "resource_hacker":
        if not rh_bin.is_file():
            return missing_tool(rh_bin)
        run_dir = workspace.new_run(path, "resource_hacker")
        rc_out = run_dir / f"{path.stem}.rc"
        cmd = [
            str(rh_bin),
            "-open", str(path),
            "-save", str(rc_out),
            "-action", "extract",
            "-mask", ",,,",
        ]
        proc = run_command(cmd, timeout=config.process_timeout, logs_dir=run_dir)
        extracted = [str(p) for p in sorted(run_dir.rglob("*")) if p.is_file() and p.name not in {"stdout.log", "stderr.log", "manifest.json"}]
        return {
            **proc,
            "engine": "resource_hacker",
            "target": str(path),
            "sha256": file_sha256(path),
            "run_dir": str(run_dir),
            "extracted_files": extracted[:max_entries],
            "extracted_count": len(extracted),
        }

    run_dir = workspace.new_run(path, "pe_resources") if dump_files else None
    dump_root = (run_dir / "extracted") if run_dir else None
    if dump_root:
        dump_root.mkdir(parents=True, exist_ok=True)

    try:
        with pefile.PE(str(path), fast_load=True) as pe:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
            )
            version_info = _extract_version_info(pe)
            manifests: list[str] = []
            entries: list[dict[str, Any]] = []
            type_counts: dict[str, int] = {}

            res_dir = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
            if res_dir is not None:
                for type_entry in res_dir.entries:
                    type_name = (
                        str(type_entry.name)
                        if type_entry.name is not None
                        else RT_NAMES.get(type_entry.struct.Id, f"TYPE_{type_entry.struct.Id}")
                    )
                    if not hasattr(type_entry, "directory"):
                        continue
                    for id_entry in type_entry.directory.entries:
                        res_id = (
                            str(id_entry.name)
                            if id_entry.name is not None
                            else str(id_entry.struct.Id)
                        )
                        if not hasattr(id_entry, "directory"):
                            continue
                        for lang_entry in id_entry.directory.entries:
                            data_rva = lang_entry.data.struct.OffsetToData
                            size = lang_entry.data.struct.Size
                            lang_id = lang_entry.struct.Id
                            blob = pe.get_memory_mapped_image()[data_rva : data_rva + size]
                            type_counts[type_name] = type_counts.get(type_name, 0) + 1

                            if type_name == "RT_MANIFEST" and len(manifests) < 4:
                                manifests.append(blob.decode("utf-8", "replace"))

                            saved_path: str | None = None
                            if dump_root is not None and len(entries) < max_entries:
                                ext = ".xml" if type_name == "RT_MANIFEST" else ".html" if type_name == "RT_HTML" else ".bin"
                                safe_type = "".join(c if c.isalnum() or c in "._-" else "_" for c in type_name)
                                safe_id = "".join(c if c.isalnum() or c in "._-" else "_" for c in res_id)
                                out_file = dump_root / f"{safe_type}_{safe_id}_lang{lang_id}{ext}"
                                out_file.write_bytes(blob)
                                saved_path = str(out_file)

                            if len(entries) < max_entries:
                                entries.append({
                                    "type": type_name,
                                    "id": res_id,
                                    "lang": lang_id,
                                    "rva": hex(data_rva),
                                    "size": size,
                                    "file": saved_path,
                                })

        result: dict[str, Any] = {
            "ok": True,
            "available": True,
            "engine": "pefile_resources",
            "resource_hacker_installed": rh_bin.is_file(),
            "target": str(path),
            "sha256": file_sha256(path),
            "version_info": version_info,
            "manifests": manifests,
            "type_counts": type_counts,
            "resource_count": sum(type_counts.values()),
            "entries_truncated": sum(type_counts.values()) > len(entries),
            "entries": entries,
        }
        if run_dir is not None:
            result["run_dir"] = str(run_dir)
            (run_dir / "resources.json").write_text(
                json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8",
            )
        return result
    except (OSError, ValueError, pefile.PEFormatError) as exc:
        return failure("invalid_target", str(exc), target=str(target))
