"""Windows PE resource extraction (built-in pefile extractor + optional Resource Hacker CLI)."""

from __future__ import annotations

import json
import struct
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


DIALOG_CONTROL_ATOMS = {
    0x0080: "Button",
    0x0081: "Edit",
    0x0082: "Static",
    0x0083: "ListBox",
    0x0084: "ScrollBar",
    0x0085: "ComboBox",
}


def _read_utf16z(blob: bytes, off: int) -> tuple[str, int]:
    pos = off
    while pos + 2 <= len(blob):
        if blob[pos : pos + 2] == b"\x00\x00":
            return blob[off:pos].decode("utf-16-le", "replace"), pos + 2
        pos += 2
    return blob[off:].decode("utf-16-le", "replace"), len(blob)


def _read_sz_or_ord(blob: bytes, off: int) -> tuple[str | int, int]:
    if off + 2 > len(blob):
        return "", len(blob)
    first = struct.unpack_from("<H", blob, off)[0]
    if first == 0x0000:
        return "", off + 2
    if first == 0xFFFF:
        if off + 4 > len(blob):
            return 0, len(blob)
        ord_val = struct.unpack_from("<H", blob, off + 2)[0]
        return ord_val, off + 4
    return _read_utf16z(blob, off)


def _decode_rt_string(res_id: str, blob: bytes) -> list[dict[str, Any]]:
    """Decode Win32 RT_STRING 16-slot UTF-16LE string table block."""
    try:
        block_id = int(res_id)
    except ValueError:
        return []
    base_id = (block_id - 1) * 16
    pos = 0
    out: list[dict[str, Any]] = []
    for idx in range(16):
        if pos + 2 > len(blob):
            break
        slen = struct.unpack_from("<H", blob, pos)[0]
        pos += 2
        byte_len = slen * 2
        if pos + byte_len > len(blob):
            break
        if slen > 0:
            text = blob[pos : pos + byte_len].decode("utf-16-le", "replace")
            out.append({"string_id": base_id + idx, "text": text})
        pos += byte_len
    return out


def _decode_rt_menu(res_id: str, blob: bytes) -> dict[str, Any]:
    """Decode Win32 RT_MENU / MENUEX header and item IDs."""
    if len(blob) < 4:
        return {"id": res_id, "items": []}
    version, offset = struct.unpack_from("<HH", blob, 0)
    pos = 4 + offset
    items: list[dict[str, Any]] = []
    if version == 0:
        # Standard MENUITEMTEMPLATEHEADER
        while pos + 2 <= len(blob) and len(items) < 256:
            flags = struct.unpack_from("<H", blob, pos)[0]
            pos += 2
            is_popup = bool(flags & 0x0010)
            menu_id: int | None = None
            if not is_popup:
                if pos + 2 > len(blob):
                    break
                menu_id = struct.unpack_from("<H", blob, pos)[0]
                pos += 2
            text, pos = _read_utf16z(blob, pos)
            items.append({"id": menu_id, "text": text, "is_popup": is_popup, "flags": hex(flags)})
    elif version == 1:
        # MENUEX_TEMPLATE_HEADER (helpId u32 precedes items)
        if pos + 4 <= len(blob):
            pos += 4
        while pos + 14 <= len(blob) and len(items) < 256:
            pos = (pos + 3) & ~3
            if pos + 14 > len(blob):
                break
            _mtype, _mstate, menu_id, b_res_info = struct.unpack_from("<IIIH", blob, pos)
            pos += 14
            text, pos = _read_utf16z(blob, pos)
            is_popup = bool(b_res_info & 0x01)
            if is_popup:
                pos = (pos + 3) & ~3
                if pos + 4 <= len(blob):
                    pos += 4
            items.append({"id": menu_id if menu_id else None, "text": text, "is_popup": is_popup})
    return {"id": res_id, "version": version, "items": items}


def _decode_rt_dialog(res_id: str, blob: bytes) -> dict[str, Any]:
    """Decode Win32 RT_DIALOG (DLGTEMPLATE or DLGTEMPLATEEX) caption and controls."""
    if len(blob) < 18:
        return {"id": res_id, "controls": []}
    w0, w1 = struct.unpack_from("<HH", blob, 0)
    controls: list[dict[str, Any]] = []
    if w0 == 1 and w1 == 0xFFFF and len(blob) >= 26:
        # DLGTEMPLATEEX
        _ver, _sig, _help_id, _ex_style, style, count, x, y, cx, cy = struct.unpack_from("<HHIIIHhhhh", blob, 0)
        pos = 26
        _menu, pos = _read_sz_or_ord(blob, pos)
        _wclass, pos = _read_sz_or_ord(blob, pos)
        caption, pos = _read_utf16z(blob, pos)
        if style & 0x40:  # DS_SETFONT
            if pos + 6 <= len(blob):
                pos += 6  # pointsize(2), weight(2), italic(1), charset(1)
                _font, pos = _read_utf16z(blob, pos)
        for _ in range(min(count, 256)):
            pos = (pos + 3) & ~3
            if pos + 24 > len(blob):
                break
            _ch, _cex, cstyle, cx0, cy0, ccx, ccy, cid = struct.unpack_from("<IIIhhhhI", blob, pos)
            pos += 24
            cclass, pos = _read_sz_or_ord(blob, pos)
            ctitle, pos = _read_sz_or_ord(blob, pos)
            if pos + 2 <= len(blob):
                extra = struct.unpack_from("<H", blob, pos)[0]
                pos += 2 + extra
            class_name = DIALOG_CONTROL_ATOMS.get(cclass, cclass) if isinstance(cclass, int) else cclass
            controls.append({
                "id": cid if cid != 0xFFFFFFFF else -1,
                "class": class_name,
                "title": ctitle,
                "style": hex(cstyle),
                "rect": [cx0, cy0, ccx, ccy],
            })
        return {"id": res_id, "extended": True, "caption": caption, "style": hex(style), "rect": [x, y, cx, cy], "controls": controls}

    # Standard DLGTEMPLATE
    style, _ex_style, count, x, y, cx, cy = struct.unpack_from("<IIHhhhh", blob, 0)
    pos = 18
    _menu, pos = _read_sz_or_ord(blob, pos)
    _wclass, pos = _read_sz_or_ord(blob, pos)
    caption, pos = _read_utf16z(blob, pos)
    if style & 0x40:
        if pos + 2 <= len(blob):
            pos += 2
            _font, pos = _read_utf16z(blob, pos)
    for _ in range(min(count, 256)):
        pos = (pos + 3) & ~3
        if pos + 18 > len(blob):
            break
        cstyle, _cex, cx0, cy0, ccx, ccy, cid = struct.unpack_from("<IIhhhhH", blob, pos)
        pos += 18
        cclass, pos = _read_sz_or_ord(blob, pos)
        ctitle, pos = _read_sz_or_ord(blob, pos)
        if pos + 2 <= len(blob):
            extra = struct.unpack_from("<H", blob, pos)[0]
            pos += 2 + extra
        class_name = DIALOG_CONTROL_ATOMS.get(cclass, cclass) if isinstance(cclass, int) else cclass
        controls.append({
            "id": cid,
            "class": class_name,
            "title": ctitle,
            "style": hex(cstyle),
            "rect": [cx0, cy0, ccx, ccy],
        })
    return {"id": res_id, "extended": False, "caption": caption, "style": hex(style), "rect": [x, y, cx, cy], "controls": controls}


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
            parsed_strings: list[dict[str, Any]] = []
            parsed_menus: list[dict[str, Any]] = []
            parsed_dialogs: list[dict[str, Any]] = []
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
                            elif type_name == "RT_STRING" and len(parsed_strings) < 512:
                                parsed_strings.extend(_decode_rt_string(res_id, blob))
                            elif type_name == "RT_MENU" and len(parsed_menus) < 64:
                                parsed_menus.append(_decode_rt_menu(res_id, blob))
                            elif type_name == "RT_DIALOG" and len(parsed_dialogs) < 64:
                                parsed_dialogs.append(_decode_rt_dialog(res_id, blob))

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
            "parsed_strings": parsed_strings,
            "parsed_menus": parsed_menus,
            "parsed_dialogs": parsed_dialogs,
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
