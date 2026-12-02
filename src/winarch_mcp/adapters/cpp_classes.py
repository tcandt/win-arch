"""C++ Class & MSVC RTTI topology analyzer adapter (supports both PE32 and PE64)."""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any

import pefile

from ..artifacts import validate_artifact
from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from . import rtti_scanner
from .common import failure, target_file

TYPE_DESC_RE = re.compile(rb"\.\?A[VU][^ \x00]{1,240}@@\x00")


def _scan_pe64_rtti(path: Path) -> dict[str, Any]:
    """Scan a 64-bit MSVC PE32+ binary for RVA-based RTTI (signature=1) COLs, CHDs, and VTables."""
    raw = path.read_bytes()
    with pefile.PE(data=raw, fast_load=True) as pe:
        if pe.OPTIONAL_HEADER.Magic != 0x20B:
            raise ValueError("Not a PE32+ (64-bit) image.")
        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        text_ranges: list[tuple[int, int]] = []
        rdata_secs: list[tuple[str, int, int, bytes]] = []
        all_secs: list[tuple[str, int, int, bytes]] = []

        for sec in pe.sections:
            name = sec.Name.rstrip(b"\0").decode("ascii", "replace")
            rva = int(sec.VirtualAddress)
            blob = sec.get_data()[: max(sec.Misc_VirtualSize, sec.SizeOfRawData)]
            vsize = len(blob)
            all_secs.append((name, rva, vsize, blob))
            if sec.Characteristics & 0x20000000:
                text_ranges.append((image_base + rva, image_base + rva + vsize))
            if not (sec.Characteristics & 0x20000000):
                rdata_secs.append((name, rva, vsize, blob))

        def _read_rva(rva: int, length: int) -> bytes | None:
            for _name, srva, svsize, sblob in all_secs:
                if srva <= rva and rva + length <= srva + svsize:
                    off = rva - srva
                    return sblob[off : off + length]
            return None

        def _read_cstr_rva(rva: int, max_len: int = 256) -> bytes | None:
            for _name, srva, svsize, sblob in all_secs:
                if srva <= rva < srva + svsize:
                    off = rva - srva
                    end = sblob.find(b"\x00", off, min(svsize, off + max_len))
                    if end != -1:
                        return sblob[off:end]
            return None

        def _is_in_text(va: int) -> bool:
            return any(lo <= va < hi for lo, hi in text_ranges)

        # 1. Discover valid MSVC x64 CompleteObjectLocators (24 bytes):
        #    signature==1, offset, cdOffset, pTypeDescriptor(rva), pClassDescriptor(rva), pSelf(rva == col_rva)
        col_by_va: dict[int, dict[str, Any]] = {}
        classes_by_td: dict[int, dict[str, Any]] = {}

        for _sec_name, srva, svsize, sblob in rdata_secs:
            limit = svsize - 24
            for off in range(0, max(0, limit + 1), 4):
                sig, m_offset, cd_offset, td_rva, chd_rva, self_rva = struct.unpack_from("<IIIIII", sblob, off)
                col_rva = srva + off
                if sig != 1 or self_rva != col_rva:
                    continue
                if td_rva == 0 or chd_rva == 0:
                    continue
                # TypeDescriptor on x64: [pVFTable: u64, spare: u64, name: ".?AV...@@\0"]
                td_name_bytes = _read_cstr_rva(td_rva + 16)
                if not td_name_bytes or not td_name_bytes.startswith((b".?AV", b".?AU", b".?AW")):
                    continue
                raw_name = td_name_bytes.decode("ascii", "replace")
                demangled, demangle_src = rtti_scanner.demangle(raw_name)
                classification, libs = rtti_scanner.classify(demangled)

                # Parse ClassHierarchyDescriptor (16 bytes): sig, attrs, numBaseClasses, pBaseClassArray(rva)
                base_classes: list[str] = []
                chd_bytes = _read_rva(chd_rva, 16)
                if chd_bytes is not None:
                    _chd_sig, _chd_attrs, num_bases, bca_rva = struct.unpack("<IIII", chd_bytes)
                    if 1 <= num_bases <= 64 and bca_rva:
                        arr_bytes = _read_rva(bca_rva, num_bases * 4)
                        if arr_bytes is not None:
                            for idx in range(num_bases):
                                bcd_rva = struct.unpack_from("<I", arr_bytes, idx * 4)[0]
                                bcd_bytes = _read_rva(bcd_rva, 4)
                                if bcd_bytes is not None:
                                    base_td_rva = struct.unpack("<I", bcd_bytes)[0]
                                    bname_bytes = _read_cstr_rva(base_td_rva + 16)
                                    if bname_bytes:
                                        b_demangled, _ = rtti_scanner.demangle(bname_bytes.decode("ascii", "replace"))
                                        if b_demangled != demangled:
                                            base_classes.append(b_demangled)

                col_va = image_base + col_rva
                col_info = {
                    "col_va": hex(col_va),
                    "col_rva": hex(col_rva),
                    "offset": m_offset,
                    "cd_offset": cd_offset,
                    "td_rva": td_rva,
                }
                col_by_va[col_va] = col_info

                cls_entry = classes_by_td.setdefault(td_rva, {
                    "name": demangled,
                    "raw_name": raw_name,
                    "demangle_source": demangle_src,
                    "type_descriptor_va": hex(image_base + td_rva),
                    "type_descriptor_rva": hex(td_rva),
                    "classification": classification,
                    "libraries": libs,
                    "base_classes": base_classes,
                    "vftables": [],
                })
                if base_classes and not cls_entry["base_classes"]:
                    cls_entry["base_classes"] = base_classes

        # 2. Scan non-executable sections for 8-byte pointers to discovered COLs -> immediately followed by vtable slots
        vftable_count = 0
        if col_by_va:
            for _sec_name, srva, svsize, sblob in rdata_secs:
                limit = svsize - 16
                for off in range(0, max(0, limit + 1), 8):
                    ptr = struct.unpack_from("<Q", sblob, off)[0]
                    if ptr not in col_by_va:
                        continue
                    col_info = col_by_va[ptr]
                    vftable_rva = srva + off + 8
                    vftable_va = image_base + vftable_rva
                    methods: list[dict[str, Any]] = []
                    slot_off = off + 8
                    idx = 0
                    while slot_off + 8 <= svsize and idx < 256:
                        fn_va = struct.unpack_from("<Q", sblob, slot_off)[0]
                        if not _is_in_text(fn_va):
                            break
                        methods.append({
                            "index": idx,
                            "va": hex(fn_va),
                            "rva": hex(fn_va - image_base),
                        })
                        slot_off += 8
                        idx += 1
                    if methods:
                        vftable_count += 1
                        classes_by_td[col_info["td_rva"]]["vftables"].append({
                            "va": hex(vftable_va),
                            "rva": hex(vftable_rva),
                            "col_va": col_info["col_va"],
                            "offset": col_info["offset"],
                            "method_count": len(methods),
                            "methods": methods,
                        })

        classes = sorted(classes_by_td.values(), key=lambda c: c["name"])
        return {
            "bitness": 64,
            "image_base": hex(image_base),
            "type_count": len(classes),
            "vftable_count": vftable_count,
            "classes": classes,
        }


def analyze_cpp_classes(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    max_seeds: int = 100,
    max_classes: int = 200,
    query: str = "",
) -> dict[str, Any]:
    """Recover MSVC C++ RTTI class descriptors, hierarchy, vftables, and business seeds (PE32 & PE64)."""
    if not 1 <= max_seeds <= 1000:
        return failure("invalid_argument", "max_seeds must be between 1 and 1000.")
    if not 1 <= max_classes <= 2000:
        return failure("invalid_argument", "max_classes must be between 1 and 2000.")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    try:
        with pefile.PE(str(path), fast_load=True) as pe:
            bitness = 64 if pe.OPTIONAL_HEADER.Magic == 0x20B else 32
    except (OSError, pefile.PEFormatError) as exc:
        return failure("unsupported_format", f"Target is not a valid Windows PE binary: {exc}", status="UNSUPPORTED")

    run_dir = workspace.new_run(path, "cpp_rtti")
    out_dir = run_dir / "rtti"
    out_dir.mkdir(parents=True, exist_ok=True)
    digest = file_sha256(path)

    if bitness == 64:
        try:
            pe64_res = _scan_pe64_rtti(path)
        except Exception as exc:
            return failure("rtti_analysis_failed", str(exc), target=str(path), run_dir=str(run_dir))

        classes = pe64_res["classes"]
        rtti_file = out_dir / "rtti_classes.json"
        rtti_payload = {
            "target": str(path),
            "sha256": digest,
            "bitness": 64,
            "image_base": pe64_res["image_base"],
            "type_count": pe64_res["type_count"],
            "vftable_count": pe64_res["vftable_count"],
            "classes": classes,
        }
        rtti_file.write_text(json.dumps(rtti_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        art = validate_artifact(
            rtti_file, artifact_type="rtti_classes_json", engine_producer="cpp_rtti_analyzer",
            engine_version="3.1.0", run_id=run_dir.name, base_dir=run_dir, require_json=True,
        )

        needle = query.lower()
        filtered = [
            c for c in classes
            if not needle or needle in str(c.get("name", "")).lower() or needle in str(c.get("raw_name", "")).lower()
        ]
        classification_counts: dict[str, int] = {}
        for item in classes:
            cat = str(item.get("classification", "unclassified"))
            classification_counts[cat] = classification_counts.get(cat, 0) + 1

        if pe64_res["type_count"] == 0:
            return {
                "ok": True,
                "available": True,
                "status": "NOT_APPLICABLE",
                "rtti_found": False,
                "engine": "cpp_rtti_analyzer",
                "bitness": 64,
                "target": str(path),
                "sha256": digest,
                "run_dir": str(run_dir),
                "output_dir": str(out_dir),
                "type_count": 0,
                "vftable_count": 0,
                "classification_counts": {},
                "classes_truncated": False,
                "classes": [],
                "top_seeds": [],
                "artifacts": [art],
                "note": "No MSVC x64 RTTI CompleteObjectLocators found (target may be C or compiled without RTTI).",
            }

        return {
            "ok": True,
            "available": True,
            "status": "SUCCESS",
            "rtti_found": True,
            "engine": "cpp_rtti_analyzer",
            "bitness": 64,
            "target": str(path),
            "sha256": digest,
            "run_dir": str(run_dir),
            "output_dir": str(out_dir),
            "type_count": pe64_res["type_count"],
            "vftable_count": pe64_res["vftable_count"],
            "classification_counts": classification_counts,
            "classes_truncated": len(filtered) > max_classes,
            "classes": filtered[:max_classes],
            "top_seeds": [],
            "artifacts": [art],
        }

    # PE32 path via rtti_scanner
    try:
        summary = rtti_scanner.scan(path, out_dir, max_seeds=max_seeds)
    except Exception as exc:
        return failure("rtti_analysis_failed", str(exc), target=str(path), run_dir=str(run_dir))

    rtti_file = out_dir / "rtti_classes.json"
    seeds_file = out_dir / "business_seeds.json"
    rtti_data = json.loads(rtti_file.read_text(encoding="utf-8")) if rtti_file.is_file() else {}
    seeds_data = json.loads(seeds_file.read_text(encoding="utf-8")) if seeds_file.is_file() else {}

    all_classes = rtti_data.get("classes", [])
    needle = query.lower()
    classes = [
        c for c in all_classes
        if not needle or needle in str(c.get("name", "")).lower() or needle in str(c.get("raw_name", "")).lower()
    ]
    classification_counts = {}
    for item in all_classes:
        cat = str(item.get("classification", "unclassified"))
        classification_counts[cat] = classification_counts.get(cat, 0) + 1

    artifacts = [
        validate_artifact(
            f, artifact_type=f.stem, engine_producer="cpp_rtti_analyzer",
            engine_version="3.1.0", run_id=run_dir.name, base_dir=run_dir, require_json=True,
        )
        for f in (rtti_file, out_dir / "strings_catalog.json", seeds_file)
        if f.is_file()
    ]
    type_count = summary.get("type_count", 0)
    return {
        "ok": True,
        "available": True,
        "status": "SUCCESS" if type_count > 0 else "NOT_APPLICABLE",
        "rtti_found": type_count > 0,
        "engine": "cpp_rtti_analyzer",
        "bitness": 32,
        "target": str(path),
        "sha256": digest,
        "run_dir": str(run_dir),
        "output_dir": str(out_dir),
        "type_count": type_count,
        "vftable_count": summary.get("vftable_count", 0),
        "string_count": summary.get("string_count", 0),
        "xref_count": summary.get("xref_count", 0),
        "candidate_count": summary.get("candidate_count", 0),
        "classification_counts": classification_counts,
        "classes_truncated": len(classes) > max_classes,
        "classes": classes[:max_classes],
        "top_seeds": seeds_data.get("seeds", [])[: min(max_seeds, 50)],
        "artifacts": artifacts,
    }
