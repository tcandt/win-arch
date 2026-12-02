"""C++ Class & MSVC RTTI Class-Graph analyzer adapter (full PE32 and PE64 support)."""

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

TYPE_DESC_RE = re.compile(rb"\.\?A[VUW][A-Za-z0-9_@?$<>,-]{1,220}@@\x00")


def _scan_pe64_rtti(path: Path) -> dict[str, Any]:
    """Build an evidence-backed MSVC PE32+ (x64) RTTI Class Graph.

    RC.05: Recovers:
      1. Concrete classes from CompleteObjectLocators (signature == 1, pSelf == col_rva)
      2. Base & abstract classes from ClassHierarchyDescriptor -> BaseClassArray -> BaseClassDescriptor
      3. Standalone TypeDescriptors (.?AV...@@ / .?AU...@@) present in data sections
      4. Explicit inheritance edges (derived -> base, multiple inheritance, virtual base flags)
      5. 64-bit VTables and virtual method pointers in executable sections
    Every class and edge includes exact binary RVA/VA evidence references.
    """
    raw = path.read_bytes()
    with pefile.PE(data=raw, fast_load=True) as pe:
        if pe.OPTIONAL_HEADER.Magic != 0x20B:
            raise ValueError("Not a PE32+ (64-bit) image.")
        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        text_ranges: list[tuple[int, int]] = []
        data_secs: list[tuple[str, int, int, bytes]] = []
        all_secs: list[tuple[str, int, int, bytes]] = []

        for sec in pe.sections:
            name = sec.Name.rstrip(b"\0").decode("ascii", "replace")
            rva = int(sec.VirtualAddress)
            blob = sec.get_data()[: max(sec.Misc_VirtualSize, sec.SizeOfRawData)]
            vsize = len(blob)
            all_secs.append((name, rva, vsize, blob))
            if sec.Characteristics & 0x20000000:
                text_ranges.append((image_base + rva, image_base + rva + vsize))
            else:
                data_secs.append((name, rva, vsize, blob))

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

        col_by_va: dict[int, dict[str, Any]] = {}
        classes_by_td: dict[int, dict[str, Any]] = {}
        inheritance_edges: list[dict[str, Any]] = []
        seen_edges: set[tuple[str, str]] = set()

        def _ensure_class(td_rva: int, raw_name: str, *, recovery_source: str, evidence_ref: str) -> dict[str, Any]:
            demangled, demangle_src = rtti_scanner.demangle(raw_name)
            classification, libs = rtti_scanner.classify(demangled)
            entry = classes_by_td.get(td_rva)
            if entry is None:
                entry = {
                    "name": demangled,
                    "raw_name": raw_name,
                    "demangle_source": demangle_src,
                    "type_descriptor_va": hex(image_base + td_rva),
                    "type_descriptor_rva": hex(td_rva),
                    "classification": classification,
                    "libraries": libs,
                    "has_complete_object_locator": False,
                    "role": "base_or_abstract_candidate",
                    "recovery_sources": [],
                    "evidence_refs": [],
                    "base_classes": [],
                    "base_class_descriptors": [],
                    "vftables": [],
                }
                classes_by_td[td_rva] = entry
            if recovery_source not in entry["recovery_sources"]:
                entry["recovery_sources"].append(recovery_source)
            if evidence_ref not in entry["evidence_refs"]:
                entry["evidence_refs"].append(evidence_ref)
            return entry

        # 1. Discover valid MSVC x64 CompleteObjectLocators (24 bytes):
        #    signature==1, offset, cdOffset, pTypeDescriptor(rva), pClassDescriptor(rva), pSelf(rva == col_rva)
        for _sec_name, srva, svsize, sblob in data_secs:
            limit = svsize - 24
            for off in range(0, max(0, limit + 1), 4):
                sig, m_offset, cd_offset, td_rva, chd_rva, self_rva = struct.unpack_from("<IIIIII", sblob, off)
                col_rva = srva + off
                if sig != 1 or self_rva != col_rva or td_rva == 0 or chd_rva == 0:
                    continue
                td_name_bytes = _read_cstr_rva(td_rva + 16)
                if not td_name_bytes or not td_name_bytes.startswith((b".?AV", b".?AU", b".?AW")):
                    continue
                raw_name = td_name_bytes.decode("ascii", "replace")
                col_va = image_base + col_rva

                cls_entry = _ensure_class(
                    td_rva, raw_name,
                    recovery_source="complete_object_locator",
                    evidence_ref=f"COL:{hex(col_va)}",
                )
                cls_entry["has_complete_object_locator"] = True
                cls_entry["role"] = "concrete_class"
                cls_entry["class_hierarchy_descriptor_rva"] = hex(chd_rva)

                # Parse ClassHierarchyDescriptor (16 bytes): sig, attrs, numBaseClasses, pBaseClassArray(rva)
                chd_bytes = _read_rva(chd_rva, 16)
                if chd_bytes is not None:
                    _chd_sig, chd_attrs, num_bases, bca_rva = struct.unpack("<IIII", chd_bytes)
                    cls_entry["multiple_inheritance"] = bool(chd_attrs & 0x1)
                    cls_entry["virtual_inheritance"] = bool(chd_attrs & 0x2)
                    if 1 <= num_bases <= 64 and bca_rva:
                        arr_bytes = _read_rva(bca_rva, num_bases * 4)
                        if arr_bytes is not None:
                            for idx in range(num_bases):
                                bcd_rva = struct.unpack_from("<I", arr_bytes, idx * 4)[0]
                                # RTTIBaseClassDescriptor (28 bytes):
                                # pTypeDescriptor(u32), numContainedBases(u32), pmd(mdisp:i32, pdisp:i32, vdisp:i32), attrs(u32), pClassDescriptor(u32)
                                bcd_bytes = _read_rva(bcd_rva, 28)
                                if bcd_bytes is None:
                                    continue
                                base_td_rva, num_contained, mdisp, pdisp, vdisp, bcd_attrs, _base_chd = struct.unpack("<IIiiiII", bcd_bytes)
                                bname_bytes = _read_cstr_rva(base_td_rva + 16)
                                if not bname_bytes or not bname_bytes.startswith((b".?AV", b".?AU", b".?AW")):
                                    continue
                                b_raw = bname_bytes.decode("ascii", "replace")
                                base_entry = _ensure_class(
                                    base_td_rva, b_raw,
                                    recovery_source="base_class_descriptor",
                                    evidence_ref=f"BCD:{hex(image_base + bcd_rva)}",
                                )
                                b_demangled = base_entry["name"]
                                if b_demangled != cls_entry["name"]:
                                    if b_demangled not in cls_entry["base_classes"]:
                                        cls_entry["base_classes"].append(b_demangled)
                                    bcd_rec = {
                                        "base_class": b_demangled,
                                        "bcd_rva": hex(bcd_rva),
                                        "type_descriptor_rva": hex(base_td_rva),
                                        "mdisp": mdisp,
                                        "pdisp": pdisp,
                                        "vdisp": vdisp,
                                        "is_virtual_base": pdisp >= 0,
                                        "num_contained_bases": num_contained,
                                        "attributes": hex(bcd_attrs),
                                    }
                                    cls_entry["base_class_descriptors"].append(bcd_rec)
                                    edge_key = (cls_entry["name"], b_demangled)
                                    if edge_key not in seen_edges:
                                        seen_edges.add(edge_key)
                                        inheritance_edges.append({
                                            "derived": cls_entry["name"],
                                            "base": b_demangled,
                                            "mdisp": mdisp,
                                            "is_virtual_base": pdisp >= 0,
                                            "evidence_bcd_rva": hex(bcd_rva),
                                            "evidence_chd_rva": hex(chd_rva),
                                        })

                col_by_va[col_va] = {
                    "col_va": hex(col_va),
                    "col_rva": hex(col_rva),
                    "offset": m_offset,
                    "cd_offset": cd_offset,
                    "td_rva": td_rva,
                }

        # 2. Scan data sections for standalone TypeDescriptors not already reached via COL/BCD
        for sec_name, srva, _svsize, sblob in data_secs:
            for match in TYPE_DESC_RE.finditer(sblob):
                name_off = match.start()
                if name_off < 16:
                    continue
                td_rva = srva + name_off - 16
                if td_rva in classes_by_td:
                    continue
                # Verify pVFTable slot at td_rva looks like an aligned image pointer or zeroed type_info slot
                pvft = struct.unpack_from("<Q", sblob, name_off - 16)[0]
                spare = struct.unpack_from("<Q", sblob, name_off - 8)[0]
                if spare != 0:
                    continue
                if pvft != 0 and not (image_base <= pvft < image_base + 0x40000000):
                    continue
                raw_name = match.group(0)[:-1].decode("ascii", "replace")
                _ensure_class(
                    td_rva, raw_name,
                    recovery_source="standalone_type_descriptor",
                    evidence_ref=f"TD:{sec_name}:{hex(image_base + td_rva)}",
                )

        # 3. Scan data sections for 8-byte pointers to discovered COLs -> VTable slots
        vftable_count = 0
        if col_by_va:
            for _sec_name, srva, svsize, sblob in data_secs:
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
        concrete_count = sum(1 for c in classes if c["has_complete_object_locator"])
        base_only_count = sum(1 for c in classes if not c["has_complete_object_locator"])
        return {
            "bitness": 64,
            "image_base": hex(image_base),
            "type_count": len(classes),
            "type_descriptor_count": len(classes),
            "concrete_class_count": concrete_count,
            "base_only_class_count": base_only_count,
            "hierarchy_edge_count": len(inheritance_edges),
            "vftable_count": vftable_count,
            "class_graph": {
                "nodes": [
                    {
                        "name": c["name"],
                        "role": c["role"],
                        "type_descriptor_rva": c["type_descriptor_rva"],
                        "vftable_count": len(c["vftables"]),
                        "recovery_sources": c["recovery_sources"],
                    }
                    for c in classes
                ],
                "edges": inheritance_edges,
            },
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
    """Recover MSVC C++ RTTI class descriptors, class graph, vftables, and business seeds (PE32 & PE64)."""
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
            **pe64_res,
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
                "concrete_class_count": 0,
                "base_only_class_count": 0,
                "hierarchy_edge_count": 0,
                "vftable_count": 0,
                "classification_counts": {},
                "class_graph": {"nodes": [], "edges": []},
                "classes_truncated": False,
                "classes": [],
                "top_seeds": [],
                "artifacts": [art],
                "note": "No MSVC x64 RTTI descriptors found (target may be C, Itanium ABI, or compiled with /GR-).",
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
            "concrete_class_count": pe64_res["concrete_class_count"],
            "base_only_class_count": pe64_res["base_only_class_count"],
            "hierarchy_edge_count": pe64_res["hierarchy_edge_count"],
            "vftable_count": pe64_res["vftable_count"],
            "classification_counts": classification_counts,
            "class_graph": pe64_res["class_graph"],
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
