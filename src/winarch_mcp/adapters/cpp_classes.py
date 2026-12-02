"""C++ Class & MSVC RTTI Class-Graph analyzer adapter (canonical schema for PE32 and PE64)."""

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


def _extract_edges_from_preorder_bca(
    *,
    root_name: str,
    chd_attrs: int,
    chd_rva_hex: str,
    bca_entries: list[dict[str, Any]],
    edge_map: dict[tuple[str, str, str], dict[str, Any]],
    duplicate_counter: list[int],
) -> None:
    """Reconstruct DIRECT and TRANSITIVE inheritance edges from MSVC BaseClassArray preorder DFS."""
    is_multiple = bool(chd_attrs & 0x1)

    def _add_edge(
        derived: str,
        base: str,
        edge_kind: str,
        rec: dict[str, Any],
        via: str | None,
    ) -> None:
        if derived == base:
            return
        is_virt = bool(rec.get("is_virtual_base", False))
        style = "virtual" if is_virt else ("multiple_nonvirtual" if is_multiple else "single_nonvirtual")
        key = (derived, base, edge_kind)
        if key in edge_map:
            duplicate_counter[0] += 1
            return
        edge_map[key] = {
            "derived": derived,
            "base": base,
            "edge_kind": edge_kind,
            "is_direct": edge_kind == "DIRECT",
            "is_virtual_base": is_virt,
            "inheritance_style": style,
            "mdisp": int(rec.get("mdisp", 0)),
            "pdisp": int(rec.get("pdisp", -1)),
            "vdisp": int(rec.get("vdisp", 0)),
            "via_intermediate": via,
            "evidence_bcd_rva": rec.get("bcd_rva"),
            "evidence_chd_rva": chd_rva_hex,
        }

    # Walk immediate children of root_name using num_contained_bases preorder spans.
    # bca_entries[0] is normally root_name itself; if not, start at 0.
    start_idx = 1 if (bca_entries and bca_entries[0].get("name") == root_name) else 0
    n = len(bca_entries)

    def _walk_subtree(parent_name: str, idx: int, end_limit: int, ancestor_root: str | None, direct_via: str | None) -> int:
        pos = idx
        while pos < end_limit:
            rec = bca_entries[pos]
            bname = rec.get("name")
            span = max(0, int(rec.get("num_contained_bases", 0)))
            if bname and bname != parent_name:
                _add_edge(parent_name, bname, "DIRECT", rec, None)
                if ancestor_root and ancestor_root != parent_name and direct_via:
                    _add_edge(ancestor_root, bname, "TRANSITIVE", rec, direct_via)
            child_start = pos + 1
            child_end = min(n, child_start + span)
            if span > 0 and bname:
                _walk_subtree(
                    bname,
                    child_start,
                    child_end,
                    ancestor_root=root_name,
                    direct_via=direct_via or bname,
                )
            pos = child_end
        return pos

    _walk_subtree(root_name, start_idx, n, ancestor_root=None, direct_via=None)


def _canonical_graph_payload(
    *,
    bitness: int,
    image_base: int,
    classes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    vftable_count: int,
    duplicates_deduped: int,
) -> dict[str, Any]:
    classes_sorted = sorted(classes, key=lambda c: c["name"])
    edges_sorted = sorted(edges, key=lambda e: (e["derived"], e["edge_kind"], e["base"]))
    direct_bases_per_derived: dict[str, int] = {}
    for e in edges_sorted:
        if e["edge_kind"] == "DIRECT":
            direct_bases_per_derived[e["derived"]] = direct_bases_per_derived.get(e["derived"], 0) + 1
    for e in edges_sorted:
        if e["is_virtual_base"]:
            e["inheritance_style"] = "virtual"
        elif direct_bases_per_derived.get(e["derived"], 0) > 1:
            e["inheritance_style"] = "multiple_nonvirtual"
        else:
            e["inheritance_style"] = "single_nonvirtual"
    concrete_count = sum(1 for c in classes_sorted if c.get("has_complete_object_locator"))
    base_only_count = sum(1 for c in classes_sorted if not c.get("has_complete_object_locator"))
    direct_edges = sum(1 for e in edges_sorted if e["edge_kind"] == "DIRECT")
    transitive_edges = sum(1 for e in edges_sorted if e["edge_kind"] == "TRANSITIVE")

    return {
        "schema_version": "2.0",
        "bitness": bitness,
        "image_base": hex(image_base),
        "type_count": len(classes_sorted),
        "type_descriptor_count": len(classes_sorted),
        "concrete_class_count": concrete_count,
        "base_only_class_count": base_only_count,
        "direct_edge_count": direct_edges,
        "transitive_edge_count": transitive_edges,
        "hierarchy_edge_count": len(edges_sorted),
        "duplicate_relationships_deduplicated": duplicates_deduped,
        "vftable_count": vftable_count,
        "class_graph": {
            "schema_version": "2.0",
            "nodes": [
                {
                    "name": c["name"],
                    "raw_name": c.get("raw_name"),
                    "role": c["role"],
                    "is_concrete": bool(c.get("has_complete_object_locator")),
                    "is_abstract_or_base_only": not bool(c.get("has_complete_object_locator")),
                    "multiple_inheritance": bool(c.get("multiple_inheritance", False)),
                    "virtual_inheritance": bool(c.get("virtual_inheritance", False)),
                    "type_descriptor_rva": c.get("type_descriptor_rva"),
                    "type_descriptor_va": c.get("type_descriptor_va"),
                    "vftable_count": len(c.get("vftables", [])),
                    "classification": c.get("classification", "unclassified"),
                    "recovery_sources": c.get("recovery_sources", []),
                    "evidence_refs": c.get("evidence_refs", []),
                }
                for c in classes_sorted
            ],
            "edges": edges_sorted,
        },
        "classes": classes_sorted,
    }


def _scan_pe64_rtti(path: Path) -> dict[str, Any]:
    """Build an evidence-backed MSVC PE32+ (x64) RTTI Class Graph."""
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
        edge_map: dict[tuple[str, str, str], dict[str, Any]] = {}
        dup_counter = [0]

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
                    "role": "abstract_or_base_class",
                    "multiple_inheritance": False,
                    "virtual_inheritance": False,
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

        # 1. Discover valid MSVC x64 CompleteObjectLocators (24 bytes)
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

                chd_bytes = _read_rva(chd_rva, 16)
                if chd_bytes is not None:
                    _chd_sig, chd_attrs, num_bases, bca_rva = struct.unpack("<IIII", chd_bytes)
                    cls_entry["multiple_inheritance"] = bool(chd_attrs & 0x1)
                    cls_entry["virtual_inheritance"] = bool(chd_attrs & 0x2)
                    if 1 <= num_bases <= 64 and bca_rva:
                        arr_bytes = _read_rva(bca_rva, num_bases * 4)
                        if arr_bytes is not None:
                            bca_entries: list[dict[str, Any]] = []
                            for idx in range(num_bases):
                                bcd_rva = struct.unpack_from("<I", arr_bytes, idx * 4)[0]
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
                                if pdisp >= 0:
                                    base_entry["virtual_inheritance"] = True
                                b_demangled = base_entry["name"]
                                rec = {
                                    "name": b_demangled,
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
                                bca_entries.append(rec)
                                if b_demangled != cls_entry["name"]:
                                    if b_demangled not in cls_entry["base_classes"]:
                                        cls_entry["base_classes"].append(b_demangled)
                                    cls_entry["base_class_descriptors"].append(rec)
                            _extract_edges_from_preorder_bca(
                                root_name=cls_entry["name"],
                                chd_attrs=chd_attrs,
                                chd_rva_hex=hex(chd_rva),
                                bca_entries=bca_entries,
                                edge_map=edge_map,
                                duplicate_counter=dup_counter,
                            )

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

        return _canonical_graph_payload(
            bitness=64,
            image_base=image_base,
            classes=list(classes_by_td.values()),
            edges=list(edge_map.values()),
            vftable_count=vftable_count,
            duplicates_deduped=dup_counter[0],
        )


def _normalize_pe32_canonical_graph(rtti_data: dict[str, Any]) -> dict[str, Any]:
    """Upgrade PE32 rtti_scanner output into the canonical v2.0 class graph schema."""
    image_base = int(str(rtti_data.get("image_base", "0x400000")), 16)
    raw_classes = rtti_data.get("classes", [])
    edge_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    dup_counter = [0]

    normalized_classes: list[dict[str, Any]] = []
    for c in raw_classes:
        td_va_str = str(c.get("type_descriptor_va", "0x0"))
        td_va = int(td_va_str, 16)
        td_rva = td_va - image_base if td_va >= image_base else td_va
        locs = c.get("locators", [])
        vfts = c.get("vftables", [])
        has_col = len(locs) > 0
        mult = any(bool(int(l.get("hierarchy_attributes", 0)) & 0x1) for l in locs)
        virt = any(bool(int(l.get("hierarchy_attributes", 0)) & 0x2) for l in locs)
        sources = []
        refs = []
        if has_col:
            sources.append("complete_object_locator")
            for l in locs:
                refs.append(f"COL:{l.get('va')}")
        else:
            sources.append("standalone_type_descriptor")
            refs.append(f"TD:{td_va_str}")

        base_names: list[str] = []
        for l in locs:
            chd_va_int = int(str(l.get("hierarchy_va", "0x0")), 16)
            chd_rva_hex = hex(chd_va_int - image_base) if chd_va_int >= image_base else hex(chd_va_int)
            bca_entries: list[dict[str, Any]] = []
            for bd in l.get("base_descriptors", []):
                bname = bd.get("name")
                if bname and bname != c.get("name") and bname not in base_names:
                    base_names.append(bname)
                bcd_va_int = int(str(bd.get("bcd_va", "0x0")), 16) if bd.get("bcd_va") else 0
                bcd_rva_hex = hex(bcd_va_int - image_base) if bcd_va_int >= image_base else hex(bcd_va_int)
                bca_entries.append({
                    "name": bname,
                    "num_contained_bases": bd.get("contained_bases", 0),
                    "mdisp": bd.get("mdisp", 0),
                    "pdisp": bd.get("pdisp", -1),
                    "vdisp": bd.get("vdisp", 0),
                    "is_virtual_base": bd.get("is_virtual_base", False),
                    "bcd_rva": bcd_rva_hex,
                })
            _extract_edges_from_preorder_bca(
                root_name=c["name"],
                chd_attrs=int(l.get("hierarchy_attributes", 0)),
                chd_rva_hex=chd_rva_hex,
                bca_entries=bca_entries,
                edge_map=edge_map,
                duplicate_counter=dup_counter,
            )

        normalized_classes.append({
            **c,
            "type_descriptor_rva": hex(td_rva),
            "has_complete_object_locator": has_col,
            "role": "concrete_class" if has_col else "abstract_or_base_class",
            "multiple_inheritance": mult,
            "virtual_inheritance": virt,
            "recovery_sources": sources,
            "evidence_refs": refs,
            "base_classes": base_names,
        })

    # Mark classes referenced as base in edges
    base_set = {e["base"] for e in edge_map.values()}
    for nc in normalized_classes:
        if nc["name"] in base_set and not nc["has_complete_object_locator"]:
            if "base_class_descriptor" not in nc["recovery_sources"]:
                nc["recovery_sources"].append("base_class_descriptor")

    return _canonical_graph_payload(
        bitness=32,
        image_base=image_base,
        classes=normalized_classes,
        edges=list(edge_map.values()),
        vftable_count=int(rtti_data.get("vftable_count", 0)),
        duplicates_deduped=dup_counter[0],
    )


def analyze_cpp_classes(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    max_seeds: int = 100,
    max_classes: int = 200,
    query: str = "",
) -> dict[str, Any]:
    """Recover MSVC C++ RTTI class descriptors, canonical class graph, vftables, and business seeds (PE32 & PE64)."""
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
            canon = _scan_pe64_rtti(path)
        except Exception as exc:
            return failure("rtti_analysis_failed", str(exc), target=str(path), run_dir=str(run_dir))

        classes = canon["classes"]
        rtti_file = out_dir / "rtti_classes.json"
        rtti_payload = {"target": str(path), "sha256": digest, **canon}
        rtti_file.write_text(json.dumps(rtti_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        art = validate_artifact(
            rtti_file, artifact_type="rtti_classes_json", engine_producer="cpp_rtti_analyzer",
            engine_version="3.1.0", run_id=run_dir.name, base_dir=run_dir, require_json=True,
        )
        artifacts = [art]
        top_seeds: list[dict[str, Any]] = []
        extra_meta: dict[str, Any] = {}
    else:
        try:
            summary = rtti_scanner.scan(path, out_dir, max_seeds=max_seeds)
        except Exception as exc:
            return failure("rtti_analysis_failed", str(exc), target=str(path), run_dir=str(run_dir))

        rtti_file = out_dir / "rtti_classes.json"
        seeds_file = out_dir / "business_seeds.json"
        rtti_data = json.loads(rtti_file.read_text(encoding="utf-8")) if rtti_file.is_file() else {}
        seeds_data = json.loads(seeds_file.read_text(encoding="utf-8")) if seeds_file.is_file() else {}
        canon = _normalize_pe32_canonical_graph(rtti_data)
        classes = canon["classes"]
        rtti_payload = {"target": str(path), "sha256": digest, **canon}
        rtti_file.write_text(json.dumps(rtti_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        artifacts = [
            validate_artifact(
                f, artifact_type=f.stem, engine_producer="cpp_rtti_analyzer",
                engine_version="3.1.0", run_id=run_dir.name, base_dir=run_dir, require_json=True,
            )
            for f in (rtti_file, out_dir / "strings_catalog.json", seeds_file)
            if f.is_file()
        ]
        top_seeds = seeds_data.get("seeds", [])[: min(max_seeds, 50)]
        extra_meta = {
            "string_count": summary.get("string_count", 0),
            "xref_count": summary.get("xref_count", 0),
            "candidate_count": summary.get("candidate_count", 0),
        }

    needle = query.lower()
    filtered = [
        c for c in classes
        if not needle or needle in str(c.get("name", "")).lower() or needle in str(c.get("raw_name", "")).lower()
    ]
    classification_counts: dict[str, int] = {}
    for item in classes:
        cat = str(item.get("classification", "unclassified"))
        classification_counts[cat] = classification_counts.get(cat, 0) + 1

    type_count = canon["type_count"]
    return {
        "ok": True,
        "available": True,
        "status": "SUCCESS" if type_count > 0 else "NOT_APPLICABLE",
        "rtti_found": type_count > 0,
        "schema_version": canon["schema_version"],
        "engine": "cpp_rtti_analyzer",
        "bitness": bitness,
        "target": str(path),
        "sha256": digest,
        "run_dir": str(run_dir),
        "output_dir": str(out_dir),
        "type_count": type_count,
        "type_descriptor_count": canon["type_descriptor_count"],
        "concrete_class_count": canon["concrete_class_count"],
        "base_only_class_count": canon["base_only_class_count"],
        "direct_edge_count": canon["direct_edge_count"],
        "transitive_edge_count": canon["transitive_edge_count"],
        "hierarchy_edge_count": canon["hierarchy_edge_count"],
        "duplicate_relationships_deduplicated": canon["duplicate_relationships_deduplicated"],
        "vftable_count": canon["vftable_count"],
        "classification_counts": classification_counts,
        "class_graph": canon["class_graph"],
        "classes_truncated": len(filtered) > max_classes,
        "classes": filtered[:max_classes],
        "top_seeds": top_seeds,
        "artifacts": artifacts,
        **extra_meta,
    }
