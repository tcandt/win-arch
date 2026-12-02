"""Standard-library PE32 mapped-image and evidence-backed import reconstruction.

The added IAT is for analysis. Original pointer slots remain byte-for-byte intact;
their provenance is supplied separately for xref-based Ghidra selection.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

MAX_IMAGE = 128 * 1024 * 1024


def align(value, boundary):
    return (value + boundary - 1) & ~(boundary - 1)


class PE32:
    def __init__(self, data):
        self.data = data
        if len(data) < 64 or data[:2] != b"MZ":
            raise ValueError("Invalid captured PE headers.")
        self.nt = self.u32(0x3c)
        if self.nt + 248 > len(data) or data[self.nt:self.nt+4] != b"PE\0\0":
            raise ValueError("Invalid captured PE headers.")
        self.optional = self.nt+24
        self.count = self.u16(self.nt+6)
        self.optional_size = self.u16(self.nt+20)
        if (self.u16(self.nt+4) != 0x14c or self.u16(self.optional) != 0x10b
                or not 1 <= self.count <= 96 or self.optional_size < 224):
            raise ValueError("Expected bounded x86 PE32 headers.")
        self.table = self.optional+self.optional_size
        self.size = self.u32(self.optional+56)
        self.headers = self.u32(self.optional+60)
        self.file_alignment = self.u32(self.optional+36)
        self.section_alignment = self.u32(self.optional+32)
        for boundary in (self.file_alignment, self.section_alignment):
            if not 0x200 <= boundary <= 0x10000 or boundary & (boundary-1):
                raise ValueError("Unsupported PE alignment.")
        if (self.table+self.count*40 > self.headers or self.headers > len(data)
                or self.headers % self.file_alignment):
            raise ValueError("Invalid header/section-table extent.")
        self.sections = []
        for index in range(self.count):
            offset = self.table+index*40
            name, virtual_size, va, raw_size, raw_offset = struct.unpack_from("<8sIIII", data, offset)
            self.sections.append({"name": name.rstrip(b"\0").decode("ascii", "replace"),
                                 "virtual_address": va, "virtual_size": virtual_size,
                                 "raw_size": raw_size, "raw_offset": raw_offset,
                                 "characteristics": self.u32(offset+36), "header_offset": offset})

    def u16(self, offset):
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset):
        return struct.unpack_from("<I", self.data, offset)[0]

    def put(self, offset, value):
        struct.pack_into("<I", self.data, offset, value)

    def directory(self, index, rva, size):
        self.put(self.optional+96+index*8, rva)
        self.put(self.optional+100+index*8, size)


def checksum(data, offset):
    total = 0
    for index in range(0, len(data), 2):
        word = 0 if offset <= index < offset+4 else int.from_bytes(data[index:index+2], "little")
        total += word
        total = (total & 0xffff)+(total >> 16)
    total = (total & 0xffff)+(total >> 16)
    return (total & 0xffff)+len(data)


def declared_imports(raw, pe):
    """Decode intact original INTs; never interpret a resolved VA as a hint/name RVA."""
    rva, size = struct.unpack_from("<II", raw, pe.optional+104)
    if not rva or not size:
        return [], []
    rows, issues = [], []
    def text(at):
        if not 0 < at < len(raw):
            raise ValueError("Import name RVA outside image.")
        end = raw.find(b"\0", at, min(len(raw), at+513))
        if end < 0:
            raise ValueError("Unterminated import name.")
        return raw[at:end].decode("ascii")
    try:
        if rva+size > len(raw) or size < 20:
            raise ValueError("Invalid original import-directory bounds.")
        for index in range(min(size//20, 512)):
            original, stamp, chain, name_rva, first = struct.unpack_from("<IIIII", raw, rva+index*20)
            if not any((original, stamp, chain, name_rva, first)):
                break
            if not original or not first:
                continue
            dll = text(name_rva).lower()
            if any(c in dll for c in "\\/\0"):
                raise ValueError("Invalid declared DLL name.")
            for item in range(65536):
                lookup, slot = original+item*4, first+item*4
                if lookup+4 > len(raw) or slot+4 > len(raw):
                    raise ValueError("Original thunk exceeds image.")
                value = struct.unpack_from("<I", raw, lookup)[0]
                if not value:
                    break
                ordinal = value & 0xffff if value & 0x80000000 else None
                name = None if ordinal is not None else text(value+2)
                rows.append({"dll": dll, "name": name, "ordinal": ordinal,
                             "slot_rva": slot, "lookup_rva": lookup})
                if len(rows) > 50000:
                    raise ValueError("Original import budget exceeded.")
    except (ValueError, UnicodeError, struct.error) as exc:
        issues.append(str(exc))
    return rows, issues


def scan_import_pointers(raw, pe, metadata):
    modules = metadata.get("runtime_modules")
    if (metadata.get("export_inventory_authority") != "remote_process_eat_at_snapshot"
            or not isinstance(modules, list) or not modules):
        raise ValueError("Missing same-process runtime export inventory; refusing host-DLL guesses.")
    exports = {}
    complete, partial = [], []
    for module in modules:
        name = module["name"]
        if (not name.lower().endswith((".dll", ".drv", ".ocx", ".acm")) or any(c in name for c in "\\/\0")
                or module.get("pid") != metadata.get("pid")):
            raise ValueError("Runtime module identity/pid mismatch.")
        base, size = int(module["BaseAddress"], 0), module["SizeOfImage"]
        if not 0 < size <= MAX_IMAGE or not 0 <= base < base+size <= 2**32:
            raise ValueError("Invalid runtime module range.")
        (complete if module.get("coverage") in ("complete_eat", "complete_empty") else partial).append(name)
        # Partial module inventories remain evidence of observed exports, never completeness.
        for export in module.get("exports", []):
            if not export.get("address"):
                continue  # Forwarder strings are not callable addresses.
            address = int(export["address"], 0)
            if address != base+export["rva"] or not base <= address < base+size:
                raise ValueError("Export address lies outside its captured module.")
            ordinal = export["ordinal"]
            names = export.get("names") or [None]
            for label in names:
                if label is not None and (not label or "\0" in label or len(label) > 512
                                          or not label.isascii()):
                    raise ValueError("Invalid export name.")
                if label is None and not 0 <= ordinal <= 65535:
                    continue
                exports.setdefault(address, []).append({"dll": name, "name": label, "ordinal": ordinal})
    matches = []
    for section in pe.sections:
        start = section["virtual_address"]
        end = start+max(section["virtual_size"], section["raw_size"])
        for offset in range(align(start, 4), end-3, 4):
            address = struct.unpack_from("<I", raw, offset)[0]
            if address not in exports:
                continue
            aliases = sorted(exports[address], key=lambda e: (e["name"] is None, e["dll"], e["name"] or "", e["ordinal"]))
            matches.append({"slot_rva": offset, "runtime_address": hex(address),
                            "section": section["name"],
                            "executable_section": bool(section["characteristics"] & 0x20000000),
                            "included_in_iat": not bool(section["characteristics"] & 0x20000000),
                            "selected_export": aliases[0], "aliases": aliases,
                            "confidence": "exact_export_pointer_candidate"})
            if len(matches) > 50000:
                raise ValueError("Pointer candidate budget exceeded.")
    # Application compatibility redirects can replace an IAT pointer with an
    # unexported shim. An intact original INT is separate name evidence.
    declarations, declaration_issues = declared_imports(raw, pe)
    included = {m["slot_rva"] for m in matches if m["included_in_iat"]}
    redirected = 0
    for declared in declarations:
        slot = declared["slot_rva"]
        if slot in included:
            continue
        section = next((s for s in pe.sections if s["virtual_address"] <= slot and
                        slot+4 <= s["virtual_address"]+max(s["virtual_size"], s["raw_size"])), None)
        if not section or section["characteristics"] & 0x20000000:
            continue
        address = struct.unpack_from("<I", raw, slot)[0]
        owner = next((m for m in modules if int(m["BaseAddress"], 0) <= address <
                      int(m["BaseAddress"], 0)+m["SizeOfImage"]), None)
        library = next((m for m in modules if m["name"].lower() == declared["dll"]), None)
        if owner is None or library is None:
            continue
        observed = next((e for e in library.get("exports", []) if
                         (declared["name"] is not None and declared["name"] in e.get("names", []))
                         or (declared["name"] is None and declared["ordinal"] == e["ordinal"])), None)
        if observed is None:
            continue
        entry = {"dll": declared["dll"], "name": declared["name"],
                 "ordinal": observed["ordinal"]}
        matches.append({"slot_rva": slot, "runtime_address": hex(address), "section": section["name"],
                        "executable_section": False, "included_in_iat": True,
                        "selected_export": entry, "aliases": [entry],
                        "confidence": "declared_import_with_runtime_redirect",
                        "original_lookup_rva": declared["lookup_rva"],
                        "runtime_pointer_owner": owner["name"],
                        "declared_export_address": observed.get("address"),
                        "pointer_value_matches_export": address == int(observed.get("address", "0"), 0)})
        redirected += 1
    matches.sort(key=lambda m: m["slot_rva"])
    return matches, {"complete_modules": complete, "partial_modules": partial,
                     "export_addresses": len(exports), "scan": "DWORD-aligned section contents",
                     "declared_import_count": len(declarations), "declaration_issues": declaration_issues,
                     "declared_redirected_imports": redirected,
                     "false_positives_possible": True}


def append_import_section(data, pe, matches):
    selected = [match for match in matches if match["included_in_iat"]]
    if not selected:
        raise ValueError("No exact runtime export pointer candidates in data sections found.")
    header = pe.table+pe.count*40
    if (pe.count >= 96 or header+40 > pe.headers or any(data[header:header+40])):
        raise ValueError("No empty section-header slot; original header bytes preserved.")
    groups = {}
    for match in selected:
        entry = match["selected_export"]
        key = (entry["name"], entry["ordinal"] if entry["name"] is None else None)
        groups.setdefault(entry["dll"], {})[key] = entry
    rva = align(len(data), pe.section_alignment)
    content = bytearray((len(groups)+1)*20)
    def append(blob, boundary=1):
        content.extend(bytes(align(len(content), boundary)-len(content)))
        at = len(content)
        content.extend(blob)
        return rva+at
    bindings, by_key = [], {}
    for index, (dll, symbols) in enumerate(sorted(groups.items())):
        dll_rva = append(dll.encode("ascii")+b"\0")
        thunks = []
        entries = sorted(symbols.values(), key=lambda e: (e["name"] is None, e["name"] or "", e["ordinal"]))
        for entry in entries:
            value = (0x80000000 | entry["ordinal"]) if entry["name"] is None else append(
                b"\0\0"+entry["name"].encode("ascii")+b"\0", 2)
            thunks.append(value)
        table = struct.pack("<"+"I"*(len(thunks)+1), *thunks, 0)
        original = append(table, 4)
        first = append(table, 4)
        struct.pack_into("<IIIII", content, index*20, original, 0, 0, dll_rva, first)
        for i, entry in enumerate(entries):
            key = (dll, entry["name"], entry["ordinal"] if entry["name"] is None else None)
            by_key[key] = first+i*4
            bindings.append({**entry, "synthetic_iat_rva": first+i*4})
    if rva+align(len(content), pe.section_alignment) > MAX_IMAGE:
        raise ValueError("Rebuilt image exceeds size budget.")
    raw_size = align(len(content), pe.file_alignment)
    data.extend(bytes(rva-len(data)))
    data.extend(content)
    data.extend(bytes(raw_size-len(content)))
    struct.pack_into("<8sIIIIIIHHI", data, header, b".wa_iat", len(content), rva,
                     raw_size, rva, 0, 0, 0, 0, 0xc0000040)
    struct.pack_into("<H", data, pe.nt+6, pe.count+1)
    pe.put(pe.optional+56, align(rva+len(content), pe.section_alignment))
    pe.put(pe.optional+8, pe.u32(pe.optional+8)+raw_size)
    pe.directory(1, rva, (len(groups)+1)*20)
    pe.put(pe.optional+92, 16)
    # FirstThunk arrays are disjoint with names/INT between; omit a misleading contiguous IAT directory.
    pe.directory(12, 0, 0)
    for match in selected:
        entry = match["selected_export"]
        match["synthetic_iat_rva"] = by_key[(entry["dll"], entry["name"],
                                           entry["ordinal"] if entry["name"] is None else None)]
    return bindings, {"name": ".wa_iat", "logical_name": ".winarch_iat",
                      "virtual_address": rva, "virtual_size": len(content),
                      "raw_offset": rva, "raw_size": raw_size}


def reconstruct(raw_path: Path, metadata_path: Path, output: Path, rebuild_iat=False):
    sidecar = output.with_suffix(output.suffix+".json")
    if output.exists() or sidecar.exists():
        raise ValueError("Reconstruction destination already exists; preserved.")
    if not 64 <= raw_path.stat().st_size <= MAX_IMAGE:
        raise ValueError("Mapped image exceeds the input bounds.")
    raw = raw_path.read_bytes()
    metadata = json.loads(metadata_path.read_text(encoding="utf-8-sig"))
    digest = hashlib.sha256(raw).hexdigest()
    if (metadata.get("kind") != "raw_mapped_memory" or not metadata.get("complete_image")
            or metadata.get("sha256") != digest):
        raise ValueError("Require a digest-matched, complete mapped-memory snapshot.")
    data = bytearray(raw)
    pe = PE32(data)
    size = pe.size
    if size != len(raw) or metadata.get("image_size") != size:
        raise ValueError("Image size differs between headers, metadata and bytes.")
    pages = metadata.get("pages", [])
    if len(pages) != (size+4095)//4096 or any(
            p.get("offset") != i*4096 or p.get("size") != min(4096, size-i*4096)
            or p.get("status") != "captured" for i, p in enumerate(pages)):
        raise ValueError("Memory page coverage is incomplete.")
    ranges = []
    for section in pe.sections:
        va = section["virtual_address"]
        length = align(max(section["virtual_size"], section["raw_size"]), pe.file_alignment)
        if va < pe.headers or va % pe.file_alignment or va+length > size:
            raise ValueError("Section data lies outside the mapped image.")
        if any(va < end and va+length > start for start, end in ranges):
            raise ValueError("Overlapping section ranges.")
        ranges.append((va, va+length))
        offset = section["header_offset"]
        pe.put(offset+20, va if length else 0)
        pe.put(offset+16, length)
        data[offset+24:offset+36] = bytes(12)
        section["raw_offset"], section["raw_size"] = (va if length else 0), length
    base = int(metadata["BaseAddress"], 0)
    if not 0 <= base < base+size <= 2**32:
        raise ValueError("Invalid captured x86 image base.")
    previous_base = pe.u32(pe.optional+28)
    pe.put(pe.optional+28, base)
    for index in (4, 6, 11):
        pe.directory(index, 0, 0)
    pe.put(pe.nt+12, 0)
    pe.put(pe.nt+16, 0)
    matches, bindings, coverage = [], [], None
    if rebuild_iat:
        matches, coverage = scan_import_pointers(raw, pe, metadata)
        bindings, section = append_import_section(data, pe, matches)
        pe.sections.append(section)
    pe.put(pe.optional+64, 0)
    pe.put(pe.optional+64, checksum(data, pe.optional+64))
    report = {"ok": True, "output": str(output), "sha256": hashlib.sha256(data).hexdigest(),
              "source": str(raw_path), "source_sha256": digest,
              "metadata": str(metadata_path), "metadata_sha256": hashlib.sha256(metadata_path.read_bytes()).hexdigest(),
              "sections": pe.sections, "preferred_base_before": hex(previous_base),
              "image_base": hex(base), "layout": "PointerToRawData = VirtualAddress",
              "analysis_only": True, "iat_reconstruction": "synthetic_from_runtime_export_candidates" if rebuild_iat else "not_performed",
              "imports": bindings, "import_count": len(bindings), "pointer_matches": matches,
              "pointer_match_count": len(matches), "runtime_export_coverage": coverage,
              "data_pointer_match_count": sum(m["included_in_iat"] for m in matches),
              "executable_pointer_matches_excluded": sum(not m["included_in_iat"] for m in matches),
              "original_pointer_slots_preserved": True,
              "original_import_directory": list(struct.unpack_from("<II", raw, pe.optional+104)),
              "oep_recovered": False, "unpack_complete": "unknown",
              "runnable_equivalence": "not_established",
              "limitations": ["Non-atomic memory snapshot; unpack completion unknown.",
                              "Exact export-address matches may include non-import data or code coincidences.",
                              "Redirected slots use intact original INT names plus observed module/export ownership.",
                              "Synthetic IAT entries do not change the original code's pointer-slot references.",
                              "Export aliases are retained; original imported DLL/name may be ambiguous.",
                              "Certificate, debug and bound-import directories cleared."]}
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as stream:
        stream.write(data)
    with sidecar.open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2)
    return report
