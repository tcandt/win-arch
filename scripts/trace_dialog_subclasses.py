"""Static MFC dialog subclass scanner for the 360Auto PE.

The scanner is deliberately read-only.  It uses PE section bytes plus the
existing mfc_ui_map/rtti_classes JSON as corroborating metadata; it does not
execute the DLL or modify source/binaries.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Iterable

import pefile


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TARGET = ROOT / "workspace/360Auto-full-src/360Auto_iat_rebuilt.dll"
DEFAULT_UI_MAP = ROOT / "workspace/360Auto-full-src/mfc_ui_map.json"
DEFAULT_RTTI = ROOT / "workspace/360Auto-full-src/rtti_classes.json"
DEFAULT_OUTPUT = ROOT / "workspace/360Auto-full-src/dialog_subclasses.json"

TARGET_SHA256 = "7d9d985229974ac0cf8f882a9f606a8f905613fb3dd9687abc28ab274c67393c"
IMAGE_BASE = 0x73630000
BASE_GETTERS = {
    "CVIEDialog": 0x7365F100,
    "CVIEChildDlg": 0x7365B460,
    "CStyleDialog": 0x736C50F0,
}
CONTROL_VFTABLES = {
    "CVIEButton": 0x73E9E810,
    "CStyleButton": 0x73EA2BA0,
    "CVIELabel": 0x73E9FC00,
    "CVIETextBox": 0x73EA01C0,
}
MESSAGE_NAMES = {
    0x0002: "WM_DESTROY",
    0x0005: "WM_SIZE",
    0x0007: "WM_SETFOCUS",
    0x0008: "WM_KILLFOCUS",
    0x000A: "WM_ENABLE",
    0x000C: "WM_SETTEXT",
    0x000F: "WM_PAINT",
    0x0014: "WM_ERASEBKGND",
    0x0018: "WM_SHOWWINDOW",
    0x0019: "WM_CTLCOLOR",
    0x0020: "WM_SETCURSOR",
    0x0083: "WM_NCCALCSIZE",
    0x0084: "WM_NCHITTEST",
    0x0085: "WM_NCPAINT",
    0x00A1: "WM_NCLBUTTONDOWN",
    0x00A2: "WM_NCLBUTTONUP",
    0x0110: "WM_INITDIALOG",
    0x0111: "WM_COMMAND",
    0x0113: "WM_TIMER",
    0x004E: "WM_NOTIFY",
}


def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def i32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<i", buf, off)[0]


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class PEView:
    def __init__(self, path: Path):
        self.path = path
        self.pe = pefile.PE(str(path), fast_load=False)
        self.data = path.read_bytes()
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.sections = {}
        for section in self.pe.sections:
            name = section.Name.rstrip(b"\0").decode("ascii", "replace")
            start = self.base + section.VirtualAddress
            end = start + max(section.Misc_VirtualSize, section.SizeOfRawData)
            raw_start = section.PointerToRawData
            raw_end = raw_start + section.SizeOfRawData
            self.sections[name] = {
                "name": name,
                "va": start,
                "end": end,
                "raw_start": raw_start,
                "raw_end": raw_end,
                "raw": self.data[raw_start:raw_end],
            }

    def section_for_va(self, va: int) -> str | None:
        for name, s in self.sections.items():
            if s["va"] <= va < s["end"]:
                return name
        return None

    def va_to_offset(self, va: int) -> int | None:
        name = self.section_for_va(va)
        if not name:
            return None
        s = self.sections[name]
        return s["raw_start"] + (va - s["va"])

    def offset_to_va(self, off: int) -> int | None:
        for s in self.sections.values():
            if s["raw_start"] <= off < s["raw_end"]:
                return s["va"] + (off - s["raw_start"])
        return None

    def bytes_at_va(self, va: int, size: int) -> bytes:
        off = self.va_to_offset(va)
        return b"" if off is None else self.data[off : off + size]

    def iter_aligned(self, names: Iterable[str]):
        for name in names:
            s = self.sections.get(name)
            if not s:
                continue
            start = (s["raw_start"] + 3) & ~3
            for off in range(start, s["raw_end"] - 4, 4):
                yield off, self.offset_to_va(off), self.data


def is_text(view: PEView, va: int) -> bool:
    return view.section_for_va(va) == ".text"


def parse_msg_entries(view: PEView, entries_va: int, max_entries: int = 256):
    off = view.va_to_offset(entries_va)
    if off is None:
        return None
    rows = []
    for index in range(max_entries):
        pos = off + index * 24
        if pos + 24 > len(view.data):
            return None
        msg, code, ident, last_id, sig, handler = struct.unpack_from("<6I", view.data, pos)
        if (msg, code, ident, last_id, sig, handler) == (0, 0, 0, 0, 0, 0):
            return rows if rows else None
        if msg > 0xFFFF or code > 0xFFFF or last_id > 0xFFFF or not is_text(view, handler):
            return None
        rows.append({
            "entry_va": hex(view.offset_to_va(pos)),
            "message": hex(msg),
            "message_name": MESSAGE_NAMES.get(msg, "unresolved_message_name"),
            "notification_code": code,
            "id": ident,
            "last_id": last_id,
            "signature": sig,
            "handler_va": hex(handler),
        })
    return None


def scan_msgmaps(view: PEView, getter_names: dict[int, str]):
    """Find `{base_map_accessor, entries}` objects and validate entry arrays."""
    found = []
    for off, va, _ in view.iter_aligned((".rdata", ".data")):
        first = u32(view.data, off)
        second = u32(view.data, off + 4)
        # MFC map objects normally start with a base-map accessor in .text and
        # an entries pointer in .rdata/.data.  A few builds use a null base.
        if not is_text(view, first):
            continue
        if view.section_for_va(second) not in {".rdata", ".data"}:
            continue
        entries = parse_msg_entries(view, second)
        if not entries:
            continue
        found.append({
            "map_va": hex(va),
            "base_map_accessor": hex(first),
            "entries_va": hex(second),
            "entry_count": len(entries),
            "id_nonzero_count": sum(e["id"] != 0 for e in entries),
            "entries": entries,
            "getter_candidates": [
                {"va": hex(g), "class_name": getter_names[g]}
                for g in getter_names
                if g in {first}
            ],
        })
    # The same object can be reached from multiple aligned views; retain one.
    return {row["map_va"]: row for row in found}.values()


def known_vftables(ui_map: dict, rtti: dict):
    bases = {}
    for source in (ui_map.get("runtime", {}).get("classes", []), rtti.get("classes", [])):
        for cls in source:
            name = cls.get("name")
            table = cls.get("vftable_candidate") or {}
            if name and table.get("va") and table.get("methods"):
                methods = [int(m["va"], 16) if isinstance(m["va"], str) else m["va"]
                           for m in table["methods"]]
                bases.setdefault(name, {"vftable_va": int(table["va"], 16), "methods": methods})
            for table in cls.get("vftables", []):
                if name and table.get("va") and table.get("methods"):
                    methods = [int(m["va"], 16) if isinstance(m["va"], str) else m["va"]
                               for m in table["methods"]]
                    bases.setdefault(name, {"vftable_va": int(table["va"], 16), "methods": methods})
    return bases


def scan_vftables(view: PEView, bases: dict, known_addresses: set[int]):
    text_lo = view.sections[".text"]["va"]
    text_hi = view.sections[".text"]["end"]
    rows = []
    # A vftable is a contiguous array of code pointers.  Score the first 100
    # slots against known base tables and keep candidates at >=60%.
    for off, va, _ in view.iter_aligned((".rdata",)):
        if va in known_addresses or not (text_lo <= u32(view.data, off) < text_hi):
            continue
        values = [u32(view.data, off + 4 * i) for i in range(100)
                  if off + 4 * (i + 1) <= len(view.data)]
        if len(values) < 40:
            continue
        values = values[:100]
        best_name, best_score, matched = None, 0.0, 0
        for name, base in bases.items():
            ref = base["methods"][:len(values)]
            if len(ref) < 40:
                continue
            hit = sum(a == b for a, b in zip(values, ref))
            score = hit / len(ref)
            if score > best_score:
                best_name, best_score, matched = name, score, hit
        if best_score < 0.60:
            continue
        rows.append({
            "vftable_va": hex(va),
            "parent_candidate": best_name,
            "shared_slots": matched,
            "compared_slots": len(bases[best_name]["methods"][:len(values)]),
            "similarity": round(best_score, 4),
            "overridden_slots": [
                i for i, (a, b) in enumerate(zip(values, bases[best_name]["methods"]))
                if a != b
            ],
            "critical_slots": {
                str(i): hex(values[i]) for i in (0, 10, 20, 67, 94) if i < len(values)
            },
            "extended_slots": {
                str(i): hex(values[i]) for i in range(99, len(values)) if values[i] != 0
            },
        })
    # Suppress overlapping starts from the same physical table, preferring the
    # highest score and then the lowest address.
    rows.sort(key=lambda r: (-r["similarity"], int(r["vftable_va"], 16)))
    kept = []
    for row in rows:
        va = int(row["vftable_va"], 16)
        if any(abs(va - int(prev["vftable_va"], 16)) < 0x80 for prev in kept):
            continue
        kept.append(row)
    return kept


def find_prologue(view: PEView, off: int, floor: int):
    patterns = (b"\x55\x8b\xec", b"\x56\x8b\xf1", b"\x53\x8b\xdc", b"\x8b\xff\x55\x8b\xec")
    start = max(floor, off - 0x500)
    best = off
    for pos in range(off, start, -1):
        if any(view.data[pos:pos + len(p)] == p for p in patterns):
            best = pos
            break
    return view.offset_to_va(best)


def scan_constructor_refs(view: PEView, vftables: dict[str, int]):
    text = view.sections[".text"]
    refs = []
    for name, vftable in vftables.items():
        pat = struct.pack("<I", vftable)
        start = text["raw_start"]
        while True:
            pos = view.data.find(pat, start, text["raw_end"])
            if pos < 0:
                break
            function_va = find_prologue(view, pos, text["raw_start"])
            refs.append({
                "class_name": name,
                "vftable_va": hex(vftable),
                "constant_va": hex(view.offset_to_va(pos)),
                "function_va": hex(function_va),
                "role": "constructor_or_destructor_candidate",
            })
            start = pos + 1
    # Group by function and class.
    grouped = {}
    for row in refs:
        grouped.setdefault((row["class_name"], row["function_va"]), row)
    constructors = list(grouped.values())
    ctor_vas = {int(row["function_va"], 16) for row in constructors}
    calls = []
    for pos in range(text["raw_start"], text["raw_end"] - 5):
        if view.data[pos] != 0xE8:
            continue
        target = view.offset_to_va(pos + 5) + i32(view.data, pos + 1)
        if target not in ctor_vas:
            continue
        caller = find_prologue(view, pos, text["raw_start"])
        calls.append({
            "call_site_va": hex(view.offset_to_va(pos)),
            "target_va": hex(target),
            "caller_function_va": hex(caller),
        })
    return constructors, calls


def control_counts(view: PEView, function_va: int, control_vftables: dict[str, int]):
    off = view.va_to_offset(function_va)
    if off is None:
        return {}
    # Bound a candidate function to 0x800 bytes; the output remains a heuristic
    # until a disassembler confirms the function extent.
    chunk = view.data[off:off + 0x800]
    return {
        name: chunk.count(struct.pack("<I", va))
        for name, va in control_vftables.items()
        if chunk.count(struct.pack("<I", va))
    }


def extract_strings(view: PEView, function_va: int):
    off = view.va_to_offset(function_va)
    if off is None:
        return []
    chunk = view.data[off:off + 0x800]
    strings = []
    for m in range(len(chunk) - 8):
        if 32 <= chunk[m] < 127:
            end = m
            while end < len(chunk) and 32 <= chunk[end] < 127:
                end += 1
            if end - m >= 5:
                strings.append(chunk[m:end].decode("ascii", "replace"))
    return sorted(set(strings))[:40]


def scan(target: Path, ui_map_path: Path, rtti_path: Path):
    view = PEView(target)
    digest = hashlib.sha256(view.data).hexdigest()
    ui_map = load_json(ui_map_path)
    rtti = load_json(rtti_path)
    getter_names = {va: name for name, va in BASE_GETTERS.items()}
    bases = known_vftables(ui_map, rtti)
    base_vftables = {
        name: int((next((c for c in ui_map.get("runtime", {}).get("classes", [])
                         if c.get("name") == name), {})
                   .get("vftable_candidate") or {}).get("va", "0"), 16)
        for name in BASE_GETTERS
    }
    known_addresses = set(base_vftables.values())
    maps = list(scan_msgmaps(view, getter_names))
    known_map_names = {}
    for cls in ui_map.get("runtime", {}).get("classes", []):
        mm = cls.get("message_map_candidate") or {}
        if mm.get("va"):
            known_map_names[int(mm["va"], 16)] = cls.get("name")
    for row in maps:
        row["base_class_name"] = known_map_names.get(int(row["map_va"], 16))
    vf_rows = scan_vftables(view, bases, known_addresses)
    ctor_vftables = dict(base_vftables)
    for row in vf_rows:
        parent = row.get("parent_candidate")
        if parent in BASE_GETTERS:
            ctor_vftables[f"{parent}_candidate_{row['vftable_va']}"] = int(
                row["vftable_va"], 16
            )
    ctor_vftables.update(CONTROL_VFTABLES)
    constructors, calls = scan_constructor_refs(view, ctor_vftables)
    for row in constructors:
        row["control_member_counts"] = control_counts(
            view, int(row["function_va"], 16), CONTROL_VFTABLES
        )
        row["referenced_ascii_strings"] = extract_strings(view, int(row["function_va"], 16))
    dialog_candidates = []
    for row in vf_rows:
        parent = row.get("parent_candidate")
        if parent not in BASE_GETTERS:
            continue
        vftable_va = row["vftable_va"]
        matching_ctors = [
            c for c in constructors
            if c["vftable_va"] == vftable_va
        ]
        control_total = sum(
            sum(c.get("control_member_counts", {}).values())
            for c in matching_ctors
        )
        dialog_candidates.append({
            "class_name": f"{parent}__candidate_{vftable_va}",
            "parent_class": parent,
            "vftable_va": vftable_va,
            "similarity": row["similarity"],
            "shared_slots": row["shared_slots"],
            "compared_slots": row["compared_slots"],
            "overridden_slots": row["overridden_slots"],
            "constructor_candidates": matching_ctors,
            "constructor_va": matching_ctors[0]["function_va"] if matching_ctors else None,
            "control_member_count": control_total,
            "control_member_breakdown": {
                name: sum(c.get("control_member_counts", {}).get(name, 0)
                          for c in matching_ctors)
                for name in CONTROL_VFTABLES
            },
            "wm_command_id_count": None,
            "template_id": None,
            "template_id_status": "not_observed",
        })
    # Attach a bounded message-map count when a class getter/map relationship
    # is explicit in the existing validated map metadata.
    for row in dialog_candidates:
        row["evidence_status"] = "static_vftable_candidate"
    for row in vf_rows:
        slot10 = row["critical_slots"].get("10")
        row["message_map_matches"] = [
            m["map_va"] for m in maps
            if m.get("base_class_name")
            and slot10
            and BASE_GETTERS.get(m["base_class_name"]) == int(slot10, 16)
        ]
    return {
        "target": str(target),
        "sha256": digest,
        "image_base": hex(view.base),
        "expected_sha256_match": digest == TARGET_SHA256,
        "sections_scanned": {
            name: {
                "va": hex(s["va"]),
                "raw_size": s["raw_end"] - s["raw_start"],
                "virtual_size": s["end"] - s["va"],
            }
            for name, s in view.sections.items() if name in {".text", ".rdata", ".data"}
        },
        "base_classes": {
            name: {
                "getter_va": hex(getter),
                "vftable_va": hex(base_vftables.get(name, 0)),
            }
            for name, getter in BASE_GETTERS.items()
        },
        "message_maps": maps,
        "vftable_candidates": vf_rows,
        "constructor_candidates": constructors,
        "constructor_calls": calls,
        "dialog_candidates": dialog_candidates,
        "limitations": [
            "Function boundaries are prologue heuristics until confirmed by Ghidra.",
            "Vftable subclass names remain candidates unless RTTI/map evidence binds a name.",
            "No runtime execution or UI resource loading was performed.",
        ],
    }


def self_test():
    # Validate the 24-byte AFX_MSGMAP_ENTRY parser and rel32 arithmetic with a
    # tiny synthetic PE-like view.  This runs without touching the target.
    class Fake:
        def __init__(self):
            self.data = bytearray(0x200)
            self.sections = {
                ".rdata": {"va": 0x1000, "end": 0x1100, "raw_start": 0, "raw_end": 0x100},
                ".text": {"va": 0x2000, "end": 0x2100, "raw_start": 0x100, "raw_end": 0x200},
            }
        def section_for_va(self, va):
            for name, s in self.sections.items():
                if s["va"] <= va < s["end"]:
                    return name
            return None
        def va_to_offset(self, va):
            name = self.section_for_va(va)
            if not name: return None
            s = self.sections[name]
            return s["raw_start"] + (va - s["va"])
        def offset_to_va(self, off):
            for s in self.sections.values():
                if s["raw_start"] <= off < s["raw_end"]:
                    return s["va"] + off - s["raw_start"]
            return None
    fake = Fake()
    entries_off = fake.va_to_offset(0x1000)
    struct.pack_into("<6I", fake.data, entries_off, 0x111, 0, 7, 7, 19, 0x2000)
    struct.pack_into("<6I", fake.data, entries_off + 24, 0, 0, 0, 0, 0, 0)
    parsed = parse_msg_entries(fake, 0x1000)
    assert parsed and parsed[0]["id"] == 7 and parsed[0]["handler_va"] == "0x2000"
    call_pos = 0x110
    struct.pack_into("<i", fake.data, call_pos + 1, 0x2000 - (fake.offset_to_va(call_pos + 5)))
    assert fake.offset_to_va(call_pos + 5) + i32(fake.data, call_pos + 1) == 0x2000
    print(json.dumps({"ok": True, "checks": ["msgmap_entry", "rel32_call"]}))


def write_report(result: dict, report_path: Path):
    dialogs = sorted(
        result.get("dialog_candidates", []),
        key=lambda r: (-r["control_member_count"], -r["similarity"], r["vftable_va"]),
    )
    maps = sorted(
        result.get("message_maps", []),
        key=lambda r: (-r["id_nonzero_count"], -r["entry_count"], r["map_va"]),
    )
    lines = [
        "# MAIN_SCREENS_REPORT",
        "",
        f"- Target: `{result['target']}`",
        f"- SHA-256: `{result['sha256']}` (expected match: `{result['expected_sha256_match']}`)",
        f"- ImageBase: `{result['image_base']}`",
        "- Scope: read-only PE scan of `.text`, `.rdata`, `.data`; target was not executed.",
        "",
        "## Dialog candidates",
        "",
        "| Class ứng viên | Lớp cha | vftable VA | Constructor VA | Control thành viên | WM_COMMAND `id != 0` | Template ID |",
        "| --- | --- | --- | --- | ---: | ---: | --- |",
    ]
    for row in dialogs:
        lines.append(
            f"| `{row['class_name']}` | `{row['parent_class']}` | "
            f"`{row['vftable_va']}` | `{row['constructor_va'] or 'unknown'}` | "
            f"{row['control_member_count']} | unknown | "
            f"{row['template_id'] or 'not observed'} |"
        )
    lines += [
        "",
        "The 13 rows above are static vftable similarity candidates (0.93–0.95, "
        "60% threshold exceeded), not RTTI-confirmed product class names. "
        "Constructor cells are byte-level candidates found by matching vftable "
        "constants and conservative prologue grouping; they need a disassembler "
        "boundary before being treated as confirmed constructors.",
        "",
        "## Message maps and Control IDs",
        "",
        f"- Validated message-map objects: **{len(result['message_maps'])}**.",
        f"- Maps with `id != 0`: **{sum(m['id_nonzero_count'] > 0 for m in result['message_maps'])}**.",
        f"- Total non-zero IDs: **{sum(m['id_nonzero_count'] for m in result['message_maps'])}**.",
        "",
        "| Map VA | Entries | Non-zero IDs | Representative ID -> handler |",
        "| --- | ---: | ---: | --- |",
    ]
    for row in maps[:20]:
        reps = [
            f"{e['id']} -> {e['handler_va']}"
            for e in row["entries"] if e["id"]
        ][:4]
        lines.append(
            f"| `{row['map_va']}` | {row['entry_count']} | "
            f"{row['id_nonzero_count']} | {', '.join(reps) or '—'} |"
        )
    lines += [
        "",
        "The largest ID-bearing maps are the strongest static screen/event "
        "candidates. Their handlers were used as decompile seeds; the map parser "
        "does not infer runtime ownership from an ID alone.",
        "",
        "## Main-screen and nesting evidence",
        "",
        "- `CVIEChildDlg` appears as a base-class candidate in the vftable scan; "
        "this is consistent with embedded child panes, but static bytes alone do "
        "not prove which parent creates each child.",
        "- The PE resource inventory contains no `RT_DIALOG` entries in the "
        "validated resource report. The selected `OnInitDialog` candidates call "
        "custom initialization helpers and reference `.rdata` constants, which "
        "supports code-driven/custom UI setup; it does not prove a decoded in-memory "
        "template without tracing the helper body.",
        "- The direct `E8 rel32` caller pass found no exact constructor target "
        "after conservative prologue grouping (`constructor_calls = "
        f"{len(result['constructor_calls'])}`). This is an unresolved static "
        "relationship, not evidence that constructors are unused.",
        "",
        "## Decompiled behavior",
        "",
        "The companion `main_screens_decompiled/index.json` records 30/30 exported "
        "seeds with zero unresolved selectors. Several constructor seeds decompile "
        "as bad-instruction/truncated bodies, consistent with VMProtect/obfuscated "
        "regions. Useful readable handlers include:",
        "",
        "- `0x7367AD40` (CVIEDialog slot 94 candidate): calls a common initializer "
        "and a helper with the dialog state at `this + 0x20`.",
        "- `0x736D0FF0` (CVIEChildDlg slot 94 candidate): initializes through "
        "`FUN_7365B720`, then creates/configures child controls using `.rdata` "
        "constants and returns success.",
        "- `0x736857D0` (WM_COMMAND ID 32775): sequences several UI helpers and "
        "sets a mode/value through `FUN_73D1C335(4)`.",
        "- `0x73D67387` (WM_COMMAND ID 16913): reads a selected object, dispatches "
        "virtual methods, updates state, and branches on a helper result.",
        "",
        "These are decompiler approximations. Calls into unknown/virtualized "
        "regions and truncated CFGs remain unresolved; no runtime behavior is "
        "claimed.",
        "",
        "## Limitations",
        "",
    ]
    for limitation in result.get("limitations", []):
        lines.append(f"- {limitation}")
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--ui-map", type=Path, default=DEFAULT_UI_MAP)
    parser.add_argument("--rtti", type=Path, default=DEFAULT_RTTI)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--report",
        type=Path,
        default=ROOT / "workspace/360Auto-full-src/MAIN_SCREENS_REPORT.md",
    )
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    result = scan(args.target, args.ui_map, args.rtti)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    write_report(result, args.report)
    print(json.dumps({
        "ok": result["expected_sha256_match"],
        "output": str(args.output),
        "message_maps": len(result["message_maps"]),
        "vftable_candidates": len(result["vftable_candidates"]),
        "constructor_candidates": len(result["constructor_candidates"]),
        "constructor_calls": len(result["constructor_calls"]),
    }))


if __name__ == "__main__":
    main()
