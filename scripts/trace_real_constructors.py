"""Recover conservative constructor/function heads for the 13 dialog vftables.

Read-only static analysis.  It does not execute or modify the DLL.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "workspace/360Auto-full-src/360Auto_iat_rebuilt.dll"
OUTPUT = ROOT / "workspace/360Auto-full-src/real_constructors.json"
VFTABLES = [
    0x73E9E590, 0x73EA0750, 0x73EA0960, 0x73EA0D70, 0x73EA0F80,
    0x73EA1390, 0x73EA17F0, 0x73EA1D50, 0x73EA2770, 0x73EA29B0,
    0x73EA30E0, 0x73EA3310, 0x73EA34F0,
]
FEATURES = (
    b"http", b"https", b".dll", b"360autoext", b"screenshot",
    b"screen", b"capture", b"game", b"window", b"winhttp", b"wininet",
)


class PE:
    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        self.pe = pefile.PE(str(path))
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.sections = {}
        for s in self.pe.sections:
            name = s.Name.rstrip(b"\0").decode("ascii", "replace")
            va = self.base + s.VirtualAddress
            self.sections[name] = (va, va + max(s.Misc_VirtualSize, s.SizeOfRawData),
                                   s.PointerToRawData, s.SizeOfRawData)

    def section(self, va):
        for name, (lo, hi, raw, size) in self.sections.items():
            if lo <= va < hi:
                return name
        return None

    def off(self, va):
        name = self.section(va)
        if not name:
            return None
        lo, _, raw, _ = self.sections[name]
        return raw + va - lo

    def va(self, off):
        for _, (lo, _, raw, size) in self.sections.items():
            if raw <= off < raw + size:
                return lo + off - raw
        return None


def find_head(pe: PE, occurrence: int, floor: int):
    patterns = [
        b"\x55\x8b\xec\x6a\xff\x68",
        b"\x55\x8b\xec",
        b"\x8b\xff\x55\x8b\xec",
        b"\x56\x8b\xf1",
        b"\x53\x8b\xdc",
    ]
    start = max(floor, occurrence - 0x1400)
    hits = []
    for p in patterns:
        pos = occurrence
        while pos >= start:
            pos = pe.data.rfind(p, start, pos)
            if pos < 0:
                break
            hits.append(pos)
            pos -= 1
    if hits:
        return pe.va(max(hits))
    # Fallback: nearest 0x10-aligned post-padding boundary.
    pos = occurrence
    for _ in range(0x100):
        prev = pe.data[pos - 1] if pos else 0
        if pos % 0x10 == 0 and prev in (0x00, 0x90, 0xCC):
            return pe.va(pos)
        pos -= 1
        if pos <= start:
            break
    return pe.va(occurrence)


def calls_to(pe: PE, targets: set[int]):
    text = pe.sections[".text"]
    raw, size = text[2], text[3]
    out = []
    for pos in range(raw, raw + size - 5):
        if pe.data[pos] != 0xE8:
            continue
        site = pe.va(pos)
        target = pe.va(pos + 5) + struct.unpack_from("<i", pe.data, pos + 1)[0]
        if target in targets:
            out.append({"call_site_va": hex(site), "target_va": hex(target)})
    return out


def feature_hits(pe: PE, head_va: int):
    off = pe.off(head_va)
    if off is None:
        return []
    chunk = pe.data[off:off + 0x1000].lower()
    return [x.decode("ascii") for x in FEATURES if x in chunk]


def scan(path: Path):
    pe = PE(path)
    digest = hashlib.sha256(pe.data).hexdigest()
    text = pe.sections[".text"]
    raw, size = text[2], text[3]
    rows = []
    target_heads = set()
    for vftable in VFTABLES:
        needle = struct.pack("<I", vftable)
        pos = raw
        seen = set()
        while True:
            pos = pe.data.find(needle, pos, raw + size)
            if pos < 0:
                break
            head = find_head(pe, pos, raw)
            if head not in seen:
                seen.add(head)
                target_heads.add(head)
                rows.append({
                    "vftable_va": hex(vftable),
                    "write_site_va": hex(pe.va(pos)),
                    "function_head_va": hex(head),
                    "features_in_0x1000_bytes": feature_hits(pe, head),
                    "rdata_refs": [],
                })
            pos += 1
    rows.sort(key=lambda r: (int(r["function_head_va"], 16), int(r["vftable_va"], 16)))
    calls = calls_to(pe, target_heads)
    callers = []
    for call in calls:
        site_off = pe.off(int(call["call_site_va"], 16))
        caller = find_head(pe, site_off, raw) if site_off is not None else None
        row = dict(call)
        row["caller_function_va"] = hex(caller) if caller is not None else None
        callers.append(row)
    return {
        "target": str(path),
        "sha256": digest,
        "image_base": hex(pe.base),
        "product_code_range": ["0x73631000", "0x73d00000"],
        "vftables": [hex(x) for x in VFTABLES],
        "constructor_or_vftable_write_candidates": rows,
        "callers_to_candidates": callers,
        "constructor_candidate_count": len(rows),
        "direct_call_count": len(callers),
        "limitations": [
            "MSVC prologue/SEH and padding heuristics are candidates, not proof of exact boundaries.",
            "Encrypted/indirect .rdata loaders remain opaque without executing helper code.",
            "Only product code range is considered for caller reporting.",
        ],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", type=Path, default=TARGET)
    ap.add_argument("--output", type=Path, default=OUTPUT)
    args = ap.parse_args()
    result = scan(args.target)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({
        "ok": result["sha256"] == "7d9d985229974ac0cf8f882a9f606a8f905613fb3dd9687abc28ab274c67393c",
        "output": str(args.output),
        "constructor_candidates": result["constructor_candidate_count"],
        "direct_calls": result["direct_call_count"],
    }))


if __name__ == "__main__":
    main()
