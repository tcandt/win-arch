"""Trace selected decoder callsites to bounded x86 function-entry candidates.

Reads only the catalog/PE; writes a separate evidence JSON. No DLL execution.
CALL identity is byte-verified; heuristic function ownership stays qualified.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import re
import struct
from pathlib import Path

from recover_core_strings import DEFAULT_TARGET, ROOT, PRODUCT_LO, PRODUCT_HI, PEImage, disassembler
from capstone.x86 import X86_OP_IMM

OUT = ROOT / "workspace/360Auto-full-src"
GROUPS = {
    "extension": [0x73695AE0, 0x73790DD0],
    "products": [0x73692F50, 0x73693350, 0x73693460, 0x736955A0,
                 0x736956B0, 0x736957C0, 0x7368C6D0, 0x73806EE0],
    "remote": [0x736A43C0, 0x73688D80],
    "titles": [0x73688550, 0x73688660],
}
CORE = [0x736E54F0, 0x7379F620, 0x73827270, 0x7368AF60,
        0x7369A460, 0x73683FC0, 0x736C1F00, 0x73691480]


class Boundaries:
    def __init__(self, image):
        self.image = image
        self.text = image.read(PRODUCT_LO, PRODUCT_HI - PRODUCT_LO)
        self.heads = []
        for offset in range(0, len(self.text), 16):
            chunk = self.text[offset:offset + 12]
            prologue = chunk.startswith((b"\x55\x89\xe5", b"\x55\x8b\xec",
                                        b"\x55\x53\x57\x56", b"\x53\x57\x56",
                                        b"\x56\x8b\xf1", b"\x53\x8b\xdc"))
            padding = offset > 0 and self.text[offset - 1] in (0xCC, 0x90)
            if prologue or padding and chunk[:1] in (b"\x53", b"\x55", b"\x56", b"\x57", b"\x83", b"\x81"):
                self.heads.append(PRODUCT_LO + offset)

    def owner(self, site):
        index = bisect.bisect_right(self.heads, site) - 1
        if index < 0 or site - self.heads[index] > 0x20000:
            return None
        return self.heads[index]

    def cfg(self, entry, stop=None):
        upper = min(PRODUCT_HI, entry + 0x20000)
        # Aligned prologues inside the body may be false positives; do not use
        # the next head as an unconditional end boundary.
        pending, seen, calls, issues = [entry], set(), [], []
        engine = disassembler()
        while pending and len(seen) < 50000:
            address = pending.pop()
            while address not in seen and entry <= address < upper:
                instruction = next(engine.disasm(self.image.read(address, 15), address, count=1), None)
                if instruction is None:
                    issues.append({"address": hex(address), "reason": "undecodable"})
                    break
                seen.add(address)
                name = instruction.mnemonic
                if name == "call" and instruction.operands[0].type == X86_OP_IMM:
                    calls.append({"call_site_va": hex(address), "target_va": hex(instruction.operands[0].imm & 0xFFFFFFFF)})
                if name in ("ret", "int3", "ud2"):
                    break
                if name.startswith("j"):
                    operand = instruction.operands[0]
                    if operand.type == X86_OP_IMM:
                        destination = operand.imm & 0xFFFFFFFF
                        if entry <= destination < upper:
                            pending.append(destination)
                        else:
                            issues.append({"address": hex(address), "reason": "out-of-window branch"})
                    else:
                        issues.append({"address": hex(address), "reason": "computed branch"})
                    if name == "jmp":
                        break
                address += instruction.size
        if pending:
            issues.append({"reason": "instruction budget"})
        return {"reaches_callsite": stop in seen if stop is not None else None,
                "instruction_starts": len(seen), "direct_calls": calls, "issues": issues}


def trace(target, output):
    image = PEImage(target)
    catalog_path = OUT / "recovered_core_strings.json"
    catalog_bytes = catalog_path.read_bytes()
    catalog = json.loads(catalog_bytes)
    assert hashlib.sha256(image.bytes).hexdigest() == catalog["sha256"]
    bounds = Boundaries(image)
    rows = []
    records = {int(r["decoder_va"], 16): r for r in catalog["records"]}
    groups = {name: list(decoders) for name, decoders in GROUPS.items()}
    groups["titles"] = sorted(va for va, record in records.items()
                              if record.get("decoded_string") in ("\u84dd\u9cb8\u52a9\u624b", "TRBots"))
    selected = {va for decoders in groups.values() for va in decoders}
    scanned_calls = {va: [] for va in selected}
    for match in re.finditer(b"\xe8", bounds.text):
        pos = match.start()
        if pos + 5 <= len(bounds.text):
            site = PRODUCT_LO + pos
            target_va = site + 5 + struct.unpack_from("<i", bounds.text, pos + 1)[0]
            if target_va in selected:
                scanned_calls[target_va].append(site)
    comparisons = []
    for group, decoders in groups.items():
        for decoder in decoders:
            record = records[decoder]
            catalog_sites = {int(call["call_site_va"], 16) for call in record["callers_in_text"]}
            scanned_sites = set(scanned_calls[decoder])
            comparisons.append({"decoder_va": hex(decoder),
                                "catalog_sites": [hex(va) for va in sorted(catalog_sites)],
                                "independent_e8_sites": [hex(va) for va in sorted(scanned_sites)],
                                "same_sites": catalog_sites == scanned_sites})
            for site in sorted(scanned_sites):
                raw = image.read(site, 5)
                actual = site + 5 + struct.unpack("<i", raw[1:])[0] if raw[0] == 0xE8 else None
                assert actual == decoder and PRODUCT_LO <= site < PRODUCT_HI
                head = bounds.owner(site)
                cfg = bounds.cfg(head, site) if head else {}
                rows.append({
                    "group": group, "decoder_va": hex(decoder), "blob_va": record["blob_va"],
                    "decoded_string": record["decoded_string"], "call_site_va": hex(site),
                    "call_bytes": raw.hex(), "direct_call_verified": True,
                    "caller_function_va": hex(head) if head else None,
                    "function_entry_bytes": image.read(head, 24).hex() if head else None,
                    "boundary_basis": "nearest aligned prologue/post-padding candidate; not debug-symbol authority",
                    "cfg_reaches_callsite": cfg.get("reaches_callsite"),
                    "cfg_issues": cfg.get("issues", []),
                    "also_in_catalog": site in catalog_sites,
                })
    extension_heads = {int(r["caller_function_va"], 16) for r in rows
                       if r["group"] == "extension" and r["caller_function_va"]}
    neighbors = []
    for head in sorted(extension_heads):
        cfg = bounds.cfg(head)
        for call in cfg["direct_calls"]:
            destination = int(call["target_va"], 16)
            if PRODUCT_LO <= destination < PRODUCT_HI:
                neighbors.append({"direction": "callee", "root_function_va": hex(head), **call})
    for match in re.finditer(b"\xe8", bounds.text):
        pos = match.start()
        if pos + 5 > len(bounds.text):
            continue
        site = PRODUCT_LO + pos
        destination = site + 5 + struct.unpack_from("<i", bounds.text, pos + 1)[0]
        if destination in extension_heads:
            head = bounds.owner(site)
            cfg = bounds.cfg(head, site) if head else {}
            neighbors.append({"direction": "caller", "root_function_va": hex(destination),
                              "call_site_va": hex(site), "target_va": hex(destination),
                              "caller_function_va": hex(head) if head else None,
                              "cfg_reaches_callsite": cfg.get("reaches_callsite")})
    seeds = sorted({int(r["caller_function_va"], 16) for r in rows if r["caller_function_va"]} | set(CORE))
    result = {
        "target": str(target), "sha256": catalog["sha256"], "image_base": hex(image.base),
        "catalog_sha256": hashlib.sha256(catalog_bytes).hexdigest(),
        "product_range": [hex(PRODUCT_LO), hex(PRODUCT_HI)],
        "callers": rows, "extension_one_level_neighbors": neighbors,
        "catalog_crosscheck": comparisons,
        "primary_seed_vas": [hex(va) for va in seeds],
        "limits": ["Direct CALL bytes are exact; function entry ownership remains a qualified static inference.",
                   "CFG uses direct branches only. Obfuscated return continuations and computed flow remain unknown.",
                   "E8 byte scans can contain false positives; syntactic CFG reachability is reported separately.",
                   "CFG reachability does not validate obfuscated instruction boundaries or dynamic predicates."],
    }
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"calls": len(rows), "seeds": result["primary_seed_vas"],
                      "neighbors": len(neighbors),
                      "cfg_confirmed_calls": sum(r["cfg_reaches_callsite"] is True for r in rows)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--output", type=Path, default=OUT / "core_subsystems_callers.json")
    args = parser.parse_args()
    trace(args.target, args.output)
