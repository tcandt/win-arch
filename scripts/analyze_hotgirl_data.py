"""Offline .data geometry and bounded PIC-reference inventory for one ELF."""
from __future__ import annotations

import bisect
import hashlib
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from resolve_hotgirl_pic import ELF, BASE

GOT = 0xea78f0
REG = r"(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)"


def entropy(data):
    import math
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0


def merged(intervals):
    result = []
    for a, b in sorted(intervals):
        if result and a <= result[-1][1]:
            result[-1][1] = max(b, result[-1][1])
        else:
            result.append([a, b])
    return result


def main():
    im = ELF(BASE / "elf_copies" / "libhotgirl-x86.so")
    section = im.ss[".data"]
    start, end = section["addr"], section["addr"] + section["size"]
    data = im.blob(section)
    matches, pos = [], 0
    while True:
        pos = im.raw.find(b"MPK", pos)
        if pos < 0:
            break
        owner = next((s for s in im.sections if s["type"] != 8 and
                      s["offset"] <= pos < s["offset"] + s["file_bytes"]), None)
        values = struct.unpack_from("<6I", im.raw, pos + 4) if pos + 28 <= len(im.raw) else None
        magic = im.raw[pos:pos + 4]
        remaining = (owner["offset"] + owner["file_bytes"] - pos) if owner else len(im.raw) - pos
        tests = {
            "magic_MPK_nul": magic == b"MPK\0",
            "version_2": bool(values and values[0] == 2),
            "header_size_12": bool(values and values[1] == 12),
            "record_stride_40": bool(values and values[2] == 40),
            "count_bounded": bool(values and 0 < values[3] <= 100000),
            "table_geometry_in_section": bool(values and values[4] >= 28 and
                                              values[4] + values[2] * values[3] <= remaining),
            "payload_follows_table": bool(values and values[5] == values[4] + values[2] * values[3]),
            "payload_in_section": bool(values and 28 <= values[5] <= remaining),
        }
        matches.append({
            "file_offset": hex(pos), "section": owner and owner["name"],
            "elf_va": None if owner is None else hex(owner["addr"] + pos - owner["offset"]),
            "magic_4_hex": magic.hex(),
            "candidate_fields": None if values is None else dict(zip(
                ("version", "header_size", "record_stride", "record_count", "table_offset", "payload_offset"),
                values)),
            "tests": tests, "known_MPK_profile_valid": all(tests.values()),
            "context_start_file_offset": hex(max(0, pos - 64)),
            "context_128_hex": im.raw[max(0, pos - 64):pos + 64].hex(),
            "classification": ("literal_MPK_nul_without_valid_header" if magic == b"MPK\0"
                               else "three_byte_match_not_MPK_container"),
        })
        pos += 1
    # Keep only local constant provenance in linear prefixes. A branch or
    # external call ends the proof region; this intentionally undercounts.
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    refs, setups, unresolved_reads = [], [], 0
    thunk_cache = {}
    for owner in im.starts:
        if im.section(owner) is None or im.section(owner)["name"] != ".text":
            continue
        known, popped, proof = {}, None, []
        body_end = im.end(owner)
        for address, size, mnemonic, operands in decoder.disasm_lite(
                im.read_file(owner, body_end - owner), owner):
            ops = operands.split(", ")
            if mnemonic == "call":
                try:
                    target = int(operands, 0)
                except ValueError:
                    break
                if target == address + size:
                    popped = address + size
                    proof.append({"elf_va": hex(address), "kind": "call_next", "next": hex(popped)})
                    continue
                if target not in thunk_cache:
                    thunk_cache[target] = im.thunk(target)
                reg = thunk_cache[target]
                if reg:
                    known[reg] = address + size
                    proof.append({"elf_va": hex(address), "kind": "get_pc_thunk",
                                  "register": reg, "target": hex(target)})
                    continue
                break
            if mnemonic == "pop" and popped is not None and re.fullmatch(REG, operands):
                known[operands], popped = popped, None
                continue
            if mnemonic.startswith("j") or mnemonic.startswith("loop") or mnemonic == "ret":
                break
            for match in re.finditer(r"\[(" + REG + r")(?: ([+-]) (0x[0-9a-f]+))?\]", operands):
                reg, sign, disp = match.groups()
                if known.get(reg) != GOT:
                    continue
                target = GOT + ((-1 if sign == "-" else 1) * int(disp, 0) if disp else 0)
                target &= 0xffffffff
                actual, kind = target, "PIC_GOT_plus_disp_direct"
                s = im.section(target)
                if s and s["name"] in (".got", ".got.plt"):
                    try:
                        actual = im.read(target, 4, {})
                        kind = "PIC_GOT_slot_pointer"
                    except ValueError:
                        unresolved_reads += 1
                        continue
                if start <= actual < end:
                    refs.append({"instruction_elf_va": hex(address), "function_candidate_elf_va": hex(owner),
                                 "mnemonic": mnemonic, "operands": operands,
                                 "got_va": hex(GOT), "address_expression_elf_va": hex(target),
                                 "data_target_elf_va": hex(actual), "kind": kind,
                                 "pic_setup": list(proof),
                                 "qualification": "constant provenance within branch-free/call-free function prefix"})
            if len(ops) == 2 and re.fullmatch(REG, ops[0]):
                destination, source = ops
                if mnemonic in ("add", "sub") and destination in known:
                    try:
                        old = known[destination]
                        known[destination] = (old + (1 if mnemonic == "add" else -1) * int(source, 0)) & 0xffffffff
                        if known[destination] == GOT:
                            proof.append({"elf_va": hex(address), "kind": "resolved_GOT",
                                          "register": destination, "value": hex(GOT)})
                            setups.append({"function_elf_va": hex(owner), "proof": list(proof)})
                    except ValueError:
                        known.pop(destination, None)
                elif mnemonic == "mov" and source in known:
                    known[destination] = known[source]
                elif mnemonic not in ("cmp", "test"):
                    known.pop(destination, None)
            elif ops and re.fullmatch(REG, ops[0]) and mnemonic not in ("push", "cmp", "test", "nop"):
                known.pop(ops[0], None)
    pointer_rows = []
    for relocation in im.relocations:
        value = relocation["resolved_bias_zero"]
        if value is not None and start <= int(value, 0) < end:
            pointer_rows.append({"relocation_elf_va": relocation["va"],
                                 "data_target_elf_va": value,
                                 "relocation_type": relocation["type"],
                                 "qualification": "stored pointer/addend at ELF bias zero; runtime access unverified"})
    broad_decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    broad_decoder.skipdata = True
    broad_rows, consumed, skipped = [], 0, 0
    text_section = im.ss[".text"]
    for address, size, mnemonic, operands in broad_decoder.disasm_lite(
            im.blob(".text"), text_section["addr"]):
        consumed += size
        if mnemonic == ".byte":
            skipped += size
            continue
        for expression in re.findall(r"\[([^\]]+)\]", operands):
            displacement = re.search(r"([+-]) (0x[0-9a-f]+|\d+)(?:$| )", expression)
            if displacement is None:
                continue
            sign, number = displacement.groups()
            candidate = (GOT + (1 if sign == "+" else -1) * int(number, 0)) & 0xffffffff
            if start <= candidate < end:
                broad_rows.append({
                    "instruction_elf_va": hex(address), "mnemonic": mnemonic,
                    "operands": operands, "memory_expression": expression,
                    "hypothetical_GOT_plus_displacement": hex(candidate),
                    "above_0xebe208": candidate > 0xebe208,
                })
    catalog_path = BASE / "deep_static" / "hotgirl_strings_catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8")) if catalog_path.exists() else {}
    bounds = []
    exact_reads = []
    coverage_records = []
    for row in catalog.get("strings", []):
        exact_reads.extend([[int(a,0),int(b,0)] for a,b in row.get("source_read_ranges",[])])
        extent = row.get("source_extent")
        if not extent:
            continue
        a, b = map(lambda x: int(x, 0) if isinstance(x, str) else x, extent)
        a, b = max(a, start), min(b, end)
        if b <= a:
            continue
        bounds.append([a, b])
        coverage_records.append({
            "source": row.get("source"), "decoder": row.get("decoder"),
            "caller": row.get("caller"), "extent_start": hex(a), "extent_end_exclusive": hex(b),
            "extent_bytes": b - a, "observed_unique_source_read_bytes": row.get("source_reads"),
            "fnv1a": row.get("fnv1a"), "decoded_bytes": row.get("bytes"),
        })
    unions = merged(bounds)
    read_unions = merged(exact_reads)
    overlay_path = BASE / "deep_static/hotgirl_bss_overlay.json"
    overlay_json = json.loads(overlay_path.read_text(encoding="utf8"))
    written = sorted(int(a,0) for a in overlay_json.get("data_overlay",{}))
    data_store_unions = merged([[a,a+1] for a in written])
    combined = merged(unions + data_store_unions)
    accounted_upper_bound = sum(b-a for a,b in combined)
    category_intervals = []
    cutpoints = sorted({start,end} | {a for pair in combined for a in pair}
                       | {a for pair in unions for a in pair}
                       | {a for pair in data_store_unions for a in pair})
    for a,b in zip(cutpoints,cutpoints[1:]):
        in_fnv = any(x<=a and b<=y for x,y in unions)
        in_store = any(x<=a and b<=y for x,y in data_store_unions)
        label = "FNV_source_extent_and_initializer_write" if in_fnv and in_store else (
            "FNV_source_extent" if in_fnv else "initializer_write" if in_store else "unattributed")
        if category_intervals and category_intervals[-1]["category"]==label and int(category_intervals[-1]["end_exclusive"],0)==a:
            category_intervals[-1]["end_exclusive"]=hex(b)
            category_intervals[-1]["bytes"]+=b-a
        else:
            category_intervals.append({"start_elf_va":hex(a),"end_exclusive":hex(b),"bytes":b-a,"category":label})
    gaps, cursor = [], start
    for a, b in unions + [[end, end]]:
        if cursor < a:
            gaps.append([cursor, a])
        cursor = max(cursor, b)
    gap_rows = []
    for a, b in gaps:
        chunk = data[a - start:b - start]
        gap_rows.append({
            "start_elf_va": hex(a), "end_exclusive": hex(b), "bytes": b - a,
            "larger_than_4KB": b - a > 4096,
            "entropy": entropy(chunk), "sha256": hashlib.sha256(chunk).hexdigest(),
            "prefix_32_hex": chunk[:32].hex(),
            "pic_prefix_reference_count": sum(a <= int(r["data_target_elf_va"], 0) < b for r in refs),
            "relocation_pointer_count": sum(a <= int(r["data_target_elf_va"], 0) < b for r in pointer_rows),
            "classification": "unattributed interval between recovered source extents; not an object boundary",
        })
    result = {
        "artifact_sha256": im.sha, "data_section": section,
        "data_end_exclusive": hex(end), "entropy": entropy(data),
        "mpk_matches_whole_elf": matches,
        "mpk_reference_profile": {"scripts": ["scripts/inspect_mpk.py", "scripts/unpack_mobot_mpk.py"],
                                 "header": [2, 12, 40, 16, 28, 668],
                                 "native_execution": False},
        "fnv_source_coverage": {
            "catalog_present": catalog_path.exists(), "catalog_sha256": hashlib.sha256(catalog_path.read_bytes()).hexdigest() if catalog_path.exists() else None,
            "records": coverage_records, "record_count": len(coverage_records),
            "union_extent_bytes_upper_bound": sum(b - a for a, b in unions),
            "unique_statically_read_source_bytes":sum(b-a for a,b in read_unions),
            "exact_read_unions":[[hex(a),hex(b)] for a,b in read_unions],
            "union_extents": [[hex(a), hex(b)] for a, b in unions],
            "unattributed_bytes": sum(b - a for a, b in gaps),
            "qualification": "source_extent bounds can include unread holes. Union size is an upper bound on bytes read/owned, not proof of allocation size.",
        },
        "unattributed_spans": gap_rows,
        "initializer_data_writes": {
            "overlay_sha256":hashlib.sha256(overlay_path.read_bytes()).hexdigest(),
            "unique_written_bytes":len(written),
            "written_intervals":[[hex(a),hex(b)] for a,b in data_store_unions],
            "qualification":"known constant stores at ELF bias zero; these are mutations of .data rather than disk blob allocations"},
        "partition_including_initializers": {
            "categories":dict(Counter({k:sum(r["bytes"] for r in category_intervals if r["category"]==k)
                                      for k in {r["category"] for r in category_intervals}})),
            "accounted_union_bytes_upper_bound":accounted_upper_bound,
            "unattributed_bytes":end-start-accounted_upper_bound,
            "intervals":category_intervals,
            "qualification":"complete byte partition by observed analysis coverage, not recovered object boundaries"},
        "pic_setup_count": len(setups), "pic_prefix_references": refs,
        "data_relocation_pointers": pointer_rows,
        "unresolved_GOT_reads": unresolved_reads,
        "broad_displacement_candidates": {
            "qualification": "Hypothetical GOT+disp for every linear-decoded memory displacement, regardless of the actual base/index register. These are candidates only, not proven PIC references.",
            "text_bytes": text_section["size"], "linear_decoded_bytes": consumed,
            "skipdata_bytes": skipped, "candidate_count": len(broad_rows),
            "above_0xebe208_count": sum(r["above_0xebe208"] for r in broad_rows),
            "min_candidate": min((r["hypothetical_GOT_plus_displacement"] for r in broad_rows), key=lambda a: int(a, 0), default=None),
            "max_candidate": max((r["hypothetical_GOT_plus_displacement"] for r in broad_rows), key=lambda a: int(a, 0), default=None),
            "rows": broad_rows,
        },
        "limitations": [
            "Prefix references deliberately stop at the first branch or non-PIC call; they are not a whole-program xref inventory.",
            "No data interval is classified as a task/map/resource without a decoded format and consumer evidence.",
            "High entropy does not identify encryption or compression.",
            "Unattributed spans are residual geometry, not recovered blob boundaries.",
        ],
        "payload_execution": False,
    }
    output = BASE / "deep_static" / "hotgirl_data_map.json"
    output.write_text(json.dumps(result, ensure_ascii=True, indent=2), encoding="utf-8")
    print(json.dumps({"output": str(output), "mpk": matches,
                      "source_extents": len(coverage_records),
                      "union_extent_bytes_upper_bound": result["fnv_source_coverage"]["union_extent_bytes_upper_bound"],
                      "unattributed_bytes": result["fnv_source_coverage"]["unattributed_bytes"],
                      "large_unattributed_spans": sum(g["larger_than_4KB"] for g in gap_rows),
                      "PIC_prefix_references": len(refs), "relocation_pointers": len(pointer_rows)}, indent=2))


if __name__ == "__main__":
    main()
