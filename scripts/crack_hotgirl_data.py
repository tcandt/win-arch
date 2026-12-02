"""Non-executing structural audit of the hotgirl ELF.

Despite the requested filename, this produces an inventory, not a cracker.
It does not recover protected strings, synthesize authentication responses,
locate game hooks, reconstruct commands, interpret payload code, or emulate it.
"""
import collections
import hashlib
import json
import re
import struct
import sys
import zlib
from pathlib import Path

sys.dont_write_bytecode = True
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from inspect_android_agent import entropy, parse_elf

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace" / "Mobot-layer4-analysis"
EXPECTED = "f779fbb6694171ecfb805e3094352cffcc347127eaa6440ffbef79ce65239c35"
ARITHMETIC = {
    "push", "pop", "mov", "movzx", "movsx", "lea", "xor", "or", "and",
    "not", "neg", "add", "sub", "inc", "dec", "imul", "mul", "shr",
    "shl", "sar", "shld", "shrd", "rol", "ror", "nop", "ret",
}


def main():
    target = OUT / "elf_copies" / "libhotgirl-x86.so"
    raw = target.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED:
        raise ValueError("Selected copy no longer matches the recorded artifact")
    section_list = parse_elf(raw)["sections"]
    sections = {s["name"]: s for s in section_list}
    evidence = OUT / "deep_static"
    evidence.mkdir(exist_ok=True)

    def blob(section):
        return raw[section["offset"]:section["offset"] + section["file_bytes"]]

    def file_offset(va):
        s = next((s for s in section_list if s["type"] != 8
                  and s["addr"] <= va < s["addr"] + s["size"]), None)
        return None if s is None else s["offset"] + va - s["addr"]

    def write(name, value):
        (evidence / name).write_text(json.dumps(value, indent=2, ensure_ascii=True),
                                     encoding="utf-8")

    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    relocations = collections.defaultdict(list)
    for s in section_list:
        if s["type"] != 9:
            continue
        if s["size"] % 8:
            raise ValueError("Unexpected ELF32 REL table size")
        for slot, info in struct.iter_unpack("<II", blob(s)):
            relocations[slot].append({
                "table": s["name"], "type": info & 255, "symbol_index": info >> 8,
            })
    arrays = {}
    for name in (".init_array", ".fini_array"):
        s = sections[name]
        if s["size"] % 4:
            raise ValueError("Unaligned ELF32 function pointer array")
        rows = []
        for index, (value,) in enumerate(struct.iter_unpack("<I", blob(s))):
            offset = file_offset(value)
            owner = next((x["name"] for x in section_list
                          if x["addr"] <= value < x["addr"] + x["size"]
                          and x["flags"] & 2), None)
            row = {
                "slot_index": index, "slot_elf_va": hex(s["addr"] + index * 4),
                "raw_pointer_addend": hex(value), "target_section": owner,
                "slot_relocations": relocations.get(s["addr"] + index * 4, []),
                "qualification": "stored ELF32 pointer/addend, not a live process address",
            }
            if offset is not None and owner == ".text":
                prefix = []
                for insn in decoder.disasm(raw[offset:offset + 4096], value):
                    prefix.append(insn)
                    if insn.mnemonic == "ret" or len(prefix) >= 256:
                        break
                real_calls = [i for i in prefix if i.mnemonic == "call"
                              and i.op_str != hex(i.address + i.size)]
                branches = [i for i in prefix if i.mnemonic.startswith("j")
                            or i.mnemonic.startswith("loop")]
                other = sorted({i.mnemonic for i in prefix
                                if i.mnemonic not in ARITHMETIC
                                and not (i.mnemonic == "call"
                                         and i.op_str == hex(i.address + i.size))})
                complete_prefix = bool(prefix and prefix[-1].mnemonic == "ret")
                candidate = complete_prefix and not real_calls and not branches and not other
                row.update({
                    "bounded_prefix_bytes": sum(i.size for i in prefix),
                    "bounded_prefix_instructions": len(prefix),
                    "first_ret_reached": complete_prefix,
                    "non_pc_setup_call_count": len(real_calls),
                    "branch_count": len(branches),
                    "unadmitted_mnemonics": other,
                    "classification": ("straight_line_candidate_needs_value_analysis"
                                       if candidate else "semantic_role_unresolved"),
                    "coverage": "linear prefix <=4096 bytes/256 instructions; not a CFG or function extent",
                    "bss_values_evaluated": False,
                })
            else:
                row["classification"] = "sentinel_or_unmapped_pointer"
            rows.append(row)
        arrays[name] = {"section": s, "entry_count": len(rows),
                        "unique_raw_values": len({r["raw_pointer_addend"] for r in rows}),
                        "rows": rows}
    write("initializer_inventory.json", {
        "sha256": digest, "arrays": arrays, "payload_execution": False,
        "emulation": "not performed", "bss_overlay": "not produced",
    })

    # These are syntactic indicators only. PIC displacements and arbitrary
    # constants are not promoted to data xrefs or decoder identifications.
    text = sections[".text"]
    text_bytes = blob(text)
    fnv = {0x811C9DC5: "offset_basis", 0x01000193: "prime"}
    raw_counts = {label: text_bytes.count(struct.pack("<I", value))
                  for value, label in fnv.items()}
    instruction_counts = collections.Counter()
    marker_counts = collections.Counter()
    data_scalar_bins = collections.Counter()
    decoder.skipdata = True
    consumed = 0
    pseudo_data = 0
    data_section = sections[".data"]
    for address, size, mnemonic, operands in decoder.disasm_lite(text_bytes, text["addr"]):
        consumed += size
        instruction_counts[mnemonic] += 1
        if mnemonic == ".byte":
            pseudo_data += size
            continue
        if "cmpxchg" in mnemonic:
            marker_counts["cmpxchg"] += 1
            if "lock" in mnemonic:
                marker_counts["lock_cmpxchg"] += 1
        for literal in re.findall(r"-?0x[0-9a-f]+", operands):
            scalar = int(literal, 0) & 0xFFFFFFFF
            if scalar in fnv:
                marker_counts["fnv_" + fnv[scalar] + "_operand"] += 1
            if data_section["addr"] <= scalar < data_section["addr"] + data_section["size"]:
                data_scalar_bins[(scalar - data_section["addr"]) // 4096] += 1
    write("text_marker_counts.json", {
        "sha256": digest, "text_bytes": len(text_bytes),
        "linear_consumed_bytes": consumed, "skipdata_bytes": pseudo_data,
        "raw_fnv_constant_counts": raw_counts, "instruction_marker_counts": dict(marker_counts),
        "instruction_histogram": dict(instruction_counts),
        "qualification": "linear decode, constants and atomic instructions do not establish a decoder family",
        "protocol_dispatcher_search": "not performed in this structural audit",
        "hook_target_search": "not performed",
    })

    data = blob(data_section)
    windows = []
    for pos in range(0, len(data), 4096):
        chunk = data[pos:pos + 4096]
        windows.append({
            "window_index": pos // 4096,
            "elf_va": hex(data_section["addr"] + pos),
            "file_offset": hex(data_section["offset"] + pos), "bytes": len(chunk),
            "sha256": hashlib.sha256(chunk).hexdigest(), "entropy": entropy(chunk),
            "zero_bytes": chunk.count(0),
            "linear_text_scalar_occurrences": data_scalar_bins[pos // 4096],
            "qualification": "fixed inspection window; not a proven blob boundary or xref",
        })
    magic = {}
    for name, value in (("lua", b"\x1bLua"), ("luajit", b"\x1bLJ"),
                        ("zip_local", b"PK\x03\x04"), ("gzip", b"\x1f\x8b\x08"),
                        ("literal_MPK", b"MPK")):
        magic[name] = {
            "pattern_hex": value.hex(), "data_section_count": data.count(value),
            "qualification": "literal byte pattern; not format recognition",
        }
    # Bounded format checks discard decoded bytes. They cannot run target code.
    candidates = [p for p in range(len(data) - 1)
                  if data[p] == 0x78 and (data[p] * 256 + data[p + 1]) % 31 == 0]
    probes = []
    probe_limit = 1024
    for p in candidates[:probe_limit]:
        row = {"data_relative_offset": hex(p), "header_hex": data[p:p + 2].hex()}
        if data[p + 1] & 0x20:
            row["status"] = "dictionary_required_unassessed"
        else:
            try:
                inflater = zlib.decompressobj()
                decoded = inflater.decompress(data[p:p + 1048576], 1048577)
                row.update({
                    "status": ("valid_complete_stream" if inflater.eof
                               else "bounded_probe_incomplete"),
                    "decoded_bytes": len(decoded), "eof": inflater.eof,
                    "decoded_sha256": hashlib.sha256(decoded).hexdigest() if inflater.eof else None,
                    "decoded_bytes_saved": False,
                })
            except zlib.error:
                row["status"] = "invalid_zlib_stream"
        probes.append(row)
    write("data_structure.json", {
        "sha256": digest, "data_section": data_section,
        "data_end_exclusive": hex(data_section["addr"] + data_section["size"]),
        "bss_start": hex(sections[".bss"]["addr"]),
        "gap_before_bss": sections[".bss"]["addr"] - data_section["addr"] - data_section["size"],
        "windows": windows, "magic_counts": magic,
        "zlib_probe": {"candidate_count": len(candidates), "tested": len(probes),
                       "omitted": max(0, len(candidates) - probe_limit),
                       "input_limit_per_probe": 1048576, "output_limit_per_probe": 1048577,
                       "results": probes},
        "limitations": [
            "High entropy does not identify encryption or compression.",
            "Fixed windows and scalar occurrences do not establish blob boundaries.",
            "PIC references may not contain a full data address as a scalar.",
            "No XOR key search, protected string recovery, script extraction or target-code evaluation.",
        ],
    })
    after = hashlib.sha256(target.read_bytes()).hexdigest()
    check = {
        "copy_hash_before": digest, "copy_hash_after": after,
        "copy_unchanged": digest == after,
        "text_linear_consumption_matches_section": consumed == len(text_bytes),
        "data_windows_cover_exactly": sum(w["bytes"] for w in windows) == len(data),
        "init_slots_match_size": arrays[".init_array"]["entry_count"] * 4 == sections[".init_array"]["size"],
        "fini_slots_match_size": arrays[".fini_array"]["entry_count"] * 4 == sections[".fini_array"]["size"],
        "payload_execution": False, "emulation": False,
    }
    write("validation.json", check)
    print(json.dumps({
        "init_entries": arrays[".init_array"]["entry_count"],
        "fini_entries": arrays[".fini_array"]["entry_count"],
        "initializer_classifications": {
            name: dict(collections.Counter(r["classification"] for r in item["rows"]))
            for name, item in arrays.items()},
        "fnv_raw_counts": raw_counts, "instruction_markers": dict(marker_counts),
        "data_end_exclusive": hex(data_section["addr"] + data_section["size"]),
        "data_windows": len(windows), "zlib_candidates": len(candidates),
        "zlib_probe_statuses": dict(collections.Counter(p["status"] for p in probes)),
        "validation": check,
    }, indent=2))


if __name__ == "__main__":
    main()
