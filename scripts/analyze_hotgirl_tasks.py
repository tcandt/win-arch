"""Read-only task-string and JNI callback evidence for the selected Mobot ELF.

This does not load the ELF, attach to a process, or reconstruct a protocol.
All addresses in evidence are ELF virtual addresses unless explicitly labelled.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from inspect_android_agent import parse_elf

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "workspace" / "Mobot-layer4-analysis"
EXPECTED = "f779fbb6694171ecfb805e3094352cffcc347127eaa6440ffbef79ce65239c35"
TERMS = (
    "activityTab", "toolTab", "train", "tree", "hatgiong", "collect", "bag",
    "skill", "faction", "monster", "npc", "map", "quest", "move", "path",
    "status", "player_name", "player_id", "posX", "posY", "radius",
    "idle", "running", "finished", "pause", "state",
    "AutoAI", "GameAPI", "GameLogic", "SendActivityLog", "SendGameStatus",
    "SetTargetNPCIdx", "AddNpc", "HandleMessage", "readResource",
    "preloader", "goals", "triggers",
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    target = BASE / "elf_copies" / "libhotgirl-x86.so"
    raw = target.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != EXPECTED:
        raise ValueError("Selected artifact identity changed")
    sections = parse_elf(raw)["sections"]

    byname = {s["name"]: s for s in sections}

    def offset(va):
        s = next(s for s in sections
                 if s["type"] != 8 and s["addr"] <= va < s["addr"] + s["size"])
        return s["offset"] + va - s["addr"]

    native = json.loads((BASE / "native_analysis.json").read_text(encoding="utf-8"))
    rodata = [s for s in native["strings"] if s["section"] == ".rodata"]
    groups = {}
    for term in TERMS:
        matched = [s for s in rodata if term.casefold() in s["text"].casefold()]
        groups[term] = {
            "substring_count": len(matched),
            "exact_count": sum(s["text"].casefold() == term.casefold() for s in matched),
            "word_boundary_count": sum(bool(re.search(
                r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])",
                s["text"], flags=re.I)) for s in matched),
            "matches": [{
                "elf_va": hex(s["va"]), "file_offset": hex(s["offset"]),
                "text": s["text"], "byte_length": s["byte_length"],
                "qualification": "literal match; task semantics and native consumer unverified",
            } for s in matched],
        }

    # The selected artifact uses DW_EH_PE_pcrel|sdata4 for the frame pointer
    # and DW_EH_PE_datarel|sdata4 for table rows. Refuse a different encoding.
    hdr = byname[".eh_frame_hdr"]
    p = hdr["offset"]
    if raw[p:p + 4] != bytes([1, 0x1b, 0x03, 0x3b]):
        raise ValueError("Unsupported .eh_frame_hdr encodings")
    count = struct.unpack_from("<I", raw, p + 8)[0]
    table = [(hdr["addr"] + a, hdr["addr"] + f)
             for a, f in struct.iter_unpack("<ii", raw[p + 12:p + 12 + count * 8])]
    callback = next(x for x in native["jni_table_candidates"] if x["name"] == "UpdateMainLoop")
    start = int(callback["function_elf_va"], 0)
    idx = bisect.bisect_left([a for a, f in table], start)
    if table[idx][0] != start:
        raise ValueError("Callback does not match unwind entry")
    fde_va = table[idx][1]
    fde_off = offset(fde_va)
    length, cie_rel, initial_rel, extent = struct.unpack_from("<IIiI", raw, fde_off)
    initial = fde_va + 8 + initial_rel
    if initial != start or start + extent > table[idx + 1][0]:
        raise ValueError("Unexpected FDE location/range")
    # Check the CIE explicitly before interpreting the FDE location fields.
    cie_va = fde_va + 4 - cie_rel
    cie_off = offset(cie_va)
    cie_length, cie_id = struct.unpack_from("<II", raw, cie_off)
    cie_bytes = raw[cie_off:cie_off + cie_length + 4]
    if cie_id != 0 or b"zR\0" not in cie_bytes or b"\x1b" not in cie_bytes:
        raise ValueError("CIE does not declare the expected FDE pointer profile")
    code = raw[offset(start):offset(start) + extent]
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    insns = list(decoder.disasm(code, start))
    if sum(i.size for i in insns) != extent:
        raise ValueError("Unwind body has undecoded bytes")
    instruction_rows = [{
        "elf_va": hex(i.address), "bytes": i.bytes.hex(),
        "mnemonic": i.mnemonic, "operands": i.op_str,
    } for i in insns]
    calls = [i for i in instruction_rows if i["mnemonic"] == "call"]
    source_index = BASE / "decompiled" / "jni_callbacks" / "libhotgirl-x86.so-f779fbb6-fdmign5p" / "source" / "index.json"
    source_path = source_index.parent / "core_logic" / "0059eb02_wa_review_0059eb02.c"
    layer3 = ROOT / "workspace" / "AutoKHT-analysis" / "LAYER3_EMULATOR_AND_TASKS.md"
    evidence = {
        "artifact_sha256": sha,
        "address_convention": {"ELF_VA": "native image coordinates", "Ghidra_VA": "ELF_VA + 0x10000"},
        "rodata_string_count_in_existing_inventory": len(rodata),
        "rodata_task_search": groups,
        "update_main_loop": {
            "jni_table": callback,
            "elf_va": hex(start), "ghidra_va": hex(start + 0x10000),
            "fde_elf_va": hex(fde_va), "cie_elf_va": hex(cie_va),
            "fde_bytes": raw[fde_off:fde_off + length + 4].hex(),
            "cie_bytes": cie_bytes.hex(),
            "range_bytes": extent, "end_exclusive": hex(start + extent),
            "instruction_count": len(insns),
            "calls": calls,
            "return_sites": [i["elf_va"] for i in instruction_rows if i["mnemonic"] == "ret"],
            "conditional_and_unconditional_jumps": [i for i in instruction_rows if i["mnemonic"].startswith("j")],
            "instructions": instruction_rows,
            "existing_pseudocode": str(source_path.relative_to(BASE)),
            "existing_pseudocode_sha256": digest(source_path),
            "direct_task_callee_observed": False,
            "qualification": "FDE range fully decoded; call-next and stack-canary failure are the only CALL instructions in this range. Numeric control states are not task states.",
        },
        "layer3_reference": {
            "path": str(layer3), "sha256": digest(layer3),
            "read_only": True,
            "qualification": "PC-side report; matching names alone do not establish Android task handler identity",
        },
        "payload_loaded_or_executed": False,
    }
    overlay_path = BASE / "deep_static" / "hotgirl_bss_overlay.json"
    if overlay_path.exists():
        model = {"overlay_sha256": digest(overlay_path),
                 "qualification": "Conditional static arithmetic trace; only valid for the admitted recovered constants. Other initializers or later writes may change them.",
                 "assumptions": ["ELF load bias zero", "No writes after the recovered initializer overlay",
                                 "The stack-canary value is equal at entry and exit; a synthetic equal value models this comparison only"]}
        try:
            from resolve_hotgirl_pic import ELF, StaticCPU
            overlay_json = json.loads(overlay_path.read_text(encoding="utf-8"))
            if "overlay" in overlay_json:
                overlay = {int(a, 0): v for a, v in overlay_json["overlay"].items()}
            else:
                overlay = {int(a, 0): v["value"] for a, v in
                           overlay_json["overlays_by_load_bias"]["0x0"].items()}
            for address, value in ((0xea5b0c, 0x71000000), (0x71000000, 0x12345678)):
                for n in range(4):
                    overlay[address + n] = (value >> (8 * n)) & 255
            cpu = StaticCPU(ELF(target), overlay)
            pc, visited, branch_trace = start, [], []
            for step in range(5000):
                instruction = cpu.elf.insn(pc)
                visited.append(pc)
                nxt = cpu.step(instruction, branches=True)
                if instruction.mnemonic.startswith("j"):
                    branch_trace.append({
                        "elf_va": hex(pc), "mnemonic": instruction.mnemonic,
                        "next_elf_va": None if nxt is None else hex(nxt),
                    })
                if nxt is None:
                    model.update(status="returned", steps=len(visited),
                                 return_elf_va=hex(pc), branch_trace=branch_trace,
                                 path_sha256=hashlib.sha256(
                                     b"".join(struct.pack("<I", a) for a in visited)).hexdigest())
                    break
                if not start <= nxt < start + extent:
                    raise ValueError(f"Static path leaves FDE body: {nxt:#x}")
                pc = nxt
            else:
                model.update(status="budget_exhausted", steps=len(visited))
        except (ValueError, KeyError, ImportError) as exc:
            model.update(status="unresolved", reason=str(exc))
        evidence["update_main_loop"]["conditional_constant_model"] = model
    # A recovered catalog may use either records/strings or nested groups.
    catalog_path = BASE / "deep_static" / "hotgirl_strings_catalog.json"
    if catalog_path.exists():
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        matches = []

        def walk(item, path="$"):
            if isinstance(item, dict):
                for key in ("text", "plaintext", "decoded_text", "value"):
                    value = item.get(key)
                    if isinstance(value, str):
                        terms = [t for t in TERMS if t.casefold() in value.casefold()]
                        if terms:
                            matches.append({"json_path": path, "terms": terms,
                                            "record": item})
                            break
                for key, value in item.items():
                    if isinstance(value, (dict, list)):
                        walk(value, path + "." + key)
            elif isinstance(item, list):
                for n, value in enumerate(item):
                    walk(value, path + f"[{n}]")
        walk(catalog)
        evidence["recovered_catalog_search"] = {
            "catalog_sha256": digest(catalog_path), "matches": matches,
            "qualification": "literal matches in the supplied recovery catalog; consult each record's checksum and sensitivity disposition",
        }
    out = BASE / "deep_static" / "task_architecture_evidence.json"
    out.write_text(json.dumps(evidence, ensure_ascii=True, indent=2), encoding="utf-8")
    print(json.dumps({
        "output": str(out), "update_main_loop_elf_va": hex(start),
        "range_bytes": extent, "instructions": len(insns),
        "calls": calls, "rodata_term_counts": {
            t: groups[t]["substring_count"] for t in TERMS},
        "catalog_scanned": catalog_path.exists(),
    }, indent=2))


if __name__ == "__main__":
    main()
