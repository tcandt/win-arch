"""Offline inventory and bounded disassembly of two Android deployment artifacts."""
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
OUT = ROOT / "workspace" / "Mobot-layer4-analysis"


def inspect(name, starts):
    path = OUT / "elf_copies" / name
    data = path.read_bytes()
    parsed = parse_elf(data)
    sections = parsed["sections"]
    def offset(va):
        for section in sections:
            if section["type"] != 8 and section["addr"] <= va < section["addr"] + section["size"]:
                return section["offset"] + va - section["addr"]
        return None
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    bounded = []
    for start, size, label in starts:
        off = offset(start)
        if off is None:
            continue
        code = data[off:off + size]
        bounded.append({
            "label": label, "elf_va": start, "file_offset": off,
            "ghidra_address_if_base_0x10000": start + 0x10000,
            "bytes_requested": size,
            "instructions": [
                {"address": i.address, "bytes": i.bytes.hex(), "mnemonic": i.mnemonic, "operands": i.op_str}
                for i in md.disasm(code, start)
            ],
        })
    # ELF32 REL slots allow imported PLT call names to be distinguished from
    # unrelated byte-pattern strings without executing the selected ELF.
    relocations = []
    for section in sections:
        if section["type"] != 9 or not section["entsize"]:
            continue
        for q in range(section["offset"], section["offset"] + section["size"], section["entsize"]):
            r_offset, r_info = struct.unpack_from("<II", data, q)
            index = r_info >> 8
            sym = next((s for s in parsed["symbols"] if s["table"] == ".dynsym" and s["index"] == index), None)
            relocations.append({"section": section["name"], "slot_va": r_offset, "type": r_info & 0xFF, "symbol": sym["name"] if sym else None})
    result = {
        "artifact": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "entry_va": parsed["entry"], "sections": sections, "symbols": parsed["symbols"],
        "strings": parsed["strings"], "relocations": relocations,
        "bounded_disassembly": bounded,
        "limitations": [
            "Artifact bytes were never executed.",
            "ELF virtual addresses are preferred coordinates, not live addresses.",
            "SHT_NOBITS has memory size but no stored file bytes; inherited section entropy for .bss is not used.",
            "Bounded linear disassembly can include unreachable blocks or embedded data.",
        ],
    }
    target = OUT / "reports" / (name.replace(".", "_") + "_evidence.json")
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(result, indent=2, ensure_ascii=True), encoding="utf-8")
    for block in bounded:
        text = "\n".join(f"{i['address']:08x}  {i['bytes']:<28} {i['mnemonic']} {i['operands']}" for i in block["instructions"])
        (OUT / "decompiled" / f"{name.replace('.', '_')}_{block['label']}.asm").write_text(text + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    entry = inspect("entry_01", [(0xB80, 0xEF, "entry"), (0x33E2, 0x600, "main")])
    ghost = inspect("libghostengine.so", [
        (0xE350, 999, "mobot_unload"), (0xE740, 2023, "mobot_main"),
        (0x10A30, 289, "ghostengine_init"),
    ])
    print(json.dumps({x["artifact"]: {"sha256": x["sha256"], "entry": hex(x["entry_va"]), "functions": len(x["bounded_disassembly"])} for x in (entry, ghost)}, indent=2))
