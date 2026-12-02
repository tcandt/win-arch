"""Decode MPK words as static data; attach only native-proven semantics."""
from __future__ import annotations
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from inspect_hotgirl_mpk_chunks import Chunk
from resolve_hotgirl_pic import BASE, EXPECTED, save

SEMANTICS = {
    8: {"name": "SETTABUP", "handler_elf_va": "0xd533d8",
        "evidence": ["0xd533e0", "0xd533f0", "0xd53414", "0xd53458", "0xd534a6", "0xd534b0"],
        "effect": "table in upvalue[A], key RK(B), value RK(C); helper lookup and TValue store"},
    38: {"name": "RETURN", "handler_elf_va": "0xd54a64",
         "evidence": ["0xd54a64", "0xd54a96", "0xd54aaf", "0xd54ab1"],
         "effect": "return B-1 values from R[A], or dynamic top when B=0"},
    44: {"name": "CLOSURE", "handler_elf_va": "0xd53930",
         "evidence": ["0xd53943", "0xd5394a", "0xd5394d", "0xd539b5", "0xd539bd"],
         "effect": "child Proto[Bx] to Lua closure TValue0x41 at R[A]"},
}


def main():
    src = json.loads((BASE / "deep_static/hotgirl_mpk_chunks.json").read_text(encoding="utf8"))
    native = json.loads((BASE / "deep_static/hotgirl_mvmp_executor_static.json").read_text(encoding="utf8"))
    dispatch = {x["opcode"]: x["handler_elf_va"] for x in native["dispatch_tables"][1]["entries"]}
    out = BASE / "resource_disasm/mpk_chunks"
    out.mkdir(exist_ok=True)
    chunks = []
    for r in src["chunks"]:
        path = BASE / r["path"]
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == r["sha256"]
        parsed = Chunk(raw).parse()
        ps = []
        text = [f"MPK {r['name_hash_u64']}", "Static word fields; only three native-proven mnemonics."]
        for p in parsed["prototypes"]:
            strings = {x["constant_index"]: x for x in parsed["string_constants"]
                       if x["prototype_offset"] == p["offset"]}
            words = struct.unpack_from("<" + str(p["instruction_count"]) + "I",
                                       raw, int(p["instruction_offset"], 16))
            instructions = []
            for pc, w in enumerate(words):
                op = w & 63
                a, b, c, bx = (w >> 6) & 255, w >> 23, (w >> 14) & 511, w >> 14
                row = {"pc_zero_based": pc, "file_offset": int(p["instruction_offset"], 16) + pc * 4,
                       "word_u32": w, "opcode": op, "A": a, "B": b, "C": c, "Bx": bx,
                       "handler_elf_va": dispatch.get(op), "semantic": SEMANTICS.get(op)}
                if op == 8:
                    row["key"] = ({"kind": "constant", "index": b & 255,
                                   "string": strings.get(b & 255)}
                                  if b & 256 else {"kind": "register", "index": b})
                    row["value"] = ({"kind": "constant", "index": c & 255,
                                     "string": strings.get(c & 255)}
                                    if c & 256 else {"kind": "register", "index": c})
                instructions.append(row)
                text.append(f"proto={p['offset']} pc={pc} off={row['file_offset']:#x} "
                            f"word={w:08x} op={op} A={a} B={b} C={c} Bx={bx} "
                            f"{SEMANTICS.get(op, {}).get('name', 'UNRESOLVED')}")
            ps.append({**p, "instructions": instructions})
        result = {"artifact_sha256": EXPECTED, "native_payload_execution": False,
                  "Lua_execution": False, "VM_execution": False,
                  "name_hash_u64": r["name_hash_u64"], "path": r["path"],
                  "sha256": r["sha256"], "bytes": len(raw),
                  "prototypes": ps, "all_bytes_consumed": True}
        stem = r["name_hash_u64"][2:]
        save(out / (stem + ".json"), result)
        (out / (stem + ".txt")).write_text("\n".join(text) + "\n", encoding="utf8")
        chunks.append({"name_hash_u64": r["name_hash_u64"], "input_path": r["path"],
                       "sha256": r["sha256"], "bytes": len(raw), "prototype_count": len(ps),
                       "instruction_count": sum(len(p["instructions"]) for p in ps),
                       "output_json": (out / (stem + ".json")).relative_to(BASE).as_posix(),
                       "output_text": (out / (stem + ".txt")).relative_to(BASE).as_posix()})
    unknown = json.loads((out / "fae4cc9b905e4a15.json").read_text(encoding="utf8"))
    root = next(p for p in unknown["prototypes"] if p["depth"] == 0)
    reg, assignments = {}, []
    child = [p for p in unknown["prototypes"] if p["depth"] == 1]
    for i in root["instructions"]:
        if i["opcode"] == 44:
            reg[i["A"]] = {"child_index": i["Bx"], "instruction_offset": i["file_offset"]}
        elif i["opcode"] == 8 and i["key"]["kind"] == "constant" and i["value"]["kind"] == "register":
            v = reg.get(i["value"]["index"])
            if v is not None:
                ch = child[v["child_index"]]
                assert len(ch["instructions"]) == 1
                ret = ch["instructions"][0]
                assert ret["opcode"] == 38 and ret["A"] == 0 and ret["B"] == 1
                assignments.append({"name": i["key"]["string"]["text"], "upvalue": i["A"],
                                    "child_index": v["child_index"], "child_offset": ch["offset"],
                                    "closure_instruction_offset": v["instruction_offset"],
                                    "assignment_instruction_offset": i["file_offset"],
                                    "effect": "assign zero-return empty Lua closure",
                                    "host_elf_va": None})
    save(BASE / "deep_static/hotgirl_mpk_native_disassembly.json",
         {"artifact_sha256": EXPECTED, "native_payload_execution": False, "Lua_execution": False,
          "VM_execution": False, "chunk_count": len(chunks), "chunks": chunks,
          "native_semantics": SEMANTICS, "unknown_record_static_assignments": assignments,
          "limits": ["Remaining ordinary VM opcodes retain numbers and handler VAs without guessed names",
                     "Decoded MPK instructions are not MVMP instruction definitions",
                     "Static instruction parsing and closure/table dataflow do not execute the chunks"]})
    print(json.dumps({"chunks": len(chunks), "unknown_assignments": assignments}, indent=2))


if __name__ == "__main__":
    main()
