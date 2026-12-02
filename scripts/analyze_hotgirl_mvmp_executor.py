"""Retain static native executor evidence; never execute target instructions."""
from __future__ import annotations
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from resolve_hotgirl_pic import ELF, BASE, EXPECTED, save

GOT = 0xea78f0
DEEP = BASE / "deep_static"
ASM = DEEP / "mvmp_executor_native"
FUNCTIONS = {
    0xd673bd: "run_vm_loader", 0xd6806c: "run_vm_compressed",
    0xd682db: "install_executor_hook", 0xd5152f: "set_executor_hook",
    0xd6985d: "parse_proto", 0xd45d36: "allocate_lclosure",
    0xd45eda: "allocate_proto", 0xd427a6: "protected_call_api",
    0xd428b6: "protected_call_callback", 0xd44bce: "lua_call",
    0xd44c4f: "lua_call_noyield", 0xd447bd: "lua_precall",
    0xd527bc: "ordinary_lua_executor", 0xd6c930: "mvmp_executor",
    0xd8ed7a: "scratch_table_helper", 0xd8eb4b: "mvmp_userdata_cleanup",
    0xd8faf6: "resume_state_helper",
}


def table(elf, va, count):
    return [{"opcode": n, "slot_elf_va": hex(va + n * 4),
             "relative_i32": disp, "handler_elf_va": hex((GOT + disp) & 0xffffffff),
             "semantic": None}
            for n, (disp,) in enumerate(struct.iter_unpack("<i", elf.read_file(va, count * 4)))]


def main():
    elf = ELF(BASE / "elf_copies/libhotgirl-x86.so")
    ASM.mkdir(exist_ok=True)
    functions = []
    for start, role in FUNCTIONS.items():
        end = elf.end(start)
        code = elf.read_file(start, end - start)
        insns = list(elf.decoder.disasm(code, start))
        path = ASM / f"{start:08x}.asm"
        path.write_text("\n".join(f"{i.address:08x}  {i.bytes.hex():32} {i.mnemonic:8} {i.op_str}"
                                  for i in insns) + "\n", encoding="utf8")
        calls = [{"site_elf_va": hex(i.address), "target_elf_va": hex(i.operands[0].imm)}
                 for i in insns if i.mnemonic == "call" and i.operands[0].type == 2]
        functions.append({"elf_va": hex(start), "ghidra_va": hex(start + 0x10000),
                          "end_exclusive_elf_va": hex(end), "role": role,
                          "body_bytes": len(code), "body_sha256": hashlib.sha256(code).hexdigest(),
                          "assembly_path": path.relative_to(BASE).as_posix(),
                          "assembly_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                          "decoded_instructions": len(insns), "direct_calls": calls,
                          "linear_disassembly_limit": "FDE-index extent; unreachable bytes not filtered"})
    tables = [
        {"role": "mvmp_opcode", "elf_va": "0x9624c", "count": 28,
         "dispatch_elf_va": "0xd6e4fc", "entries": table(elf, 0x9624c, 28)},
        {"role": "ordinary_lua_opcode", "elf_va": "0x95df0", "count": 46,
         "dispatch_elf_va": "0xd548db", "entries": table(elf, 0x95df0, 46)},
        {"role": "typed_value_reader", "elf_va": "0x96124", "count": 11,
         "selector": "u8(serialized_tag - 1), admitted 0..10; input tags 1..11",
         "dispatch_elf_va": "0xd6abed", "entries": table(elf, 0x96124, 11)},
    ]
    result = {"artifact_sha256": EXPECTED, "coordinate_system": "ELF VA; Ghidra = ELF + 0x10000",
              "got_elf_va": hex(GOT), "native_payload_execution": False,
              "functions": functions, "dispatch_tables": tables,
              "execution_architecture": {
                  "kind": "internal_LClosure_Proto_with_custom_executor_hook",
                  "hook_storage_elf_va": "0x11ff960", "hook_callback_elf_va": "0xd6c930",
                  "loader_proto_marker_offset": "0x4c", "loader_userdata_offset": "0x50",
                  "hook_install_sites": ["0xd684cb", "0xd684d6", "0xd51544"],
                  "hook_call_site": "0xd54bbd",
                  "ordinary_fetch_sites": ["0xd54875", "0xd54884", "0xd548c2", "0xd548db"],
                  "ordinary_word_bytes": 4, "ordinary_opcode_bits": [0, 5],
                  "ordinary_A_bits": [6, 13]},
              "opcode_semantics_status": "unresolved_pending_native_handler_analysis"}
    layout = [
        ("0x00", 4, "magic", "0x4d564d50", "*puVar14 = 0x4d564d50", ["0xd6d460"]),
        ("0x04", 4, "typed_numeric_values", "one-based double[1..count]",
         "puVar14[1] = uVar16", ["0xd6d491"]),
        ("0x08", 4, "runtime_value_tags", "one-based byte tags; type_bytes overwrites decoded tags",
         "puVar14[2] = uVar16", ["0xd6d498"]),
        ("0x0c", 4, "pointer_values", "one-based 8-byte auxiliary slots: string pointer/length; runtime type6 high-word metadata",
         "puVar14[3] = uVar16", []),
        ("0x10", 4, "flat_value_count", "opcode and operand slots, not a constant pool",
         "puVar14[4] = uVar15", ["0xd6d481"]),
        ("0x14", 4, "scalar_fields[1]", "parameter count used to initialize stack",
         "puVar14[5] = iVar13", ["0xd6d630"]),
        ("0x18", 4, "scalar_fields[2]", "variadic boolean; exact language-level role partly unresolved",
         "puVar14[6] = uVar15", []),
        ("0x1c", 4, "scalar_fields[5]", "variadic argument table register index",
         "puVar14[7] = -(uint)(iVar13 == 0) | uVar15", []),
        ("0x20", 8, "scalar_fields[0]", "numeric scalar; string preparation seed material",
         "*(undefined8 *)(puVar14 + 8) = uVar29", []),
        ("0x28", 8, "scalar_fields[6]", "numeric scalar; executor role unresolved",
         "*(undefined8 *)(puVar14 + 10) = uVar29", []),
        ("0x30", 8, "scalar_fields[4]", "numeric scalar; executor role unresolved",
         "*(undefined8 *)(puVar14 + 0xc) = uVar29", []),
        ("0x38", 4, "scalar_fields[3]", "register/stack bound; &0x7fffffff, cap0xff0",
         "puVar14[0xe] = uVar16", ["0xd6d4aa"]),
        ("0x3c", 4, "field_3c", "pair/type-byte XOR seed and N seed input",
         "puVar14[0xf] = uVar16", []),
        ("0x40", 4, "extension_L_word0", "initial-state mixing multiplier",
         "puVar14[0x10] = uVar18", ["0xd6d5b8"]),
        ("0x44", 4, "extension_L_word1", "initial-state mixing additive value",
         "puVar14[0x11] = uVar18", ["0xd6d601"]),
        ("0x48", 1, "extension_K_count", "0 or 1..8 transforms",
         "*(char *)(puVar14 + 0x12) = (char)uVar21", ["0xd6e417"]),
        ("0x49", 8, "extension_K_tags", "0:add, 1:xor, 2:rol32, 3:ror32, 4:not",
         "*(undefined1 *)((int)puVar14 + uVar27 + 0x49) = uVar11", ["0xd6e42d"]),
        ("0x54", 32, "extension_K_operands", "eight u32 transform arguments",
         "puVar14[uVar27 + 0x15] = uVar18", ["0xd6e437"]),
        ("0x74", 4, "field_74", "state seed, optionally replaced by extension N",
         "puVar14[0x1d] = uVar16", ["0xd6d5bb"]),
        ("0x78", 4, "pairs_decoded_map", "decoded one-based u32 indexed mapping",
         "puVar14[0x1e] = uVar16", []),
        ("0x7c", 4, "strings", "pointer/length pairs stride8, order reversed when flags&8",
         "puVar14[0x1f] = puVar17", []),
        ("0x80", 4, "string_count", "u32 count",
         "puVar14[0x20] = uVar15", []),
        ("0x84", 4, "children", "userdata pointers",
         "puVar14[0x21] = uVar16", []),
        ("0x88", 4, "child_count", "u32 count",
         "puVar14[0x22] = uVar15", ["0xd6d9e6"]),
        ("0x8c", 4, "children_registry_ref", "-2 sentinel or Lua registry reference",
         "puVar14[0x23] = uVar16", []),
        ("0x98", 4, "flags", "bit3 reverse; bit4/5 variable arity; bit6 modulo28 versus24",
         "puVar14[0x26] = uVar16", ["0xd6d48b", "0xd6e175"]),
        ("0x9c", 4, "lines", "optional one-based u32 source lines",
         "puVar14[0x27] = uVar16", []),
        ("0xa0", 4, "integer_value_cache", "s32 numeric slot or0x80000000 fallback to double",
         "puVar14[0x28] = uVar16", ["0xd6d4b2"]),
        ("0xa4", 4, "aux_u16_cache", "allocated at parse end; executor semantic unresolved",
         "puVar14[0x29] = uVar16", []),
    ]
    result["prototype_layout"] = [
        dict(offset=off, bytes=size, serialized_field=field, observed_use=role,
             reader_C_literal=proof, reader_function_elf_va="0xd6985d",
             executor_anchor_sites=sites,
             authority="native parser writes; executor anchors where listed")
        for off, size, field, role, proof, sites in layout]
    result["nonstored_fields"] = [
        {"field": "debug", "status": "string data read then freed by parser"},
        {"field": "reserved", "status": "u32 required zero, not stored"},
        {"field": "extension_M", "status": "presence must be zero"},
        {"field": "extension_O", "status": "root96-byte trailer consumed; no userdata field"},
    ]
    result["transform_chain"] = {
        "table_elf_va": "0x9622c", "dispatch_elf_va": "0xd6e448",
        "entries": table(elf, 0x9622c, 4),
        "tag_mapping": {"0": "u32_add", "1": "u32_xor", "2": "rol32", "3": "ror32", "4": "u32_not"},
        "no_chain": "operand j=1..5: u32((j+1)*state + 0x1eef*j)",
        "with_chain": "operand j=1..5: K(u32(state + 0x1eef*j))",
        "mask_after_transform": "0xfffff",
        "operand_position_salts": [hex(0x1eef * j) for j in range(1, 6)]}
    arity = list(elf.read_file(0x97aed, 28))
    result["instruction_shape"] = {
        "layout": "flat typed slots; opcode-dependent width in slots, not fixed Lua53 ABC words",
        "arity_table_elf_va": "0x97aed", "base_slot_counts": arity,
        "special_arities": {"13": "3+((flags>>4)&1)", "23": "2|((flags>>5)&1)"},
        "opcode_decode": "(integer_slot - (state % (28 if flags&64 else 24))) modulo chosen modulus",
        "evidence_sites": ["0xd6e024", "0xd6e13e", "0xd6e175", "0xd6e4d5"],
        "stateful_control_flow": "decode state evolves across instructions and control flow; linear decode alone is insufficient"}
    # Keep the blocking native bytes independently of the decompiler's warnings.
    result["decompiler_boundary"] = {
        "function_elf_va": "0xd6c930", "unrecovered_jump_sites": ["0xd701be", "0xd6e448", "0xd6e4fc"],
        "meaning": "selected C export ends at computed branches; full assembly retained",
        "not_an_absent_executor": True}
    important_sites = [
        0xd67405, 0xd6782b, 0xd67853, 0xd6785b, 0xd67860,
        0xd678c6, 0xd678d8, 0xd678ea, 0xd67968, 0xd6796f,
        0xd679f8, 0xd679fd, 0xd679ff, 0xd67a07,
        0xd684cb, 0xd684d6, 0xd51544, 0xd42818, 0xd428b6,
        0xd44c1b, 0xd54b92, 0xd54b95, 0xd54b9f, 0xd54bbd,
        0xd54884, 0xd548c2, 0xd548db, 0xd6d43e, 0xd6d460,
        0xd6e417, 0xd6e42d, 0xd6e437, 0xd6e448, 0xd6e4fc,
    ]
    important_sites += [int(s, 16) for row in result["prototype_layout"]
                        for s in row["executor_anchor_sites"]]
    result["instruction_evidence"] = [
        {"elf_va": hex(va), "bytes_hex": i.bytes.hex(),
         "mnemonic": i.mnemonic, "operands": i.op_str}
        for va in sorted(set(important_sites)) for i in [elf.insn(va)]]
    result["proven_call_path"] = [
        {"from": "0xd673bd", "to": "0xd682db", "site": "0xd67405", "kind": "direct_call"},
        {"from": "0xd682db", "to": "0xd5152f", "site": "0xd684d6", "kind": "direct_call",
         "callback_argument": "GOT-0x13afc0 = 0xd6c930 at0xd684cb"},
        {"from": "0xd5152f", "to": "0x11ff960", "site": "0xd51544", "kind": "global_function_pointer_store"},
        {"from": "0xd673bd", "to": "0xd6985d", "site": "0xd6782b", "kind": "direct_call"},
        {"from": "0xd673bd", "to": "0xd45d36", "site": "0xd678c6", "kind": "direct_call"},
        {"from": "0xd673bd", "to": "0xd45eda", "site": "0xd678ea", "kind": "direct_call"},
        {"from": "0xd427a6", "to": "0xd428b6", "site": "0xd42818", "kind": "protected_callback_materialization"},
        {"from": "0xd428b6", "to": "0xd44c4f", "kind": "direct_call"},
        {"from": "0xd44bce", "to": "0xd527bc", "site": "0xd44c1b", "kind": "direct_call"},
        {"from": "0xd527bc", "to": "0xd6c930", "site": "0xd54bbd",
         "kind": "indirect_via_global_hook", "condition": "Proto+0x4c != 0 and hook !=0"},
    ]
    result["source_provenance"] = {
        "script": str(Path(__file__).resolve()),
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "read_only_input": str(elf.path.resolve()), "target_sha256": elf.sha}
    semantic_path = DEEP / "hotgirl_mvmp_instruction_evidence.json"
    if semantic_path.exists():
        semantic = json.loads(semantic_path.read_text(encoding="utf8"))
        assert semantic["artifact_sha256"] == EXPECTED
        result["handler_semantics"] = semantic["native_facts"].get("handler_semantics", [])
        result["semantic_evidence"] = {"path": semantic_path.relative_to(BASE).as_posix(),
                                       "sha256": hashlib.sha256(semantic_path.read_bytes()).hexdigest()}
        result["opcode_semantics_status"] = "partial native-proven variants; remaining handlers unresolved"
    save(DEEP / "hotgirl_mvmp_executor_static.json", result)
    print(json.dumps({"functions": len(functions),
                      "dispatch": [{k: t[k] for k in ("role", "elf_va", "count")} for t in tables],
                      "mvmp_handlers": tables[0]["entries"]}, indent=2))


if __name__ == "__main__":
    main()
