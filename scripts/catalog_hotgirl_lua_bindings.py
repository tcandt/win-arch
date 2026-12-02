"""Catalog local Native/Lua bridges from static ELF bytes and existing C.

No target loading, emulation, hooks, invocation, protocol or replay is used.
Registration, named lookup, indirect pointers and registry-shape candidates
remain separate evidence categories.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from resolve_hotgirl_pic import ELF, BASE

GHIDRA_BIAS = 0x10000
ROOT = Path(__file__).resolve().parents[1]
CATALOG = BASE / "deep_static" / "hotgirl_strings_catalog.json"
TABLE_MIN = 2


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    im = ELF(BASE / "elf_copies" / "libhotgirl-x86.so")
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    strings = catalog["strings"]
    by_caller = {}
    by_cache = {}
    for row in strings:
        if isinstance(row.get("text"), str) and not row.get("redacted"):
            by_caller.setdefault(int(row["caller"], 0), []).append(row)
            by_cache[int(row["cache"], 0)] = row
    sources = []
    for folder in ("decompiled_tasks", "decompiled_resources"):
        root = BASE / folder
        if root.exists():
            sources.extend(root.rglob("*.c"))
    by_ghidra = {}
    for path in sorted(sources):
        match = re.match(r"([0-9a-f]{8})_", path.name)
        if match:
            by_ghidra[int(match[1], 16)] = path

    def c_evidence(elf_va, needle):
        path = by_ghidra.get(elf_va + GHIDRA_BIAS)
        if path is None:
            return {"status": "source_not_exported"}
        lines = path.read_text(encoding="utf-8").splitlines()
        hits = [{"line": n, "text": line.strip()}
                for n, line in enumerate(lines, 1) if needle in line]
        return {"path": str(path.relative_to(BASE)), "sha256": sha(path),
                "hits": hits, "status": "observed" if hits else "needle_not_found"}

    def machine_calls(elf_va):
        end = im.end(elf_va)
        instructions = list(im.decoder.disasm(im.read_file(elf_va, end - elf_va), elf_va))
        calls = []
        for insn in instructions:
            if insn.mnemonic == "call":
                calls.append({"elf_va": hex(insn.address), "bytes": insn.bytes.hex(),
                              "operand": insn.op_str,
                              "direct_target_elf_va": hex(insn.operands[0].imm)
                              if insn.operands[0].type == 2 else None})
        return {"range_start_elf_va": hex(elf_va), "next_unwind_entry": hex(end),
                "range_authority": ".eh_frame_hdr start-to-next-start inventory",
                "decoded_bytes": sum(i.size for i in instructions),
                "calls": calls}

    def pointer_materialization(caller, target):
        code = list(im.decoder.disasm(im.read_file(caller, im.end(caller) - caller), caller))
        got_register = None
        setup = []
        for index in range(min(len(code) - 2, 25)):
            a, b, c = code[index:index + 3]
            if (a.mnemonic == "call" and a.operands[0].type == 2
                    and a.operands[0].imm == a.address + a.size
                    and b.mnemonic == "pop" and c.mnemonic == "add"
                    and c.operands[0].type == 1 and c.operands[1].type == 2
                    and b.op_str == c.reg_name(c.operands[0].reg)
                    and (a.address + a.size + c.operands[1].imm) & 0xffffffff == 0xea78f0):
                got_register = b.op_str
                setup = [{"elf_va": hex(i.address), "bytes": i.bytes.hex(),
                          "mnemonic": i.mnemonic, "operands": i.op_str}
                         for i in (a, b, c)]
                break
        references = []
        if got_register:
            for insn in code:
                if insn.mnemonic != "lea" or len(insn.operands) != 2:
                    continue
                operand = insn.operands[1]
                if (operand.type == 3 and not operand.mem.index
                        and insn.reg_name(operand.mem.base) == got_register
                        and (0xea78f0 + operand.mem.disp) & 0xffffffff == target):
                    references.append({"elf_va": hex(insn.address), "bytes": insn.bytes.hex(),
                                       "mnemonic": insn.mnemonic, "operands": insn.op_str})
        return {"got_setup": setup, "references": references,
                "qualification": "PIC prologue and LEA expression materialize the handler address; C preserves use as callback argument"}

    definitions = [
        # Caller, namespace, name, handler ELF VA, wrapper helper, role.
        (0x527cac, "AutoAI", "SendBroadcastJson", 0x5281ac, 0x7abccc, "native_callback"),
        (0x527cac, "AutoAI", "SendActivityLog", 0x528262, 0x7abccc, "native_callback"),
        (0x527cac, "AutoAI", "SendGameStatus", 0x528476, 0x7abccc, "native_callback"),
        (0x527cac, "AutoAI", "SetTargetNPCIdx", 0x52850e, 0x7abccc, "native_callback"),
        (0x64c17a, "_G", "logw", 0x64c5ec, 0x783266, "native_callback"),
        (0x64c17a, "_G", "logc", 0x64cc06, 0x783266, "native_callback"),
        (0x64c17a, "_G", "logf", 0x64cc12, 0x783266, "native_callback"),
        (0x64c17a, "_G", "locale", 0x64d1bc, 0x783266, "native_callback"),
        (0x68d4c0, "_G", "getbase", 0x68c3f2, 0x783266, "resource_bridge_callback"),
        (0x68d4c0, "_G", "readResource", 0x68caae, 0x783266, "resource_bridge_callback"),
        (0x68d4c0, "_G", "executeScript", 0x68d3f0, 0x783266, "resource_bridge_callback"),
        (0x7bfe4e, "_G", "using", 0x7bffde, 0x783266, "module_loader_callback"),
        (0x7bfe4e, "_G", "declare", 0x7c0284, 0x783266, "module_type_callback"),
        (0x7bfe4e, "_G", "reclass", 0x7c03d4, 0x783266, "module_type_callback"),
    ]
    bindings = []
    for caller, namespace, name, handler, helper, role in definitions:
        string = next((r for r in by_caller.get(caller, []) if r["text"] == name), None)
        handler_c = handler + GHIDRA_BIAS
        helper_c = helper + GHIDRA_BIAS
        handler_pattern = f"{handler_c:08x}"
        helper_pattern = f"{helper_c:08x}"
        handler_evidence = c_evidence(caller, handler_pattern)
        helper_evidence = c_evidence(caller, helper_pattern)
        call_inventory = machine_calls(caller)
        helper_calls = [r for r in call_inventory["calls"]
                        if r["direct_target_elf_va"] == hex(helper)]
        bindings.append({
            "namespace": namespace, "name": name, "kind": "registration_pair_in_C",
            "role": role, "caller_elf_va": hex(caller),
            "handler_elf_va": hex(handler), "handler_ghidra_va": hex(handler_c),
            "handler_matches_unwind_entry": handler in im.starts,
            "wrapper_helper_elf_va": hex(helper),
            "decoded_name_evidence": None if string is None else {
                k: string[k] for k in ("caller", "call_site", "decoder", "source", "cache",
                                      "text", "fnv1a", "decoded_sha256") if k in string},
            "handler_argument_C": handler_evidence,
            "helper_C": helper_evidence,
            "caller_machine_helper_calls": helper_calls,
            "handler_pointer_materialization": pointer_materialization(caller, handler),
            "handler_semantics": "callback name and local handler pairing; gameplay algorithm requires separate handler analysis",
            "binding_authority": "C code pairs the decoded name with the callback via wrapper/setter; helper implementation is catalogued separately",
        })
    named_lookups = [
        {"namespace": "GameAPI", "name": "GetBatchModeAddress",
         "caller_elf_va": "0x3e052b", "helper_elf_va": "0x782ee8",
         "name_C": c_evidence(0x3e052b, "FUN_00401b30"),
         "lookup_C": c_evidence(0x3e052b, "FUN_00792ee8"),
         "result_type_check_C": c_evidence(0x3e052b, "iStack_30 == 5"),
         "pointer_store_C": c_evidence(0x3e052b, "DAT_0120af28 = piStack_28"),
         "classification": "named lookup; no GameAPI native registration is established",
         "resolved_handler_elf_va": None},
        {"namespace": "GameAPI", "name": "AddNpc",
         "caller_elf_va": "0x3e9445", "helper_elf_va": "0x782ff8",
         "name_C": c_evidence(0x3e9445, "FUN_00411490"),
         "lookup_or_invoke_C": c_evidence(0x3e9445, "FUN_00792ff8"),
         "original_indirect_call_C": c_evidence(0x3e9445, "(*DAT_0120af64)()"),
         "classification": "original indirect call followed by named GameAPI forwarding; not evidence that AddNpc is registered to this wrapper",
         "resolved_handler_elf_va": None},
    ]
    helper_evidence = []
    for address, role in (
        (0x783266, "register name and native callback"),
        (0x7abccc, "wrap native callback as script value"),
        (0x7a6c7c, "assign name/value to script object"),
        (0x782ee8, "named lookup yielding object/pointer"),
        (0x782ff8, "named GameAPI forwarding/invocation"),
    ):
        path = by_ghidra.get(address + GHIDRA_BIAS)
        helper_evidence.append({
            "elf_va": hex(address), "role_candidate": role,
            "source": None if path is None else str(path.relative_to(BASE)),
            "source_sha256": None if path is None else sha(path),
            "status": "exported_pending_semantic_review" if path else "not_exported",
        })
    semantic_facts = [
        {
            "elf_va": "0x783266", "role_candidate": "custom tagged callback registration",
            "source": "decompiled_resources/libhotgirl-x86.so-f779fbb6-9ivxuvm3/source/core_logic/00793266_FUN_00793266.c",
            "observed": ["FUN_00d51b1d(DAT_0120da74,param2,0)",
                         "FUN_00d52130(DAT_0120da74,*param_1)"],
            "qualification": "push/register-like helper on global Lua state; exact API identity not proven",
        },
        {
            "elf_va": "0x7abccc", "role_candidate": "tagged callback value construction",
            "source": "decompiled_resources/libhotgirl-x86.so-f779fbb6-9ivxuvm3/source/core_logic/007bbccc_FUN_007bbccc.c",
            "observed": ["param_1[0]=9", "param_1[2]=param_2"],
            "qualification": "custom tagged value wrapper; not itself evidence of lua_pushcclosure",
        },
        {
            "elf_va": "0x7a6c7c", "role_candidate": "object field setter",
            "source": "decompiled_resources/libhotgirl-x86.so-f779fbb6-9ivxuvm3/source/core_logic/007b6c7c_FUN_007b6c7c.c",
            "observed": ["FUN_00e79780(&iStack_20,param_2)",
                         "FUN_007914b8(uVar1,&iStack_20,param_3)"],
            "qualification": "assigns a prepared value into an object/table; exact Lua API unresolved",
        },
    ]
    for fact in semantic_facts:
        helper = next(row for row in helper_evidence if row["elf_va"] == fact["elf_va"])
        helper.update(fact)
        helper["status"] = "reviewed_static_C"
    # All decoded names from the selected registration/lookup scopes are kept;
    # non-binding paths/field names are explicitly not promoted to callbacks.
    selected = sorted(set(d[0] for d in definitions) | {0x3e052b, 0x3e9445, 0x3e32e3})
    scoped_names = []
    bound = {(b["caller_elf_va"], b["name"]) for b in bindings}
    for caller in selected:
        for row in by_caller.get(caller, []):
            scoped_names.append({
                "caller_elf_va": hex(caller), "name": row["text"],
                "string_decoder_elf_va": row["decoder"], "string_callsite_elf_va": row["call_site"],
                "is_catalogued_callback": (hex(caller), row["text"]) in bound,
                "qualification": "complete decoded-name inventory for selected scopes; paths, constants and lookups are not registrations",
            })
    # Scan pair arrays; require actual local function entry pointers, valid names
    # and contiguous stride-eight layout. Still a shape candidate without reader.
    pairs, raw_pairs = {}, []
    for section_name in (".data.rel.ro", ".data"):
        section = im.ss[section_name]
        blob = im.blob(section)
        for relative in range(0, len(blob) - 7, 4):
            va = section["addr"] + relative
            if any(p in im.unresolved for p in range(va, va + 8)):
                continue
            a, f = struct.unpack_from("<II", blob, relative)
            if any(va + n in im.reloc_bytes for n in range(8)):
                a, f = im.read(va, 4, {}), im.read(va + 4, 4, {})
            if f not in im.starts:
                continue
            name_authority = "file_backed_plaintext"
            if a in by_cache:
                name = by_cache[a]["text"]
                name_authority = "FNV_verified_cache_pointer"
            else:
                owner = im.section(a)
                if not owner or owner["type"] == 8:
                    continue
                text = im.read_file(a, min(100, owner["addr"] + owner["size"] - a)).split(b"\0")[0]
                if not re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_.]{0,79}", text):
                    continue
                name = text.decode("ascii")
            pairs[va] = {"slot_elf_va": hex(va), "name": name,
                         "name_pointer_elf_va": hex(a), "handler_elf_va": hex(f),
                         "name_authority": name_authority}
    tables, used = [], set()
    for va in sorted(pairs):
        if va in used:
            continue
        entries, cursor = [], va
        while cursor in pairs:
            entries.append(pairs[cursor])
            used.add(cursor)
            cursor += 8
        if len(entries) < TABLE_MIN:
            continue
        try:
            terminator = im.read(cursor, 8, {}) == 0
        except ValueError:
            terminator = False
        if not terminator and len(entries) < 4:
            continue
        names = {entry["name"] for entry in entries}
        module = ("mvm" if names == {"run_vm", "run_vm_compressed", "decompress"} else
                  "Lua_standard_or_ffi_candidate" if len(entries) > 4 else "unassigned")
        tables.append({
            "table_elf_va": hex(va), "stride": 8, "entry_count": len(entries),
            "null_terminator_observed": terminator, "module_candidate": module,
            "entries": entries,
            "qualification": "luaL_Reg-compatible name/function layout; module ownership and registration require reader evidence; non-Lua metadata can share this shape",
        })
    mvm_reader = {
        "reader_elf_va": "0xd680c5",
        "caller_elf_va": "0x3e32e3",
        "registry_table_elf_va": "0xe9fd64",
        "registry_helper_elf_va": "0xd56b27",
        "name_setter_elf_va": "0xd42130",
        "module_name_pointer_elf_va": "0x45f47",
        "module_name_bytes_hex": im.read_file(0x45f47, 4).hex(),
        "instructions": [
            {"elf_va": hex(i.address), "bytes": i.bytes.hex(),
             "mnemonic": i.mnemonic, "operands": i.op_str}
            for i in im.decoder.disasm(im.read_file(0xd680d1, 0x51), 0xd680d1)
        ],
        "qualification": "Static reader recovers GOT via call/pop/add, materializes table GOT-0x7b8c, passes it to registry helper and assigns name mvm. This establishes static registration code, not runtime invocation.",
    }
    for table in tables:
        if table["module_candidate"] == "mvm":
            table["static_reader_evidence"] = mvm_reader
            table["qualification"] = "luaL_Reg-compatible table with static reader/name assignment evidence; runtime invocation not observed"
    # Explicit machine-call evidence avoids reading decompiler's merged exception
    # paths as if they were all inside GameAPI's own body.
    scopes = [{"caller_elf_va": hex(caller),
               "machine_call_inventory": machine_calls(caller),
               "C_source": c_evidence(caller, "void ")}
              for caller in selected]
    output = {
        "schema": "hotgirl-native-lua-bindings-v1",
        "artifact_sha256": im.sha, "catalog_sha256": sha(CATALOG),
        "coordinate_system": "ELF VA; Ghidra VA = ELF VA + 0x10000",
        "native_payload_execution": False, "emulation": False,
        "registrations": bindings, "named_lookups_and_forwarders": named_lookups,
        "helper_evidence": helper_evidence, "selected_scope_names": scoped_names,
        "selected_scope_machine_evidence": scopes,
        "registry_shape_candidate_tables": tables,
        "mvm_static_reader": mvm_reader,
        "counts": {
            "application_callback_name_handler_pairs": len(bindings),
            "callback_pairs_with_handler_LEA_materialization": sum(bool(
                b["handler_pointer_materialization"]["references"]) for b in bindings),
            "named_lookup_or_forwarder_entries": len(named_lookups),
            "registry_shape_tables": len(tables),
            "registry_shape_entries": sum(t["entry_count"] for t in tables),
            "mvm_static_registered_entries": 3,
            "GameAPI_native_primitive_exports_established": 0,
            "runtime_invocations_observed": 0,
        },
        "GameAPI_complete_selected_C_assessment": {
            "caller_elf_va": "0x3e052b",
            "decoded_names": ["GameAPI", "GetBatchModeAddress"],
            "native_registration_count_observed": 0,
            "name_lookup_count_observed": 1,
            "qualification": "All C lines and machine calls in the selected scope were reviewed. This is not a complete inventory of every GameAPI implementation or runtime-added script method.",
        },
        "layer3_comparison": [
            {"layer3_feature": "activity logging/status", "native_evidence": ["AutoAI.SendActivityLog", "AutoAI.SendGameStatus"],
             "disposition": "bridge callbacks found; per-task state transitions not established"},
            {"layer3_feature": "NPC/targeting", "native_evidence": ["AutoAI.SetTargetNPCIdx", "GameAPI.AddNpc"],
             "disposition": "callback and forwarding name found; targeting/filter algorithm and external function binding unresolved"},
            {"layer3_feature": "train/tree/collect/bag/skill/faction/map/quest",
             "native_evidence": [], "disposition": "No one-to-one primitive binding established in selected scopes"},
        ],
        "limitations": [
            "C is approximate and can merge exception/tail paths; function inventory and raw callsite bytes are preserved separately.",
            "A callback's name does not establish game semantics or runtime registration.",
            "No external game addresses or invocation/replay code are generated.",
            "Registry-shape arrays are not all automatically Lua registries.",
        ],
    }
    destination = BASE / "deep_static" / "hotgirl_lua_bindings.json"
    destination.write_text(json.dumps(output, ensure_ascii=True, indent=2), encoding="utf-8")
    print(json.dumps({"output": str(destination), "callback_pairs": len(bindings),
                      "named_lookups_or_forwarders": len(named_lookups),
                      "selected_scope_names": len(scoped_names),
                      "registry_candidate_tables": len(tables),
                      "registry_candidate_entries": sum(t["entry_count"] for t in tables),
                      "mvm_tables": [t for t in tables if t["module_candidate"] == "mvm"]}, indent=2))


if __name__ == "__main__":
    main()
