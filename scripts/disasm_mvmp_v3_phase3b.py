"""Create-only, offline typed-slot disassembly; never executes VM registers.

An undecided state transition stops the path. Native normal-return state proofs
are distinct from recovered Lua semantics. No speculative sequential sweep.
"""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict, deque
import hashlib
import json
import math
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import decode_hotgirl_mvmp_instructions as d
from analyze_mvmp_state_machine import build, emit, record, sha, ROOT, BASE, OUT, LOOP, FETCH, DISPATCH


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def F(state, header_hash, mult, add):
    return d.u32((state >> 5) ^ d.u32(d.mix_byte(state ^ header_hash, mult)+add))


def literal_state(state, header_hash, value, mult, add):
    intermediate = F(state, header_hash, mult, add)
    word = d.u32(value)
    return d.u32(intermediate ^ d.u32(d.mix_byte(intermediate ^ word ^ (word >> 16), mult)+add))


def integer(value):
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and int(value) == value
            and -0x7fffffff <= value <= 0x7fffffff)


def prove_normal_control():
    """Bounded native control-flow analysis, with explicit error exits."""
    image, insns, by, _, _, control, tables, unknown, handlers, _ = build()
    position = {i.address: j for j, i in enumerate(insns)}
    stop = {LOOP, FETCH, DISPATCH}
    edges = {}
    for i in insns:
        following = i.address+i.size
        if i.mnemonic == "call" and i.op_str in ("0xd551d4","0xd42b3f","0xd43c40","0xd4415c"):
            successors = []
        elif i.mnemonic.startswith("ret"):
            successors = []
        elif i.mnemonic == "jmp":
            successors = ([i.operands[0].imm] if i.operands[0].type == 2
                          else [int(x,16) for x in tables[i.address]["observed_targets"]])
        elif i.mnemonic.startswith("j"):
            successors = [i.operands[0].imm, following]
        else:
            successors = [following]
        edges[i.address] = successors
    reverse = defaultdict(list)
    for address, successors in edges.items():
        if address not in stop:
            for target in successors:
                reverse[target].append(address)
    can, queue = set(), list(stop)
    while queue:
        address = queue.pop()
        if address not in can:
            can.add(address)
            queue.extend(reverse[address])
    proofs, enabled = [], set()
    # These handlers have only K operator subtables and no persistent-state
    # writes on returning paths after independently identified Lua errors.
    for op in (8,9,26):
        queue, seen = [int(d.HANDLERS[op],16)], set()
        while queue:
            address = queue.pop()
            if address in seen or address in stop or address not in edges:
                continue
            seen.add(address)
            queue.extend(edges[address])
        guard_rows = []
        for address in sorted(seen & tables.keys()):
            table = tables[address]
            bound = int(table["bound_site_candidate"],16)
            window = insns[position[bound]:position[address]+1]
            selector = table["selector_register"]
            # All enabled tables use this exact seven-instruction sequence:
            # cmp idx,3; ja default; mov Karg; mov GOT,[esp+10];
            # mov idx,[GOT+idx*4+disp]; add idx,GOT; jmp idx.
            good = (len(window) == 7 and window[0].mnemonic == "cmp"
                    and window[0].op_str == f"{selector}, 3"
                    and window[1].mnemonic == "ja"
                    and window[4].mnemonic == "mov"
                    and window[4].operands[1].type == 3
                    and window[4].reg_name(window[4].operands[1].mem.index) == selector
                    and len(table["observed_targets"]) == 4)
            guard_rows.append({"dispatch_elf_va":hex(address), "verified_local_unsigned_guard":good,
                               "instructions":[record(i) for i in window],
                               "table_elf_va":table["table_elf_va"],
                               "table_bytes_hex":table["table_bytes_hex"]})
        writes = [r for r in control if int(r["elf_va"],16) in seen & can
                  and r["slot_displacement"] == "0x1c"]
        exits = [record(by[a]) for a in sorted(seen)
                 if LOOP in edges[a] and a in can]
        good = bool(guard_rows) and all(x["verified_local_unsigned_guard"] for x in guard_rows) and not writes
        if good:
            enabled.add(op)
        proofs.append({"opcode_id":op, "normal_return_state_proved":good,
                       "normal_next_pc":f"pc+{d.ARITIES[op]}",
                       "normal_next_effective_state":"F(S,H)",
                       "normal_return_persistent_state_writes":writes,
                       "local_jump_table_guards":guard_rows,"return_to_fetch":exits,
                       "scope":"normal return; no guarantee that VM values avoid Lua errors; semantics not lifted"})
    return enabled, {"target_sha256":image.sha,"proofs":proofs,
                     "error_exit_authority":"mvmp_state_transition_28.json:error_chain",
                     "native_or_VM_execution":False}


def cached_header(proto, transform, pc, state, types):
    # Use the reviewed header implementation with a cached pure type decoder.
    # The imported module is modified only in memory, never on disk.
    original = d.decode_runtime_types
    d.decode_runtime_types = lambda *args: types
    try:
        return d.decode_header(proto, transform, pc, state)
    finally:
        d.decode_runtime_types = original


def walk(proto, transform, enabled, legacy, constants):
    count = proto["instruction_value_count"]
    declared = int(d.as_number(proto["scalar_fields"][3]) or 0) & 0x7fffffff
    capacity = max(32, declared+16) if declared else 32
    ext = next((x for x in proto["extensions"] if x["marker"] == "L" and x["present"]), None)
    if not ext:
        return [], [{"pc_index":1,"reason":"L_defaults_unresolved"}], [], [], [], [], capacity
    mult, add = ext["words"]
    pair = d.decode_pair_map(proto, proto["field_74"])["accepted_entries"]
    types = d.decode_runtime_types(proto, proto["field_74"])
    queue, seen, incoming = deque([(1,None,None)]), set(), defaultdict(list)
    rows, frontiers, conflicts, merges, bounds, jumps = [], [], [], [], [], []
    pc_states = defaultdict(set)
    occupied = {}
    while queue:
        pc, state, source_pc = queue.popleft()
        header = cached_header(proto,transform,pc,state,types)
        if header["status"] != "header_decoded" or not header.get("fits_value_array"):
            frontiers.append({"pc_index":pc,"reason":header["status"] if header["status"] != "header_decoded"
                              else "instruction_truncated", "source_pc":source_pc})
            continue
        state = int(header["effective_state"],16)
        if (pc,state) in seen:
            if source_pc not in incoming[(pc,state)]:
                merges.append({"pc_index":pc,"state":hex(state),"additional_source_pc":source_pc})
                incoming[(pc,state)].append(source_pc)
            continue
        if pc_states[pc] and state not in pc_states[pc]:
            conflicts.append({"pc_index":pc,"known_states":[hex(x) for x in sorted(pc_states[pc])],
                              "new_state":hex(state),"source_pc":source_pc})
            frontiers.append({"pc_index":pc,"reason":"state_conflict","opcode":header["opcode"]})
            continue
        seen.add((pc,state))
        incoming[(pc,state)].append(source_pc)
        pc_states[pc].add(state)
        op, width = header["opcode"], header["arity_including_opcode"]
        values = [x["numeric_transform"] for x in header["operands"]]
        tags = header["operand_type_tags"]
        h = int(header["dispatch_hash"],16)
        successors, operation, reason = [], None, None
        checks = []
        if op in (0,1,14):
            old = legacy.get(pc)
            if old and old["effective_state"] == header["effective_state"] and old.get("proven_operation"):
                operation = old["proven_operation"]
                successors = [(pc+width,F(state,h,mult,add),"fallthrough")]
            elif len(values)==2 and tags[0]==1 and all(integer(x) for x in values):
                a,b = map(int,values)
                if 1<=b<=min(999,capacity) and (op==1 or 1<=a<=min(999,capacity)):
                    operation = ({"operation":"assign_integer_literal","literal":a,"slot_1based":b} if op==1
                                 else {"operation":"copy_tvalue","source_slot_1based":a,"slot_1based":b})
                    successors=[(pc+width,F(state,h,mult,add),"fallthrough")]
                    checks=[(2,b)]
                    if op!=1:
                        checks.append((1,a))
                else:
                    reason="unreviewed_pseudo_slot_or_local_bound"
            else:
                reason="shared_handler_type_or_pseudo_path_unresolved"
        elif op==15 and len(values)==2 and integer(values[1]) and 1<=values[1]<=capacity:
            a,b=values
            tag=tags[0]
            checks=[(2,int(b))]
            next_state=F(state,h,mult,add)
            if tag==1 and integer(a):
                next_state=literal_state(state,h,int(a),mult,add)
                operation={"operation":"load_numeric_literal","literal":int(a),"slot_1based":int(b),
                           "native_tvalue_tag":21}
            elif tag in (0,3,4):
                operation={"operation":"load_literal","literal":{0:None,3:True,4:False}[tag],
                           "slot_1based":int(b)}
            elif tag==5 and integer(a) and 1<=a<=proto["string_count"]:
                meta=constants.get(int(a))
                operation={"operation":"load_string_table_entry","runtime_string_index":int(a),
                           "slot_1based":int(b),"constant":meta,
                           "helper_elf_va":"0xd8fc7c","bridge_helper_elf_va":"0xd90052"}
            elif tag in (2,6,7):
                reason="raw_aux_or_64bit_literal_variant_not_enabled"
            elif tag==1:
                reason="numeric_noninteger_state_guard_not_enabled"
            else:
                reason="literal_type_or_string_index_unresolved"
            if operation:
                successors=[(pc+width,next_state,"literal_fallthrough")]
        elif op==19 and len(values)==1 and integer(values[0]):
            target=pc+int(values[0])
            successors=[(target,F(state,h,mult,add)^pair.get(str(pc),0),"relative_jump")]
            operation={"operation":"relative_jump","displacement":int(values[0]),
                       "checkpoint_source_pc":pc,"checkpoint_mask":hex(pair.get(str(pc),0))}
            jumps.append({"pc_index":pc,"target":target,"in_slot_range":1<=target<=count,
                          "instruction_boundary_verified":None})
        elif op in enabled:
            # State independence is proved for normal-return branches; reject
            # malformed destination bounds before publishing the continuation.
            destordinal=3 if op==26 else 2
            if len(values)>=destordinal and integer(values[destordinal-1]) and 1<=values[destordinal-1]<=capacity:
                checks=[(destordinal,int(values[destordinal-1]))]
                successors=[(pc+width,F(state,h,mult,add),"normal_return")]
                operation={"operation":"normal_return_state_only","lua_semantics":"UNVERIFIED_OBFUSCATED"}
            else:
                reason="destination_local_bound_unresolved"
        else:
            reason="handler_state_or_control_path_unresolved"
        row={"pc_index":pc,"byte_offset":header["raw_value_source_offset"],
             "effective_state_in":header["effective_state"],"opcode_id":op,"slot_width":width,
             "handler_elf_va":header["handler"],"decoded_tags":tags,
             "decoded_operands":[{"ordinal":o["ordinal"],"numeric_transform":o["numeric_transform"],
                                  "decoded_type_tag":o["decoded_type_tag"],
                                  "source_offset":o["source_offset"]} for o in header["operands"]],
             "next_pc_targets":[x[0] for x in successors],
             "next_states":[hex(x[1]) for x in successors],
             "control_path_admitted":bool(successors), "operation":operation,
             "dispatch_hash":hex(h),"stop_reason":reason}
        # Only proved normal transitions consume slots; frontier headers are
        # observations, never instructions promoted by a plausible arity alone.
        if successors:
            overlap=[s for s in range(pc,pc+width) if s in occupied and occupied[s]!=pc]
            if overlap:
                row["control_path_admitted"]=False
                row["stop_reason"]="instruction_overlap"
                successors=[]
                frontiers.append({"pc_index":pc,"opcode":op,"reason":"instruction_overlap","slots":overlap})
            else:
                for s in range(pc,pc+width):
                    occupied[s]=pc
        rows.append(row)
        for ordinal,value in checks:
            bounds.append({"pc_index":pc,"operand_ordinal":ordinal,"local_slot":value,
                           "declared_userdata_38":declared,"native_capacity":capacity,
                           "within_declared":1<=value<=declared,"within_native_capacity":1<=value<=capacity})
        if not successors and row["stop_reason"]!="instruction_overlap":
            frontiers.append({"pc_index":pc,"opcode":op,"reason":reason or "unresolved"})
        for target,next_state,kind in successors:
            if not 1<=target<=count:
                frontiers.append({"pc_index":pc,"opcode":op,"target_pc":target,
                                  "reason":"end_of_slots_without_proved_RETURN" if target==count+1 else "target_out_of_bounds"})
                continue
            queue.append((target,next_state,pc))
        if len(seen)>count+1:
            raise ValueError("Static worklist budget exceeded")
    boundaries={r["pc_index"] for r in rows if r["control_path_admitted"]}
    for jump in jumps:
        jump["instruction_boundary_verified"] = jump["target"] in boundaries
        jump["target_is_frontier"] = any(f["pc_index"]==jump["target"] for f in frontiers)
    return rows,frontiers,conflicts,merges,bounds,jumps,capacity


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--probe",action="store_true")
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    transition=load(OUT/"evidence/mvmp_state_transition_28.json")
    if transition["target_sha256"]!=d.ARTIFACT_SHA256:
        raise ValueError("Wrong transition subject")
    enabled,proof=prove_normal_control()
    if enabled!={8,9,26}:
        raise ValueError(f"Local control proof failed: {enabled}")
    if args.self_test:
        assert F(0x20,0x20,1,0)==1
        assert literal_state(1,15,0,1,0)==0
        assert integer(-2147483647) and not integer(-2147483648)
        print(json.dumps({"native_guarded_opcodes":sorted(enabled),"arithmetic_checks":3}))
        return
    analysis=load(BASE/"deep_static/hotgirl_mvmp_analysis.json")["resources"]
    resources={r["name_hash_u64"]:r for r in analysis}
    naming={r["name_hash_u64"]:r for r in load(BASE/"deep_static/hotgirl_resource_name_map.json")["mappings"]}
    safe=set(load(BASE/"mvmp_v3_isa/evidence/mvmp_key_dataflow_index.json")["by_keyword"])
    allrows,frontiers,conflicts,merges,bounds,jumps,manifest=[],[],[],[],[],[],[]
    total=decoded=protos=0
    hist=Counter()
    for hashid,path,raw in d.source_streams():
        name=naming[hashid]["resource_names"][0]
        loc={"resource_name":name,"record_elf_va":naming[hashid]["record_elf_va"]}
        text=[f"; {name} ELF record {loc['record_elf_va']}",
              "; STATIC PARTIAL CONTROL DISASSEMBLY. No VM register/target execution.",
              "; State-only continuation does not imply recovered Lua table/call semantics."]
        resource_rows=[]
        for proto in d.parse_stream(raw):
            protos+=1
            total+=proto["instruction_value_count"]
            normalized=d.normalize_proto(proto)
            transform=d.decode_n_transform(normalized)
            old=d.boundary_walk(normalized,transform)
            legacy={r["pc"]:r for r in old["instructions"] if r.get("status")=="header_decoded"}
            constants={}
            for s in resources[hashid]["strings"]:
                if s["prototype"]!=proto["path"]:
                    continue
                constants[s["index_after_serialized_reversal"]+1]={
                    "decoded_sha256":s["decoded_sha256"],
                    "contract_key":s.get("text") if s.get("text") in safe else None,
                    "serialized_string_index":s["string_index"],"stream_byte_offset":s["offset"]}
            rs,fs,cs,ms,bs,js,capacity=walk(normalized,transform,enabled,legacy,constants)
            context={**loc,"proto_path":proto["path"]}
            slots=set()
            text.append(f"\n.proto {proto['path']} slot_count={proto['instruction_value_count']} native_capacity={capacity}")
            for r in rs:
                r={**context,**r};allrows.append(r);resource_rows.append(r)
                if r["control_path_admitted"]:
                    slots.update(range(r["pc_index"],r["pc_index"]+r["slot_width"]))
                    hist[r["opcode_id"]]+=1
                text.append(json.dumps(r,ensure_ascii=True,allow_nan=False))
            decoded+=len(slots)
            for target,collection in [(frontiers,fs),(conflicts,cs),(merges,ms),(bounds,bs),(jumps,js)]:
                target.extend({**context,**r} for r in collection)
            for r in fs:
                text.append("; FRONTIER "+json.dumps(r,ensure_ascii=True))
        manifest.append({**loc,"name_hash":hashid,"stream_sha256":hashlib.sha256(raw).hexdigest(),
                         "source_path":str(path.relative_to(ROOT)),"listing":f"disasm/{hashid[2:]}.txt"})
        if not args.probe:
            emit(f"disasm/{hashid[2:]}.txt","\n".join(text)+"\n")
    if (len(manifest),protos,total)!=(56,1095,460102):
        raise ValueError("Corpus inventory mismatch")
    metrics={"resource_files":56,"prototypes":protos,"flat_typed_slots":total,
             "decoded_flat_slots":decoded,"decoded_flat_slot_fraction":decoded/total,
             "decoded_prototypes_complete":0,"proved_terminating_prototypes":0,
             "state_conflicts":len(conflicts),"state_consistent_revisits":len(merges),
             "jump_instructions":len(jumps),
             "jump_target_violations":sum(not j["in_slot_range"] for j in jumps),
             "jump_targets_boundary_unresolved":sum(not j["instruction_boundary_verified"] for j in jumps),
             "register_bound_violations":sum(not b["within_native_capacity"] for b in bounds),
             "declared_userdata38_exceedances":sum(not b["within_declared"] for b in bounds),
             "checked_local_operands":len(bounds),
             "whole_corpus_jump_target_violations":None,"whole_corpus_register_bound_violations":None,
             "admitted_opcode_histogram":dict(hist),"frontier_reasons":dict(Counter(f["reason"] for f in frontiers)),
             "frontier_opcode_histogram":dict(Counter(f.get("opcode") for f in frontiers)),
             "frontier_count":len(frontiers),"ISA_acceptance_gate_passed":False,
             "full_termination_verification":"NOT_PROVED",
             "coverage_scope":"Normal-return control paths only; never total semantics or all possible runtime outcomes."}
    if not args.probe:
        emit("evidence/normal_control_proofs.json",proof)
        emit("evidence/phase3b_disassembly.json",{"coordinate_system":"one-based typed-slot PC; decoded stream byte offset",
             "state_transition_source_sha256":sha(OUT/"evidence/mvmp_state_transition_28.json"),"rows":allrows})
        emit("evidence/phase3b_frontiers.json",frontiers)
        emit("evidence/phase3b_worklist_checks.json",{"state_conflicts":conflicts,"same_state_revisits":merges,
             "local_operand_bounds":bounds,"jump_targets":jumps,
             "native_capacity_equation":"max(32,(userdata38&0x7fffffff)+16) if nonzero else32; ASM d6ddab..d6de35"})
        emit("evidence/phase3b_resource_manifest.json",manifest)
        emit("evidence/phase3b_isa_metrics.json",metrics)
    print(json.dumps(metrics,indent=2))


if __name__=="__main__":
    main()
