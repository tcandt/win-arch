"""Bounded CFG PIC/stack analysis, instruction candidates and GOT declarations."""
import argparse
import bisect
from collections import Counter, deque
from dataclasses import dataclass
import json
import struct
import sys

sys.dont_write_bytecode = True
from monolith_audit_common import *
from elf_structural_common import fde_ranges, load, merge_ranges, engine
from map_text_to_data_refs import thunk_register
from resolve_elf_pic_bss import Arithmetic, Rejected
from capstone import CS_GRP_JUMP, CS_GRP_RET, CS_AC_WRITE, CS_AC_READ
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

GOT, MONO, END = 0xea78f0, 0xebe200, 0x11f9d21
DISP_LO, DISP_HI = MONO-GOT, END-GOT
OUTPUT = DEEP/"indirect_monolith_refs.json"


@dataclass(frozen=True)
class V:
    kind: str
    number: int
    proof: tuple = ()
    features: tuple = ()


def combine(kind, number, values, pc, feature=None):
    proof = set().union(*(v.proof for v in values if v is not None))
    proof.add(pc)
    if kind == "stack":
        proof=set()
    if len(proof) > 32:
        return None
    features = set().union(*(v.features for v in values if v is not None))
    if feature:
        features.add(feature)
    return V(kind, number & 0xffffffff, tuple(sorted(proof)), tuple(sorted(features)))


def join_value(a,b):
    if a is None or b is None or (a.kind,a.number) != (b.kind,b.number):
        return None
    proof = tuple(sorted(set(a.proof)|set(b.proof)))
    if len(proof)>32:
        return None
    return V(a.kind,a.number,proof,tuple(sorted(set(a.features)|set(b.features))))


def parent(ins,rid):
    try:
        return Arithmetic.register(ins.reg_name(rid))[0]
    except Rejected:
        return ins.reg_name(rid)


def merged_state(a,b):
    result = []
    for left,right in zip(a,b):
        merged = {}
        for k in left.keys() & right.keys():
            v = join_value(left[k],right[k])
            if v is not None:
                merged[k]=v
        result.append(merged)
    return tuple(result)


def value_of(ins,operand,regs,stack,elf,pc,reads=None):
    if operand.type == X86_OP_IMM:
        return V("literal",operand.imm & 0xffffffff)
    if operand.type == X86_OP_REG:
        if operand.size != 4:
            return None
        return regs.get(parent(ins,operand.reg))
    if operand.type != X86_OP_MEM or operand.mem.segment:
        return None
    addr = address_of(ins,operand,regs)
    if addr is None:
        return None
    if addr.kind == "stack":
        prior = stack.get((addr.number,operand.size))
        return combine(prior.kind,prior.number,[prior,addr],pc,"stack_restore") if prior else None
    if addr.kind != "image":
        return None
    if reads is not None:
        reads.append((addr.number,operand.size))
    if operand.size == 4 and addr.number in elf.relocations:
        try:
            resolved=elf.relocated_word(addr.number,0).number
            if resolved is not None:
                return combine("image",resolved,[addr],pc,"relocated_pointer")
        except (Rejected,ValueError):
            return None
    return None


def address_of(ins,o,regs):
    m=o.mem
    if m.segment:
        return None
    base=regs.get(parent(ins,m.base)) if m.base else V("literal",0)
    index=regs.get(parent(ins,m.index)) if m.index else V("literal",0)
    if base is None or index is None or index.kind != "literal":
        return None
    return combine(base.kind,base.number+index.number*m.scale+m.disp,[base,index],ins.address)


def transfer(elf,ins,state,thunks):
    regs,stack = (dict(x) for x in state)
    oldregs=dict(regs)
    op,o=ins.mnemonic,ins.operands
    assignments={}
    reads=[]
    def get(n):
        return value_of(ins,o[n],oldregs,stack,elf,ins.address,reads)
    def put(reg,value):
        if value is not None:
            assignments[reg]=value
    def arith(a,b,subtract=False):
        if a is None or b is None:
            return None
        if b.kind == "literal":
            return combine(a.kind,a.number+(-b.number if subtract else b.number),[a,b],ins.address)
        if not subtract and a.kind == "literal":
            return combine(b.kind,b.number+a.number,[a,b],ins.address)
        if subtract and a.kind == b.kind:
            return combine("literal",a.number-b.number,[a,b],ins.address)
        return None
    try:
        _,written=ins.regs_access()
    except Exception:
        written=[]
    for rid in written:
        regs.pop(parent(ins,rid),None)
    if op == "call":
        for r in ("eax","ecx","edx"):
            regs.pop(r,None)
        if o and o[0].type == X86_OP_IMM:
            target=o[0].imm & 0xffffffff
            following=ins.address+ins.size
            if target == following:
                sp=oldregs.get("esp")
                if sp and sp.kind == "stack":
                    sp=combine("stack",sp.number-4,[sp],ins.address)
                    stack[(sp.number,4)]=V("image",following,(ins.address,),("call_next",))
                    put("esp",sp)
            else:
                if target not in thunks:
                    thunks[target]=thunk_register(elf,target)
                r=thunks[target]
                if r:
                    put(r,V("image",following,(ins.address,target),("get_pc_thunk",)))
                    put("esp",oldregs.get("esp"))
                else:
                    # Unanalysed callees could write through escaped stack pointers.
                    stack.clear()
                    put("esp",oldregs.get("esp"))
        else:
            stack.clear()
            put("esp",oldregs.get("esp"))
    elif op == "push":
        sp=oldregs.get("esp")
        if sp and sp.kind == "stack":
            value=get(0)
            sp=combine("stack",sp.number-4,[sp],ins.address)
            stack[(sp.number,4)]=value
            put("esp",sp)
    elif op == "pop":
        sp=oldregs.get("esp")
        if sp and sp.kind == "stack":
            v=stack.pop((sp.number,4),None)
            if o[0].type == X86_OP_REG and v:
                put(parent(ins,o[0].reg),combine(v.kind,v.number,[v],ins.address,
                                               "stack_restore" if "stack_spill" in v.features else None))
            put("esp",combine("stack",sp.number+4,[sp],ins.address))
    elif op == "leave":
        bp=oldregs.get("ebp")
        if bp and bp.kind=="stack":
            put("esp",combine("stack",bp.number+4,[bp],ins.address))
            put("ebp",stack.pop((bp.number,4),None))
    elif op == "mov" and len(o)==2:
        value=get(1)
        if o[0].type == X86_OP_REG and o[0].size == 4:
            if value:
                put(parent(ins,o[0].reg),combine(value.kind,value.number,[value],ins.address,
                                                "register_copy" if o[1].type==X86_OP_REG else None))
        elif o[0].type == X86_OP_MEM:
            addr=address_of(ins,o[0],oldregs)
            if addr and addr.kind=="stack":
                for key in list(stack):
                    at,size=key
                    # Stack numbers are modular offsets, use signed arithmetic for overlap.
                    signed=lambda n:n if n<0x80000000 else n-0x100000000
                    if signed(addr.number)<signed(at)+size and signed(at)<signed(addr.number)+o[0].size:
                        del stack[key]
                if value:
                    stack[(addr.number,o[0].size)]=combine(value.kind,value.number,[value,addr],
                                                          ins.address,"stack_spill")
            elif addr is None:
                stack.clear()
    elif op=="lea" and len(o)==2 and o[0].type==X86_OP_REG and o[0].size==4:
        value=address_of(ins,o[1],oldregs)
        put(parent(ins,o[0].reg),value)
    elif op in ("add","sub") and len(o)==2 and o[0].type==X86_OP_REG and o[0].size==4:
        put(parent(ins,o[0].reg),arith(get(0),get(1),op=="sub"))
    elif op in ("xor","sub") and len(o)==2 and o[0].type==o[1].type==X86_OP_REG and o[0].reg==o[1].reg:
        put(parent(ins,o[0].reg),V("literal",0,(ins.address,)))
    else:
        for operand in o:
            if operand.type==X86_OP_MEM and operand.access & CS_AC_WRITE:
                addr=address_of(ins,operand,oldregs)
                if addr is None or addr.kind=="stack":
                    stack.clear()
    regs.update({r:v for r,v in assignments.items() if v})
    return regs,{k:v for k,v in stack.items() if v}


def analyse(elf,code,entry,thunks):
    instructions={i.address:i for i in code}
    states={entry:({"esp":V("stack",0)}, {})}
    queue=deque([entry])
    branch_edges=set()
    visits=0
    while queue:
        pc=queue.popleft()
        if pc not in instructions:
            continue
        ins=instructions[pc]
        result=transfer(elf,ins,states[pc],thunks)
        following=pc+ins.size
        if ins.group(CS_GRP_RET) or ins.mnemonic in ("hlt","ud2","int","sysenter"):
            successors=[]
        elif ins.group(CS_GRP_JUMP) or ins.mnemonic.startswith("loop"):
            successors=[]
            if ins.operands and ins.operands[0].type==X86_OP_IMM:
                successors.append(ins.operands[0].imm & 0xffffffff)
            if ins.mnemonic!="jmp":
                successors.append(following)
            for target in successors:
                if target in instructions:
                    branch_edges.add((pc,target))
        else:
            successors=[following]
        for target in successors:
            if target not in instructions:
                continue
            propagated=tuple(dict(part) for part in result)
            if (pc,target) in branch_edges:
                propagated=tuple({k:V(v.kind,v.number,v.proof,
                                     tuple(sorted(set(v.features)|{"cfg_edge"})))
                                  for k,v in part.items()} for part in propagated)
            merged=merged_state(states[target],propagated) if target in states else propagated
            if states.get(target)!=merged:
                states[target]=merged
                queue.append(target)
        visits+=1
        if visits>max(10000, len(code)*48):
            return states,dict(converged=False,visits=visits,branch_edges=len(branch_edges))
    return states,dict(converged=True,visits=visits,branch_edges=len(branch_edges))


def candidates_for(ins):
    result=[]
    for n,o in enumerate(ins.operands):
        if o.type==X86_OP_MEM and not o.mem.segment and DISP_LO<=o.mem.disp<DISP_HI:
            result.append((n,"memory_displacement",o.mem.disp))
        if (ins.mnemonic in ("add","sub","lea") and o.type==X86_OP_IMM
                and DISP_LO<=abs(o.imm)<DISP_HI):
            result.append((n,"arithmetic_immediate",o.imm))
    return result


def facts(elf,code,states,identity,source):
    refs,candidates,failures,spills,restores,overwrites=[],[],[],set(),set(),set()
    pic_established=False
    section=lambda va:elf.section(va)["name"]
    for ins in code:
        state=states.get(ins.address)
        regs,stack=state if state else ({},{})
        if any(v.kind=="image" and v.number==GOT for v in regs.values()):
            pic_established=True
        for n,kind,constant in candidates_for(ins):
            o=ins.operands[n]
            v=(regs.get(parent(ins,o.mem.base)) if kind=="memory_displacement" and o.mem.base
               else regs.get(parent(ins,ins.operands[0].reg))
               if kind=="arithmetic_immediate" and ins.operands[0].type==X86_OP_REG else None)
            row=dict(insn_va=hex(ins.address),scope=identity,source=source,mnemonic=ins.mnemonic,
                     operands=ins.op_str,constant=hex(constant),candidate_kind=kind)
            if v and v.kind=="image" and v.number==GOT and len(v.proof)<=32:
                target=GOT+constant if ins.mnemonic!="sub" else GOT-constant
                row.update(classification="verified_pic_spill_or_cfg_xref",
                           anchor_va=hex(GOT),target_va=hex(target&0xffffffff),
                           defining_instruction_slice=[hex(p) for p in v.proof],
                           slice_definitions=len(v.proof),features=list(v.features))
            elif v and v.kind=="image":
                row.update(classification="relative_to_other_anchor",anchor_va=hex(v.number),
                           defining_instruction_slice=[hex(p) for p in v.proof])
            else:
                row["classification"]="unverified_constant_candidate"
            candidates.append(row)
        for n,o in enumerate(ins.operands):
            if o.type!=X86_OP_MEM or o.mem.segment:
                continue
            addr=address_of(ins,o,regs)
            if addr and addr.kind=="image":
                target=addr.number
                try: owner=section(target)
                except Rejected: owner=None
                if owner==".got" and ins.mnemonic=="mov" and o.access&CS_AC_READ and o.size==4:
                    try:
                        elf.relocated_word(target,0)
                    except (Rejected,KeyError) as exc:
                        failures.append(dict(insn_va=hex(ins.address),cell_va=hex(target),
                                             reason=str(exc),scope=identity,source=source))
                if 0xea8d80<=target<END:
                    base=regs.get(parent(ins,o.mem.base)) if o.mem.base else None
                    if base and base.kind=="image":
                        refs.append(dict(insn_va=hex(ins.address),target_va=hex(target),
                            scope=identity,source=source,
                            kind="addr_take" if ins.mnemonic=="lea" else
                            "direct_write" if o.access&CS_AC_WRITE else "direct_read",
                            indexed_array_base=bool(o.mem.index),width=o.size,
                            features=list(base.features),defining_instruction_slice=[hex(p) for p in base.proof],
                            pic_basis_verified=base.number==GOT or any("get_pc" in f or f=="call_next"
                                                                     for f in base.features)))
            if ins.mnemonic=="mov" and len(ins.operands)==2:
                d,s=ins.operands
                if n==0 and addr and addr.kind=="stack" and s.type==X86_OP_REG:
                    v=regs.get(parent(ins,s.reg))
                    if v and v.kind=="image" and v.number==GOT:
                        spills.add(ins.address)
                if n==1 and d.type==X86_OP_REG:
                    v=value_of(ins,s,regs,stack,elf,ins.address)
                    if v and v.kind=="image" and v.number==GOT and "stack_restore" in v.features:
                        restores.add(ins.address)
        if state:
            out=transfer(elf,ins,state,{})
            for r,v in regs.items():
                if v.kind=="image" and v.number==GOT and out[0].get(r)!=v:
                    overwrites.add((ins.address,r))
    return dict(refs=refs,candidates=candidates,got_failures=failures,
                pic_spill_sites=[hex(x) for x in sorted(spills)],
                pic_restore_sites=[hex(x) for x in sorted(restores)],
                pic_overwrite_sites=[dict(insn_va=hex(a),register=r) for a,r in sorted(overwrites)],
                pic_established=pic_established)


def self_test():
    base=0x1000
    prefix=b"\x55\x89\xe5\xe8\0\0\0\0\x5b\x81\xc3"+struct.pack("<I",GOT-(base+8))
    raw=prefix+bytes.fromhex("895df031db8b55f08d82")+struct.pack("<I",0x16918)+bytes.fromhex(
        "31c081c018690100c3")
    class Fixture:
        relocations={}
        def section(self,va,size=1):
            if MONO<=va<END:return dict(name=".data")
            raise Rejected("outside fixture")
        def read(self,va,size):raise Rejected("outside fixture")
    code=list(engine().disasm(raw,base))
    states,convergence=analyse(Fixture(),code,base,{})
    found=facts(Fixture(),code,states,"fixture","synthetic")
    assert convergence["converged"]
    assert any(r.get("target_va")=="0xebe208" and
               r["classification"]=="verified_pic_spill_or_cfg_xref" for r in found["candidates"])
    assert found["candidates"][-1]["classification"]=="unverified_constant_candidate"
    assert found["pic_restore_sites"]
    # Conflicting branch values cannot become a verified join.
    assert join_value(V("image",GOT),V("image",GOT+4)) is None
    return dict(passed=True,cases=["exact_requested_spill_restore_ebe208",
                                   "unanchored_add_rejected","conflicting_cfg_join_rejected"])


def complement(lo,hi,ranges):
    result=[]; cursor=lo
    for a,b in merge_ranges(ranges):
        a,b=max(lo,a),min(hi,b)
        if cursor<a:result.append([cursor,a])
        cursor=max(cursor,b)
    if cursor<hi:result.append([cursor,hi])
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--self-test",action="store_true")
    args=p.parse_args();tests=self_test()
    if args.self_test:print(json.dumps(tests));return
    if OUTPUT.exists():raise FileExistsError(OUTPUT)
    gate_check()
    elf=ELF(TARGET.read_bytes()); fdes,info=fde_ranges(elf)
    old=load("text_to_data_xrefs.json"); fallback=load("fallback_xrefs_seeded.json")
    old_no_pic={f["start_va"] for f in old["functions"] if f["boundary_source"]=="eh_frame_FDE"
                and not f["pic_setup_count"]}
    all_refs,candidates,failures,rows=[],[],[],[]
    stats=Counter();thunks={}
    def process(lo,hi,identity,source):
        code=list(engine().disasm(elf.read(lo,hi-lo),lo))
        states,conv=analyse(elf,code,lo,thunks)
        f=facts(elf,code,states,identity,source)
        if not conv["converged"]:
            raise RuntimeError("CFG did not converge "+identity)
        all_refs.extend(f["refs"]);candidates.extend(f["candidates"]);failures.extend(f["got_failures"])
        stats.update(spill_sites=len(f["pic_spill_sites"]),restore_sites=len(f["pic_restore_sites"]),
                     overwrite_sites=len(f["pic_overwrite_sites"]),cfg_edges=conv["branch_edges"])
        return code,states,f,conv
    for n,r in enumerate(fdes):
        lo,hi=r["start"],r["end"]
        code,states,f,conv=process(lo,hi,hex(r["fde_va"]),"eh_frame_FDE")
        if hex(lo) in old_no_pic:
            calls=[i for i in code if i.mnemonic=="call"]
            label=("newly_recognized_pic" if f["pic_established"] else
                   "small_leaf_or_arithmetic" if len(code)<=16 and not calls else
                   "call_wrapper_candidate" if calls and len(code)<=32 else
                   "unresolved_or_non_pic_function")
            rows.append(dict(start_va=hex(lo),end_va=hex(hi),instructions=len(code),
                             reachable_instructions=len(states),classification=label,
                             pic_spill_sites=f["pic_spill_sites"],pic_restore_sites=f["pic_restore_sites"]))
        if n and n%1000==0:print(json.dumps(dict(stage="FDE",completed=n,total=len(fdes))),flush=True)
    text=elf.by_name[".text"];lo,hi=text["addr"],text["addr"]+text["size"]
    for n,r in enumerate(fallback["decoded_islands"]):
        process(int(r["start_va"],16),int(r["end_va"],16),r["start_va"],"seeded_fallback")
        if n and n%10000==0:print(json.dumps(dict(stage="fallback_islands",completed=n)),flush=True)
    # Include older decoded prefixes and every remaining byte-start as candidates.
    new_intervals=[[int(r["start_va"],16),int(r["end_va"],16)] for r in fallback["decoded_islands"]]
    old_intervals=[[int(r["start_va"],16),int(r["start_va"],16)+r["decoded_bytes"]]
                   for r in old["functions"] if r["boundary_source"]=="linear_fallback"]
    fde_intervals=[[r["start"],r["end"]] for r in fdes]
    residual=complement(lo,hi,fde_intervals+new_intervals+old_intervals)
    assert sum(b-a for a,b in residual)==25816
    for a,b in old_intervals:
        if b>a:
            for ins in engine().disasm(elf.read(a,b-a),a):
                for _,kind,value in candidates_for(ins):
                    candidates.append(dict(insn_va=hex(ins.address),source="old_fallback_decode",
                        candidate_kind=kind,constant=hex(value),mnemonic=ins.mnemonic,
                        operands=ins.op_str,classification="unverified_constant_candidate"))
    residual_rows=[]
    for a,b in residual:
        raw=elf.read(a,b-a);counts=Counter(raw)
        if all(x in (0,0x90,0xcc) for x in raw):
            label="uniform_padding_byte_candidate"
        else:
            label="mixed_or_undecodable_bytes_unclassified"
        valid=0
        for at in range(a,b):
            # Unaligned potential instruction starts never become verified xrefs.
            ins=next(engine().disasm(elf.read(at,min(15,hi-at)),at,count=1),None)
            if not ins:continue
            valid+=1
            for _,kind,value in candidates_for(ins):
                candidates.append(dict(insn_va=hex(at),source="residual_every_byte_start",
                    candidate_kind=kind,constant=hex(value),mnemonic=ins.mnemonic,
                    operands=ins.op_str,classification="unverified_constant_candidate"))
        residual_rows.append(dict(start_va=hex(a),end_va=hex(b),bytes=b-a,
                                  classification=label,decodable_byte_starts=valid,
                                  padding_byte_count=sum(counts[x] for x in (0,0x90,0xcc))))
    syms=symbols(elf);sym_by={(s["table_index"],s["index"]):s for s in syms}
    got=elf.by_name[".got"];gotrows=[]
    for va,rel in sorted(elf.relocations.items()):
        if not got["addr"]<=va<got["addr"]+got["size"]:continue
        sym=sym_by.get((rel["symtab"],rel["symbol"]))
        value=None;reason=None
        try:value=elf.relocated_word(va,0).number
        except Rejected as exc:reason=str(exc)
        gotrows.append(dict(cell_va=hex(va),relocation_type=rel["type"],
            relocation_name={1:"R_386_32",6:"R_386_GLOB_DAT",8:"R_386_RELATIVE"}.get(rel["type"],str(rel["type"])),
            symbol_name=sym["name"] if sym and rel["symbol"] else None,
            symbol_defined=bool(sym and sym["shndx"]),symbol_value=hex(sym["value"]) if sym else None,
            static_resolved_target=hex(value) if value is not None else None,unresolved_reason=reason,
            resolved_target_in_monolith=value is not None and MONO<=value<END,
            declared_symbol_at_boundary=bool(sym and sym["value"] in (MONO,END,END+31)),
            raw_addend=hex(int.from_bytes(elf.read(va,4),"little"))))
    refs={(r["insn_va"],r["target_va"],r["kind"]):r for r in all_refs if r["pic_basis_verified"]}
    prior={(r["insn_va"],r["target_va"],r["kind"]) for r in old["xrefs"]+fallback["new_xrefs"]}
    newrefs=[r for k,r in refs.items() if k not in prior]
    verified_candidates={(r["insn_va"],r["candidate_kind"],r["constant"]):r for r in candidates
                         if r["classification"]!="unverified_constant_candidate"}
    unverified={}
    for r in candidates:
        key=(r["insn_va"],r["candidate_kind"],r["constant"])
        if key not in verified_candidates:unverified[key]=r
    result=dict(sha256=EXPECTED,self_tests=tests,
      analysis_model=dict(all_fdes=len(fdes),fde_inventory=info,join="intersection of equal anchors; union of bounded defining evidence",
        backward_slice_max_defining_instructions=32,stack="relative ESP/EBP; overlapping writes invalidate; unknown stores and non-thunk calls clear",
        cfg_propagation=True,unsupported_writes_kill_registers=True),
      spill_cfg=dict(stats,old_spill_event_count=8162,old_overwrite_event_count=4529,
                     counting_qualification="Old events and current distinct scoped sites are different denominators."),
      new_verified_data_xrefs=newrefs,
      monolith_refs=[r for r in newrefs if MONO<=int(r["target_va"],16)<END],
      gotoff_candidates=dict(verified_or_other_anchor=list(verified_candidates.values()),
        classification_counts=dict(Counter([r["classification"] for r in verified_candidates.values()]+
                                           ["unverified_constant_candidate"]*len(unverified))),
        unverified_samples=list(unverified.values())[:100],unverified_count=len(unverified),
        coverage="All FDE instructions, new fallback islands, old fallback prefixes, every byte start of residual."),
      got_bindings=dict(old_802_meaning="unresolved_got_binding event count, not 802 distinct GOT cells",
          all_cells=gotrows,relocation_type_counts=dict(Counter(r["relocation_name"] for r in gotrows)),
          unresolved_cells=[r for r in gotrows if r["unresolved_reason"]],
          observed_unresolved_sites=failures,
          cells_resolving_into_monolith=[r for r in gotrows if r["resolved_target_in_monolith"]],
          declared_boundary_symbols=[r for r in gotrows if r["declared_symbol_at_boundary"]]),
      prior_847_fdes=dict(count=len(rows),classification_counts=dict(Counter(r["classification"] for r in rows)),rows=rows),
      residual_fallback=dict(bytes=sum(b-a for a,b in residual),ranges=residual_rows,
          classification_bytes=dict(Counter({k:sum(r["bytes"] for r in residual_rows if r["classification"]==k)
                                              for k in {r["classification"] for r in residual_rows}}))),
      limitations=["Constants and raw byte-start candidates are never counted as xrefs without anchor proof.",
          "FDE declarations and syntactic fallback islands are not global reachability proof.",
          "Unknown stores, unsupported effects, differing merges, or >32 defining nodes lose precision.",
          "Padding-byte candidates do not prove absence of embedded tables or valid alternate code."])
    assert len(rows)==847 and len(fdes)==5216
    publish_new(OUTPUT.name,result,__file__,[DEEP/"text_to_data_xrefs.json",DEEP/"fallback_xrefs_seeded.json",
                                           ROOT/"scripts/map_text_to_data_refs.py"])
    print(json.dumps(dict(fdes=len(fdes),new_verified_xrefs=len(newrefs),monolith_refs=len(result["monolith_refs"]),
                          gotoff_counts=result["gotoff_candidates"]["classification_counts"],
                          got_cells=len(gotrows),got_unresolved=len(result["got_bindings"]["unresolved_cells"]))))


if __name__=="__main__":
    main()
