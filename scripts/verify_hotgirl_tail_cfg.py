"""Offline CFG provenance for candidate tail references and remaining init slots.

This never loads/executes the ELF. Only direct local CFG edges within validated
FDE ranges are followed. Constant facts use a flat meet; merges which disagree,
mutable memory, unsupported instructions and external returns become unknown.
"""
from __future__ import annotations
import bisect
import collections
import hashlib
import json
import struct
import sys
from dataclasses import dataclass

sys.dont_write_bytecode = True
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from resolve_hotgirl_pic import ELF, BASE, MASK, save

GOT=0xea78f0
TAIL_LO,TAIL_HI=0xeb9e01,0x11f9d21
STACK=0x70010000
REGS=("eax","ebx","ecx","edx","esi","edi","ebp","esp")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass(frozen=True)
class V:
    value: int | None
    origins: frozenset[str] = frozenset()


UNK=V(None,frozenset({"unknown"}))


def cv(n,*origins):
    return V(n&MASK,frozenset(origins or ("immediate",)))


def mergev(a,b):
    return V(a.value if a.value==b.value else None,a.origins|b.origins)


def parts(name):
    if name in REGS:return name,0,32
    if name in ("ax","bx","cx","dx","si","di","bp","sp"):return "e"+name,0,16
    if name in ("al","ah","bl","bh","cl","ch","dl","dh"):
        return "e"+name[0]+"x",8 if name[1]=="h" else 0,8
    return None


def getreg(state,name):
    p=parts(name)
    if p is None:return UNK
    parent,shift,bits=p
    x=state[0].get(parent,UNK)
    return V(None if x.value is None else x.value>>shift & ((1<<bits)-1),x.origins)


def setreg(state,name,v):
    p=parts(name)
    if p is None:return
    parent,shift,bits=p
    if bits==32:state[0][parent]=v;return
    old=state[0].get(parent,UNK)
    if old.value is not None and v.value is not None:
        mask=((1<<bits)-1)<<shift
        state[0][parent]=V((old.value&~mask)|((v.value<<shift)&mask),old.origins|v.origins)
    else:state[0][parent]=V(None,old.origins|v.origins)


def clone(state):
    return [dict(state[0]),dict(state[1])]


def join(a,b):
    regs={k:mergev(a[0].get(k,UNK),b[0].get(k,UNK)) for k in REGS}
    mem={k:mergev(a[1][k],b[1][k]) for k in a[1].keys()&b[1].keys()}
    return [regs,mem]


def ranges(im):
    h=im.ss[".eh_frame_hdr"];data=im.blob(h)
    count=struct.unpack_from("<I",data,8)[0]
    out={}
    for k in range(count):
        start,fde=[h["addr"]+x for x in struct.unpack_from("<ii",data,12+k*8)]
        length,cie_delta,relative,size=struct.unpack("<IIiI",im.read_file(fde,16))
        cie=fde+4-cie_delta
        cie_length,cie_id=struct.unpack("<II",im.read_file(cie,8))
        cie_data=im.read_file(cie,cie_length+4)
        if cie_id!=0 or cie_data[8]!=1:
            raise ValueError(f"unvalidated CIE pointer profile {cie:#x}")
        z=cie_data.index(b"\0",9)
        augmentation=cie_data[9:z].decode("ascii")
        p=z+1
        def leb():
            nonlocal p
            result=0;shift=0
            while True:
                b=cie_data[p];p+=1;result|=(b&127)<<shift;shift+=7
                if not b&128:return result
        leb();leb();leb()  # code alignment, signed data alignment framing, return reg
        if not augmentation.startswith("z"):
            raise ValueError(f"unsupported CIE augmentation {augmentation}")
        aug_size=leb();aug_end=p+aug_size;fde_encoding=None
        for letter in augmentation[1:]:
            if letter=="P":
                encoding=cie_data[p];p+=1
                if encoding&15 not in (3,11):raise ValueError("unsupported personality width")
                p+=4
            elif letter=="L":p+=1
            elif letter=="R":fde_encoding=cie_data[p];p+=1
            else:raise ValueError(f"unsupported CIE augmentation {letter}")
        if p!=aug_end or fde_encoding!=0x1b:
            raise ValueError(f"unsupported FDE pointer encoding {fde_encoding}")
        if fde+8+relative!=start or not size:
            raise ValueError("FDE start/extent mismatch")
        out[start]={"start":start,"end":start+size,"fde":fde,"cie":cie,
                    "cie_augmentation":augmentation}
    return out


def cfg(im,r):
    code,edges,issues={}, {},[]
    todo=[r["start"]]
    while todo:
        a=todo.pop()
        if a in code:continue
        if not r["start"]<=a<r["end"]:
            issues.append({"edge_target":hex(a),"reason":"outside_FDE"});continue
        try:i=im.insn(a)
        except ValueError as exc:
            issues.append({"address":hex(a),"reason":str(exc)});continue
        if a+i.size>r["end"]:
            issues.append({"address":hex(a),"reason":"instruction crosses FDE"});continue
        code[a]=i
        name=i.mnemonic;nxt=a+i.size
        if name.startswith("ret") or name in ("ud2","int3","hlt"):
            nxts=[]
        elif name=="jmp":
            nxts=[i.operands[0].imm] if i.operands[0].type==X86_OP_IMM else []
            if not nxts:issues.append({"address":hex(a),"reason":"indirect jump unresolved"})
        elif name.startswith("j") or name.startswith("loop"):
            nxts=[nxt]
            if i.operands and i.operands[0].type==X86_OP_IMM:nxts.append(i.operands[0].imm)
            else:issues.append({"address":hex(a),"reason":"branch target unresolved"})
        else:nxts=[nxt]
        edges[a]=[x for x in nxts if r["start"]<=x<r["end"]]
        for x in nxts:
            if not r["start"]<=x<r["end"]:
                issues.append({"address":hex(a),"edge_target":hex(x),"reason":"outgoing edge outside FDE"})
        todo.extend(edges[a])
    # Explicit overlap detection prevents alternate decode paths becoming facts.
    ownership={}
    for a,i in code.items():
        for p in range(a,a+i.size):
            if p in ownership and ownership[p]!=a:
                issues.append({"address":hex(a),"reason":"overlapping instruction decode"})
            ownership[p]=a
    return code,edges,issues


def ea(i,o,state):
    m=o.mem
    vals=[getreg(state,i.reg_name(m.base)) if m.base else cv(0),
          getreg(state,i.reg_name(m.index)) if m.index else cv(0)]
    origins=vals[0].origins|vals[1].origins
    if m.segment:return V(None,origins|{"segment"})
    if any(x.value is None for x in vals):return V(None,origins)
    return V((vals[0].value+vals[1].value*m.scale+m.disp)&MASK,origins)


def read(im,i,o,state):
    if o.type==X86_OP_IMM:return cv(o.imm)
    if o.type==X86_OP_REG:return getreg(state,i.reg_name(o.reg))
    if o.type==X86_OP_MEM:
        a=ea(i,o,state)
        if a.value is None:return V(None,a.origins|{"memory_value"})
        if STACK-0x10000<=a.value<STACK+0x100:
            return state[1].get((a.value,o.size),V(None,frozenset({"stack_input"})))
        s=im.section(a.value)
        if s and s["name"] in (".got",".got.plt",".rodata",".data.rel.ro"):
            try:return V(im.read(a.value,o.size,{}),frozenset({"relocation_or_readonly"}))
            except ValueError:pass
        return V(None,frozenset({"mutable_or_external_memory"}))
    return UNK


def store(i,o,v,state):
    if o.type==X86_OP_REG:setreg(state,i.reg_name(o.reg),v)
    elif o.type==X86_OP_MEM:
        a=ea(i,o,state)
        if a.value is None:
            # A computed alias may overlap a stack spill.
            state[1].clear()
        elif STACK-0x10000<=a.value<STACK+0x100:
            for k in list(state[1]):
                if max(k[0],a.value)<min(k[0]+k[1],a.value+o.size):state[1].pop(k)
            state[1][(a.value,o.size)]=v


def step(im,i,state):
    state=clone(state);name=i.mnemonic;ops=i.operands
    get=lambda n:read(im,i,ops[n],state)
    put=lambda v:store(i,ops[0],v,state)
    if name=="call":
        if ops[0].type==X86_OP_IMM and ops[0].imm==i.address+i.size:
            sp=getreg(state,"esp")
            sp=V(None if sp.value is None else (sp.value-4)&MASK,sp.origins)
            setreg(state,"esp",sp)
            if sp.value is not None:state[1][(sp.value,4)]=cv(i.address+i.size,f"pc:{i.address:#x}")
        elif ops[0].type==X86_OP_IMM and im.thunk(ops[0].imm):
            setreg(state,im.thunk(ops[0].imm),cv(i.address+i.size,f"pc_thunk:{i.address:#x}"))
        else:
            for r in ("eax","ecx","edx"):setreg(state,r,V(None,frozenset({"external_return"})))
            state[1].clear()
    elif name=="push":
        value=get(0);sp=getreg(state,"esp")
        sp=V(None if sp.value is None else (sp.value-4)&MASK,sp.origins)
        setreg(state,"esp",sp)
        if sp.value is not None:state[1][(sp.value,4)]=value
    elif name=="pop":
        sp=getreg(state,"esp")
        v=state[1].get((sp.value,4),UNK) if sp.value is not None else UNK
        put(v)
        setreg(state,"esp",V(None if sp.value is None else (sp.value+4)&MASK,sp.origins))
    elif name=="leave":
        sp=getreg(state,"ebp");setreg(state,"esp",sp)
        setreg(state,"ebp",state[1].get((sp.value,4),UNK) if sp.value is not None else UNK)
        setreg(state,"esp",V(None if sp.value is None else (sp.value+4)&MASK,sp.origins))
    elif name in ("mov","movzx","movsx"):
        v=get(1)
        if name=="movsx" and v.value is not None and v.value&(1<<(ops[1].size*8-1)):
            v=V((v.value-(1<<(ops[1].size*8)))&MASK,v.origins)
        put(v)
    elif name=="lea":put(ea(i,ops[1],state))
    elif name in ("add","sub","xor","or","and","imul","shl","shr","sar","inc","dec","not","neg"):
        a=get(0);b=get(1) if len(ops)>1 else cv(1)
        if name=="imul" and len(ops)==3:a,b=get(1),get(2)
        origins=a.origins|b.origins
        if name=="xor" and len(ops)==2 and ops[0].type==ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg:
            put(cv(0));return state
        if a.value is None or b.value is None:
            put(V(None,origins));return state
        x,y=a.value,b.value
        bits=ops[0].size*8;mask=(1<<bits)-1
        if name=="add":v=x+y
        elif name=="sub":v=x-y
        elif name=="xor":v=x^y
        elif name=="or":v=x|y
        elif name=="and":v=x&y
        elif name=="imul":v=x*y
        elif name=="inc":v=x+1
        elif name=="dec":v=x-1
        elif name=="not":v=~x
        elif name=="neg":v=-x
        elif name=="shl":v=x<<(y&31)
        elif name=="shr":v=x>>(y&31)
        else:v=(x-(1<<bits) if x&(1<<(bits-1)) else x)>>(y&31)
        put(V(v&mask,origins))
    elif name.startswith("cmov"):
        put(mergev(get(0),get(1)))
    elif name.startswith("set"):
        put(UNK)
    elif name in ("cmp","test","nop","ret","retf","int3","ud2","hlt") or name.startswith("j") or name.startswith("loop"):
        pass
    else:
        # Unsupported effects discard written-register facts, never assume NOP.
        try:
            _,writes=i.regs_access()
            for r in writes:
                if i.reg_name(r) not in ("eflags","eip"):setreg(state,i.reg_name(r),UNK)
        except Exception:
            for r in REGS:state[0][r]=UNK
        if any(o.type==X86_OP_MEM and o.access&2 for o in ops):
            state[1].clear()
    return state


def analyze(im,r,plt=None):
    code,edges,issues=cfg(im,r)
    incoming={r["start"]:[{x:V(None,frozenset({"function_input"})) for x in REGS},{}]}
    incoming[r["start"]][0]["esp"]=cv(STACK,"abstract_stack")
    todo=collections.deque([r["start"]]);updates=0
    while todo:
        a=todo.popleft();updates+=1
        if updates>200000:
            issues.append({"reason":"dataflow fixed point budget exceeded"});break
        state=step(im,code[a],incoming[a])
        for nxt in edges[a]:
            old=incoming.get(nxt);new=state if old is None else join(old,state)
            if old!=new:
                incoming[nxt]=clone(new);todo.append(nxt)
    refs,calls=[],[]
    for a,i in sorted(code.items()):
        state=incoming.get(a)
        if state is None:continue
        for o in i.operands:
            if o.type==X86_OP_MEM:
                val=ea(i,o,state)
                if val.value is not None and TAIL_LO<=val.value<TAIL_HI:
                    refs.append({"instruction":hex(a),"mnemonic":i.mnemonic,"operands":i.op_str,
                                 "target":hex(val.value),"operation":"address_only_LEA" if i.mnemonic=="lea" else "memory_operand",
                                 "origins":sorted(val.origins)})
        if i.mnemonic=="call":
            direct=i.operands[0].imm if i.operands[0].type==X86_OP_IMM else None
            calls.append({"instruction":hex(a),"target":hex(direct) if direct is not None else None,
                          "import_symbol":(plt or {}).get(direct),
                          "kind":"call_next" if direct==a+i.size else "PC_thunk" if direct and im.thunk(direct) else "direct" if direct else "indirect"})
    return {"range":{k:hex(v) if isinstance(v,int) else v for k,v in r.items()},"code":code,"edges":edges,"incoming":incoming,
            "issues":issues,"updates":updates,"tail_refs":refs,"calls":calls}


def import_map(im,symbol_names):
    slots={slot:symbol_names[info>>8]
           for slot,info in struct.iter_unpack("<II",im.blob(".rel.plt"))}
    mapping={}
    section=im.ss[".plt"]
    for i in im.decoder.disasm(im.blob(section),section["addr"]):
        if i.mnemonic!="jmp" or not i.operands or i.operands[0].type!=X86_OP_MEM:continue
        m=i.operands[0].mem
        if i.reg_name(m.base)!="ebx" or m.index:continue
        symbol=slots.get((GOT+m.disp)&MASK)
        if symbol:mapping[i.address]=symbol
    return mapping


def bounded_linear_inventory(im,entry,plt,max_bytes=0x10000):
    """Describe a missing-FDE initializer without inventing its function range."""
    rows=[];calls=[];branches=[];a=entry;stop="byte_budget"
    while a-entry<max_bytes:
        try:i=im.insn(a)
        except ValueError as exc:stop=str(exc);break
        rows.append(i)
        if i.mnemonic=="call":
            dest=i.operands[0].imm if i.operands[0].type==X86_OP_IMM else None
            calls.append({"instruction":hex(a),"target":hex(dest) if dest is not None else None,
                          "import_symbol":plt.get(dest)})
        if i.mnemonic.startswith("j") or i.mnemonic.startswith("loop"):
            branches.append({"instruction":hex(a),"mnemonic":i.mnemonic,"operands":i.op_str})
        a+=i.size
        if i.mnemonic.startswith("ret"):
            stop="first_linear_RET";break
    return {"authority":"bounded_linear_inventory_only_not_validated_FDE_or_CFG",
            "start":hex(entry),"end_exclusive":hex(a),"instruction_count":len(rows),
            "byte_count":a-entry,"stop_reason":stop,"calls":calls,"branches":branches,
            "tail_reference_conclusion":"unknown; no FDE-backed CFG/dataflow proof"}


def main():
    im=ELF(BASE/"elf_copies/libhotgirl-x86.so")
    dynstr=im.blob(".dynstr")
    symbols=list(struct.iter_unpack("<IIIBBH",im.blob(".dynsym")))
    symbol_names=[]
    for sy in symbols:
        st=sy[0];end=dynstr.find(b"\0",st)
        symbol_names.append(dynstr[st:end].decode("utf8","replace"))
    plt=import_map(im,symbol_names)
    fmap=ranges(im);starts=sorted(fmap)
    def owner(a):
        idx=bisect.bisect_right(starts,a)-1
        if idx>=0 and a<fmap[starts[idx]]["end"]:return starts[idx]
        return None
    prior_path=BASE/"deep_static/hotgirl_data_map.json"
    prior=json.loads(prior_path.read_text(encoding="utf8"))
    candidates=[x for x in prior["broad_displacement_candidates"]["rows"] if x["above_0xebe208"]]
    overlay_path=BASE/"deep_static/hotgirl_bss_overlay.json"
    overlay=json.loads(overlay_path.read_text(encoding="utf8"))
    pending=[r for r in overlay["initializer_rows"] if r["status"]!="recovered" and r.get("reason")!="no admitted constant stores"]
    subjects={owner(int(r["instruction_elf_va"],0)) for r in candidates}
    subjects|={owner(int(r["entry"],0)) for r in pending}
    subjects.discard(None)
    analyses={a:analyze(im,fmap[a],plt) for a in subjects}
    candidate_rows=[]
    for row in candidates:
        a=int(row["instruction_elf_va"],0);o=owner(a)
        item=dict(row);item["validated_FDE_owner"]=None if o is None else hex(o)
        if o is None:
            item.update(status="rejected_inventory_ownership",reason="linear match outside every validated FDE range; no function/PIC provenance established")
        else:
            an=analyses[o];state=an["incoming"].get(a);i=an["code"].get(a)
            if state is None or i is None:
                item.update(status="unresolved_CFG_coverage",reason="not on resolved direct CFG paths; indirect edges may remain")
            else:
                facts=[]
                for operand in i.operands:
                    if operand.type!=X86_OP_MEM:continue
                    m=operand.mem;base=getreg(state,i.reg_name(m.base)) if m.base else cv(0)
                    index=getreg(state,i.reg_name(m.index)) if m.index else cv(0)
                    val=ea(i,operand,state)
                    facts.append({"base_register":i.reg_name(m.base) if m.base else None,
                                  "base_value":None if base.value is None else hex(base.value),
                                  "base_origins":sorted(base.origins),
                                  "index_value":None if index.value is None else hex(index.value),
                                  "actual_effective_address":None if val.value is None else hex(val.value),
                                  "operation":"address_only_LEA" if i.mnemonic=="lea" else "memory_operand"})
                confirmed=any(f["actual_effective_address"] and TAIL_LO<=int(f["actual_effective_address"],0)<TAIL_HI for f in facts)
                item.update(status="confirmed_tail_effective_address" if confirmed else "rejected_GOT_assumption",
                            reason="effective address recovered from CFG facts" if confirmed else "operand base/index does not have a known GOT-valued fact; hypothetical GOT+disp is not a proven data reference",
                            operand_provenance=facts)
        candidate_rows.append(item)
    # All relocation rows are enumerated independently of candidate xrefs.
    relocs=[];all_count=0;hist=collections.Counter();to_tail=[]
    relocation_values={int(r["va"],0):r["resolved_bias_zero"] for r in im.relocations}
    for sec in im.sections:
        if sec["name"] not in (".rel.dyn",".rel.plt"):continue
        for at,info in struct.iter_unpack("<II",im.blob(sec)):
            all_count+=1;typ,idx=info&255,info>>8;hist[(sec["name"],typ)]+=1
            raw=int.from_bytes(im.read_file(at,4),"little")
            resolved=relocation_values[at]
            value=None if resolved is None else int(resolved,0)
            relevant=at>=0xeb8000 or raw>=0xeb8000 or value is not None and value>=0xeb8000
            if relevant:
                record={"table":sec["name"],"slot":hex(at),"type":typ,"symbol_index":idx,
                        "symbol_name":symbol_names[idx] if idx<len(symbol_names) else None,
                        "stored_addend":hex(raw),"resolved_bias_zero":resolved,
                        "slot_in_tail":TAIL_LO<=at<TAIL_HI,
                        "resolved_target_in_tail":value is not None and TAIL_LO<=value<TAIL_HI,
                        "stored_addend_in_tail":TAIL_LO<=raw<TAIL_HI}
                relocs.append(record)
                if record["resolved_target_in_tail"]:to_tail.append(record)
    init_rows=[]
    for r in pending:
        entry=int(r["entry"],0);a=owner(entry)
        item=dict(r);item["fde_owner"]=None if a is None else hex(a)
        if a is not None:
            an=analyses[a]
            item.update(range=an["range"],direct_CFG_instructions=len(an["code"]),
                        direct_calls=an["calls"],tail_effective_addresses=an["tail_refs"],CFG_issues=an["issues"])
        else:
            item["fallback_inventory"]=bounded_linear_inventory(im,entry,plt)
        init_rows.append(item)
    summaries=[]
    for a,an in sorted(analyses.items()):
        summaries.append({"entry":hex(a),"range":an["range"],"direct_CFG_instructions":len(an["code"]),
                          "fixed_point_updates":an["updates"],"issues":an["issues"],
                          "tail_effective_addresses":an["tail_refs"]})
    anchor_slots={0xea68b0,0xea68b4,0xea68b8,0xea68bc,0xea68c0,0xea68cc}
    anchors=[]
    for row in im.relocations:
        if int(row["va"],0) not in anchor_slots:continue
        item=dict(row);symbol=symbols[row["symbol_index"]]
        item.update(symbol_name=symbol_names[row["symbol_index"]],
                    symbol_binding=symbol[3]>>4,symbol_section_index=symbol[5])
        anchors.append(item)
    output={"artifact_sha256":im.sha,"data_map_sha256":sha(prior_path),"overlay_sha256":sha(overlay_path),
            "address_convention":"ELF VA at load bias zero; GOT=0xea78f0",
            "FDE_count":len(fmap),"tail_range":[hex(TAIL_LO),hex(TAIL_HI)],
            "CIE_augmentation_counts":dict(collections.Counter(r["cie_augmentation"] for r in fmap.values())),
            "PLT_imports_validated":len(plt),
            "candidate_count":len(candidate_rows),"candidate_status_counts":dict(collections.Counter(r["status"] for r in candidate_rows)),
            "candidates":candidate_rows,"analyzed_functions":summaries,
            "remaining_initializer_count":len(init_rows),"remaining_initializers":init_rows,
            "resource_boundary_relocation_observations":{
                "slots":anchors,"local_start":"0xebe208","local_end_exclusive":"0x11f9d21",
                "local_length":0x11f9d21-0xebe208,
                "qualification":"These boundary pointers cover the large tail indirectly; see resource-manager C at ELF 0x6d8185 for consumer semantics. Zero direct candidate xrefs beyond the start does not establish absent use."},
            "relocations":{"all_rows_enumerated":all_count,
                           "table_type_counts":[{"table":k[0],"type":k[1],"count":v} for k,v in sorted(hist.items())],
                           "rows_relevant_to_ge_0xeb8000":relocs,
                           "resolved_targets_in_tail":to_tail,
                           "unresolved_R_386_32_tail_symbols":dict(collections.Counter(
                               r["symbol_name"] for r in relocs
                               if r["slot_in_tail"] and r["type"]==1 and r["resolved_bias_zero"] is None)),
                           "qualification":"relocation slot/addend geometry, not proof of a read or runtime dereference"},
            "limitations":["FDE ranges are validated; code without unwind metadata is not assigned an invented owner.",
                           "Direct CFG branches are explored to a dataflow fixed point without choosing a runtime path.",
                           "Indirect jumps and calls remain explicit unknowns; complete function code discovery is not claimed.",
                           "Mutable memory loads and conflicting merged values become unknown, rather than using bias-zero initializer values as runtime invariants.",
                           "Rejected GOT assumption means the earlier hypothetical sum lacks provenance, not a proof that the numeric value can never coincide with tail.",
                           "No payload execution, loading, import call, syscall or wa_emulate_slice invocation."],
            "payload_execution":False}
    path=BASE/"deep_static/hotgirl_tail_cfg_provenance.json";save(path,output)
    print(json.dumps({"output":str(path),"candidate_status_counts":output["candidate_status_counts"],
                      "initializers":len(init_rows),"all_relocations":all_count,
                      "relevant_relocations":len(relocs),"resolved_tail_targets":len(to_tail),
                      "functions":len(analyses)},indent=2))


if __name__=="__main__":
    main()
