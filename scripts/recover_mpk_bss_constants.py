"""Read-only PE/Capstone recovery of call-free arithmetic BSS initializers.

No loader, target process, Ghidra, API call, or native target execution is used.
Only straight-line, fully recognized arithmetic blocks ending at RET qualify.
"""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
import pefile

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT/"targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65/AutoKHT.exe"
OUT = ROOT/"workspace/AutoKHT-analysis"
BSS_LO, BSS_HI = 0x014E3E00, 0x01510094
ALLOWED = {"push","pop","mov","movzx","movsx","lea","xor","or","and","not","neg",
           "add","sub","inc","dec","imul","mul","shr","shl","sar","shld","shrd","rol","ror","nop","ret"}


def dump(path, value):
    path.write_text(json.dumps(value, ensure_ascii=True, indent=2),encoding="utf-8")


def md_engine():
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
    md.detail = True
    return md


def decode_initializer(md, data, offset, base):
    code = []
    for instruction in md.disasm(data[offset:offset+0x2000],base+offset):
        if instruction.mnemonic not in ALLOWED:
            return None
        code.append(instruction)
        if instruction.mnemonic == "ret":
            break
    if not code or code[-1].mnemonic != "ret":
        return None
    writes = []
    for instruction in code:
        for operand in instruction.operands:
            if operand.type != X86_OP_MEM:
                continue
            m = operand.mem
            if m.segment:
                return None
            if not m.base and not m.index:
                va = m.disp & 0xFFFFFFFF
                # LEA takes an address, not a memory read.
                if instruction.mnemonic == "lea":
                    continue
                if not BSS_LO <= va < BSS_HI or operand.access & capstone.CS_AC_READ:
                    return None
                if operand.access & capstone.CS_AC_WRITE:
                    writes.append((va,operand.size))
            elif instruction.reg_name(m.base) not in ("esp","ebp") or m.index:
                return None
    return code if writes else None


class Arithmetic:
    """Fixed-width Python integer interpretation, with no memory defaults."""
    def __init__(self):
        self.regs = {r:0 for r in ("eax","ebx","ecx","edx","esi","edi","esp","ebp")}
        self.regs["esp"] = 0x70010000
        self.memory = {}
        self.writes = []

    def reg(self,name):
        if name.startswith("e"):
            return name,0,32
        if name in ("ax","bx","cx","dx","si","di","sp","bp"):
            return "e"+name,0,16
        if name in ("al","ah","bl","bh","cl","ch","dl","dh"):
            return "e"+name[0]+"x",8 if name[1]=="h" else 0,8
        raise ValueError("unsupported register "+name)

    def get_reg(self,name):
        r,s,w = self.reg(name)
        return self.regs[r] >> s & ((1<<w)-1)

    def set_reg(self,name,value):
        r,s,w = self.reg(name)
        mask = ((1<<w)-1)<<s
        self.regs[r] = (self.regs[r]&~mask | ((value<<s)&mask))&0xFFFFFFFF

    def addr(self,i,o):
        m=o.mem
        return ((self.get_reg(i.reg_name(m.base)) if m.base else 0)
                +(self.get_reg(i.reg_name(m.index))*m.scale if m.index else 0)+m.disp)&0xFFFFFFFF

    def read(self,i,o):
        if o.type==X86_OP_IMM:
            return o.imm
        if o.type==X86_OP_REG:
            return self.get_reg(i.reg_name(o.reg))
        if o.type==X86_OP_MEM:
            a=self.addr(i,o)
            return int.from_bytes(bytes(self.memory[x] for x in range(a,a+o.size)),"little")
        raise ValueError("operand")

    def write(self,i,o,v):
        if o.type==X86_OP_REG:
            self.set_reg(i.reg_name(o.reg),v)
        elif o.type==X86_OP_MEM:
            self.write_mem(self.addr(i,o),o.size,v,i.address)
        else:
            raise ValueError("destination")

    def write_mem(self,a,size,value,pc):
        if not (BSS_LO<=a and a+size<=BSS_HI or 0x7000F000<=a and a+size<=0x70010004):
            raise ValueError("write outside admitted memory")
        for n in range(size):
            self.memory[a+n]=(value>>(n*8))&255
        if BSS_LO<=a<BSS_HI:
            self.writes.append({"instruction_va":hex(pc),"address":hex(a),"size":size,
                                "value":hex(value&((1<<(size*8))-1))})

    def run(self,code):
        for i in code:
            op=i.mnemonic
            o=i.operands
            get=lambda n:self.read(i,o[n])
            put=lambda v:self.write(i,o[0],v)
            if op=="ret":
                break
            if op=="nop":
                continue
            if op=="push":
                value=get(0)
                self.regs["esp"]-=4
                self.write_mem(self.regs["esp"],4,value,i.address)
                continue
            if op=="pop":
                a=self.regs["esp"]
                put(int.from_bytes(bytes(self.memory[x] for x in range(a,a+4)),"little"))
                self.regs["esp"]+=4
                continue
            if op in ("mov","movzx","movsx"):
                v=get(1)
                if op=="movsx" and v&(1<<(o[1].size*8-1)):
                    v-=1<<(o[1].size*8)
                put(v)
            elif op=="lea":
                put(self.addr(i,o[1]))
            elif op=="mul":
                value=self.regs["eax"]*get(0)
                self.regs["eax"]=value&0xFFFFFFFF
                self.regs["edx"]=(value>>32)&0xFFFFFFFF
            elif op=="imul":
                if len(o)==3:
                    put(get(1)*get(2))
                elif len(o)==2:
                    put(get(0)*get(1))
                else:
                    raise ValueError("one-operand signed multiply")
            elif op in ("not","neg","inc","dec"):
                v=get(0)
                put({"not":lambda:~v,"neg":lambda:-v,"inc":lambda:v+1,"dec":lambda:v-1}[op]())
            elif op in ("xor","or","and","add","sub"):
                a,b=get(0),get(1)
                put({"xor":lambda:a^b,"or":lambda:a|b,"and":lambda:a&b,
                     "add":lambda:a+b,"sub":lambda:a-b}[op]())
            elif op in ("shld","shrd"):
                a,b,n=get(0),get(1),get(2)&31
                width=o[0].size*8
                if n:
                    put((a<<n)|(b>>(width-n)) if op=="shld" else (a>>n)|(b<<(width-n)))
            elif op in ("shr","shl","sar","rol","ror"):
                a,n=get(0),get(1)&31
                width=o[0].size*8
                if n:
                    if op=="shr": put(a>>n)
                    elif op=="shl": put(a<<n)
                    elif op=="sar": put((a-(1<<width) if a&(1<<(width-1)) else a)>>n)
                    elif op=="rol": put((a<<n)|(a>>(width-n)))
                    else: put((a>>n)|(a<<(width-n)))
            else:
                raise ValueError(op)
        return self.writes


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target",type=Path,default=TARGET)
    parser.add_argument("--output-dir",type=Path,default=OUT/"bss_recovery")
    args=parser.parse_args()
    raw=args.target.read_bytes()
    pe=pefile.PE(data=raw,fast_load=True)
    base=pe.OPTIONAL_HEADER.ImageBase
    section=next(s for s in pe.sections if s.Name.rstrip(b"\0")==b".text")
    text=section.get_data()[:section.Misc_VirtualSize]
    start=base+section.VirtualAddress
    md=md_engine()
    out=args.output_dir
    out.mkdir(parents=True,exist_ok=True)
    sources=[*OUT.joinpath("decompiled/seeded_logic").glob("0078f86e*.c"),
             *OUT.joinpath("decompiled/seeded_logic").glob("0077dd6c*.c"),
             *OUT.joinpath("decompiled_followup/seeded_logic").glob("00783386*.c")]
    globals_used=defaultdict(list)
    for path in sources:
        for line_number,line in enumerate(path.read_text(encoding="utf-8").splitlines(),1):
            for match in re.finditer(r"DAT_((?:014[e-f]|0150)[0-9a-f]{4})",line):
                globals_used[int(match.group(1),16)].append({"source":path.relative_to(OUT).as_posix(),"line":line_number})
    occurrences=[]
    for va,refs in sorted(globals_used.items()):
        for match in re.finditer(re.escape(struct.pack("<I",va)),text):
            at=match.start()
            candidates=[]
            for back in range(1,12):
                if at<back: continue
                i=next(md.disasm(text[at-back:at+12],start+at-back,count=1),None)
                if i is None or i.address+i.size<start+at+4: continue
                for o in i.operands:
                    if o.type==X86_OP_MEM and not o.mem.base and not o.mem.index and o.mem.disp&0xFFFFFFFF==va:
                        candidates.append({"instruction_va":hex(i.address),"bytes":i.bytes.hex(),
                                           "mnemonic":i.mnemonic,"operands":i.op_str,"operand_size":o.size,
                                           "read":bool(o.access&capstone.CS_AC_READ),
                                           "write":bool(o.access&capstone.CS_AC_WRITE)})
            occurrences.append({"global_va":hex(va),"operand_bytes_va":hex(start+at),
                                "instruction_candidates":candidates})
    candidates=set()
    for signature in (b"\x55\x53\x57\x56",b"\x56\xb9",b"\x53\x57\x56",b"\x55\x89\xe5"):
        for match in re.finditer(re.escape(signature),text):
            p=match.start()
            if p and text[p-1]==0xCC:
                candidates.add(p)
    # Some real initializer entries directly follow RET with no INT3 padding.
    # A file-backed pointer plus the complete call-free body is independent
    # evidence; do not depend on a 16-byte alignment/padding heuristic.
    for s in pe.sections:
        if s.Name.rstrip(b"\0") not in (b".rdata",b".CRT"):
            continue
        pointer_data=s.get_data()
        for p in range(0,len(pointer_data)-3,4):
            value=struct.unpack_from("<I",pointer_data,p)[0]
            if start<=value<start+len(text):
                offset=value-start
                if text[offset:offset+4]==b"\x55\x53\x57\x56" or text[offset:offset+2]==b"\x56\xb9":
                    candidates.add(offset)
    initializers=[]
    overlay={}
    conflicts=[]
    for offset in sorted(candidates):
        code=decode_initializer(md,text,offset,start)
        if not code: continue
        model=Arithmetic()
        try:
            writes=model.run(code)
        except (ValueError,KeyError) as exc:
            continue
        final={}
        for w in writes:
            va=int(w["address"],16)
            for n in range(w["size"]):
                a=va+n
                value=model.memory[a]
                if hex(a) in overlay and overlay[hex(a)]["value"]!=value:
                    conflicts.append({"va":hex(a),"old":overlay[hex(a)],"new_initializer":hex(start+offset)})
                final[hex(a)]=value
                overlay[hex(a)]={"value":value,"initializer_va":hex(start+offset)}
        refs=[]
        needle=struct.pack("<I",start+offset)
        for s in pe.sections:
            if s.Name.rstrip(b"\0") not in (b".rdata",b".CRT"):continue
            for m in re.finditer(re.escape(needle),s.get_data()):
                if m.start()%4==0:
                    refs.append(hex(base+s.VirtualAddress+m.start()))
        assembly="\n".join(f"{i.address:#010x} {i.bytes.hex():<22} {i.mnemonic} {i.op_str}" for i in code)
        (out/f"{start+offset:08x}_initializer.asm").write_text(assembly,encoding="ascii")
        initializers.append({"entry_va":hex(start+offset),"ret_va":hex(code[-1].address),
                             "body_sha256":hashlib.sha256(text[offset:code[-1].address+code[-1].size-start]).hexdigest(),
                             "instructions":len(code),"writes":writes,"final_bytes":final,
                             "pointer_cells_in_rdata":refs,
                             "self_contained":True,"native_execution":False})
    dump(out/"constants.json",{"target_sha256":hashlib.sha256(raw).hexdigest(),
         "bss_range":[hex(BSS_LO),hex(BSS_HI)],"method":"Capstone + restricted Python fixed-width arithmetic",
         "globals_in_C":{hex(k):v for k,v in sorted(globals_used.items())},
         "operand_occurrences":occurrences,"initializers":initializers,"overlay":overlay,
         "conflicts":conflicts,"uncovered_requested_globals":[hex(v) for v in globals_used
             if BSS_LO<=v<BSS_HI and hex(v) not in overlay],
         "limits":["Straight-line call-free patterns only; pointer cells are candidates for CRT registration.",
                   "All operand decode alternatives are retained; raw occurrence alone is not instruction proof.",
                   "Only explicit writes enter overlay; no assumed zero-filled BSS values are supplied to decoders."]})
    print(json.dumps({"C_globals":len(globals_used),"operand_occurrences":len(occurrences),
                     "initializers":len(initializers),"overlay_bytes":len(overlay),"conflicts":len(conflicts),
                     "mpk_initializers":[r for r in initializers if 0x79F600<=int(r["entry_va"],16)<=0x79FA80]},
                     ensure_ascii=True,indent=2))


if __name__=="__main__":
    main()
