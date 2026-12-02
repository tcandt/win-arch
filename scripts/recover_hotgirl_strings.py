"""Recover checksum-verified constant blobs using a bounded offline PIC model.

No OS loader, payload entrypoint, import, syscall, network or external call is
admitted. Only the selected ELF's local atomic/FNV functions may be interpreted.
Unresolved dataflow stays unresolved; checksummed binary output is not
automatically classified as a string or executable resource.
"""
from __future__ import annotations
import argparse
import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from resolve_hotgirl_pic import ELF, StaticCPU, BASE, MASK, save


def fnv1a(data):
    h=0x811c9dc5
    for b in data:
        h=((h^b)*0x01000193)&MASK
    return h


def discover(im):
    text=im.ss[".text"]
    data=im.blob(text)
    owners=collections.defaultdict(list)
    for match in re.finditer(re.escape(struct.pack("<I",0x811c9dc5)),data):
        a=text["addr"]+match.start()
        owners[im.owner(a)].append(a)
    templates, rejected={},[]
    for a,seeds in owners.items():
        end=im.end(a)
        code=list(im.decoder.disasm(im.read_file(a,end-a),a))
        prime=[i.address for i in code if i.mnemonic=="imul" and any(
            o.type==X86_OP_IMM and o.imm&MASK==0x01000193 for o in i.operands)]
        atomics=[i for i in code if i.mnemonic=="lock cmpxchg"]
        external=[i for i in code if i.mnemonic=="call" and
                  (i.operands[0].type!=X86_OP_IMM or
                   i.operands[0].imm!=i.address+i.size and not im.thunk(i.operands[0].imm))]
        system=[i for i in code if i.mnemonic in ("int","syscall","sysenter","in","out")]
        if not prime or not atomics or external or system:
            rejected.append({"entry":hex(a),"fnv_markers":[hex(x) for x in seeds],
                             "prime_operations":len(prime),"atomics":len(atomics),
                             "external_calls":len(external),"system_operations":len(system)})
            continue
        templates[a]={"entry":a,"end":end,"code":{i.address:i for i in code},
                      "seeds":seeds,"prime":prime}
    sites=collections.defaultdict(list)
    for match in re.finditer(b"\xe8",data):
        p=match.start()
        if p+5>len(data):continue
        target=(text["addr"]+p+5+struct.unpack_from("<i",data,p+1)[0])&MASK
        if target in templates:
            sites[im.owner(text["addr"]+p)].append((text["addr"]+p,target))
    return templates,sites,rejected


def collect_args(im,sites,overlay):
    results,unknown=[],[]
    for owner,rows in sites.items():
        if owner is None:continue
        desired=dict(rows)
        cpu=StaticCPU(im,overlay)
        for i in im.decoder.disasm(im.read_file(owner,max(desired)-owner+5),owner):
            if i.address in desired:
                try:
                    sp=cpu.reg("esp")
                    dest,source=cpu.readmem(sp,4),cpu.readmem(sp+4,4)
                    ds,ss=im.section(dest),im.section(source)
                    if ds is None or ds["name"] not in (".bss",".data") or ss is None or ss["name"]!=".data":
                        raise ValueError("arguments are not selected data/cache addresses")
                    results.append({"caller":hex(owner),"call_site":hex(i.address),
                                    "decoder":hex(desired[i.address]),"source":hex(source),"cache":hex(dest),
                                    "argument_authority":"linear local register/stack constants; decoder checksum validates candidate"})
                except (ValueError,KeyError) as exc:
                    unknown.append({"caller":hex(owner),"call_site":hex(i.address),
                                    "decoder":hex(desired[i.address]),"reason":str(exc)})
            try:
                if i.mnemonic.startswith("j") or i.mnemonic.startswith("cmov") or i.mnemonic.startswith("set"):
                    raise ValueError("linear discovery does not choose a branch")
                if i.mnemonic=="call" and (i.operands[0].type!=X86_OP_IMM or
                    i.operands[0].imm!=i.address+i.size and not im.thunk(i.operands[0].imm)):
                    for r in ("eax","ecx","edx"):cpu.setreg(r,None)
                    continue
                cpu.step(i)
            except (ValueError,KeyError):
                # This is discovery only. Invalidated outputs cannot become known
                # again without a later explicit assignment.
                try:
                    _,written=i.regs_access()
                    for reg in written:
                        name=i.reg_name(reg)
                        if name not in ("eflags","eip"):
                            cpu.setreg(name,None)
                except ValueError:
                    pass
                if i.operands and i.operands[0].type==X86_OP_MEM and i.mnemonic.startswith("mov"):
                    try:
                        cpu.writemem(cpu.address(i,i.operands[0]),i.operands[0].size,None)
                    except ValueError:pass
    return results,unknown


def recover_local_arguments(im, unknown):
    """Generate bounded PIC candidates from adjacent LEA + push/mov arguments.

    A displacement alone is insufficient proof. These candidates are retained
    only if complete decoder interpretation later verifies its expected FNV.
    """
    candidates=[]
    got=im.ss[".got.plt"]["addr"]
    for row in unknown:
        site,owner=int(row["call_site"],16),int(row["caller"],16)
        code=list(im.decoder.disasm(im.read_file(owner,site+5-owner),owner))
        regs, pushed, stackargs={},[],{}
        for i in code[-45:-1]:
            ops=i.operands
            if i.mnemonic=="lea" and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_MEM:
                m=ops[1].mem
                if m.base and not m.index and i.reg_name(m.base) not in ("esp","ebp"):
                    va=(got+m.disp)&MASK
                    sec=im.section(va)
                    regs[i.reg_name(ops[0].reg)]=(va,hex(i.address)) if sec and sec["name"] in (".data",".bss") else None
                else:regs[i.reg_name(ops[0].reg)]=None
            elif i.mnemonic=="mov" and ops[0].type==X86_OP_REG:
                regs[i.reg_name(ops[0].reg)]=regs.get(i.reg_name(ops[1].reg)) if ops[1].type==X86_OP_REG else None
            elif i.mnemonic=="push":
                pushed.append(regs.get(i.reg_name(ops[0].reg)) if ops[0].type==X86_OP_REG else None)
            elif i.mnemonic=="mov" and ops[0].type==X86_OP_MEM:
                m=ops[0].mem
                if i.reg_name(m.base)=="esp" and not m.index and m.disp in (0,4):
                    stackargs[m.disp]=regs.get(i.reg_name(ops[1].reg)) if ops[1].type==X86_OP_REG else None
            elif i.mnemonic=="call":
                pushed=[];stackargs={}
                for r in ("eax","ecx","edx"):regs[r]=None
            elif ops and ops[0].type==X86_OP_REG and i.mnemonic not in ("cmp","test"):
                regs[i.reg_name(ops[0].reg)]=None
        pair=(pushed[-1],pushed[-2]) if len(pushed)>=2 else (stackargs.get(0),stackargs.get(4))
        if not all(pair):continue
        (dest,di),(source,si)=pair
        if im.section(source)["name"]!=".data" or im.section(dest)["name"] not in (".data",".bss"):continue
        candidates.append({k:v for k,v in row.items() if k!="reason"} | {
            "source":hex(source),"cache":hex(dest),
            "argument_authority":"adjacent local PIC displacement candidates + argument stores; accepted only after checksum verification",
            "source_instruction":si,"cache_instruction":di})
    return candidates


class BlobCPU(StaticCPU):
    def __init__(self,im,template,args,overlay):
        super().__init__(im,overlay)
        self.template,self.args=template,args
        self.source,self.dest=int(args["source"],16),int(args["cache"],16)
        self.data_reads=set()
        self.dest_writes=set()
        self.latches=set()
        self.hash_steps=[]
        self.hash_comparisons=[]
        self.pc=template["entry"]
        self.writemem(self.STACK,4,0x71000000)
        self.writemem(self.STACK+4,4,self.dest)
        self.writemem(self.STACK+8,4,self.source)

    def readmem(self,a,n,unknown=False):
        if self.source<=a and a+n<=self.source+0x100000:
            sec=self.elf.section(a)
            if sec and sec["name"]==".data":
                self.data_reads.update(range(a,a+n))
        if a in self.latches:
            return self.overlay.get(a,0) if n==1 else super().readmem(a,n,unknown)
        return super().readmem(a,n,unknown)

    def writemem(self,a,n,v,pc=0):
        if self.STACK-0x10000<=a and a+n<=self.STACK+0x100:
            return super().writemem(a,n,v,pc)
        if self.dest<=a and a+n<=self.dest+0x10000:
            self.dest_writes.update(range(a,a+n))
        elif a not in self.latches:
            raise ValueError(f"decoder store outside cache/latch: {a:#x}")
        super().writemem(a,n,v,pc)

    def run(self,budget=2000000):
        while self.steps<budget:
            i=self.template["code"].get(self.pc)
            if i is None:raise ValueError(f"branch outside inventoried decoder {self.pc:#x}")
            self.steps+=1
            if i.mnemonic=="lock cmpxchg":
                latch=self.address(i,i.operands[0])
                sec=self.elf.section(latch)
                if sec is None or sec["name"] not in (".data",".bss"):
                    raise ValueError("atomic latch outside local data")
                self.latches.add(latch)
                for k in range(i.operands[0].size):
                    self.overlay.setdefault(latch+k,0)
            if i.mnemonic=="cmp" and self.hash_steps:
                values=[self.read(i,o)&MASK for o in i.operands]
                if self.hash_steps[-1]["value"] in values:
                    self.hash_comparisons.append({"pc":hex(i.address),"values":[hex(v) for v in values],
                                                  "hash_value":hex(self.hash_steps[-1]["value"])})
            nxt=self.step(i,branches=True)
            if i.address in self.template["prime"]:
                self.hash_steps.append({"pc":hex(i.address),"value":self.read(i,i.operands[0])&MASK})
            if nxt is None:
                if self.reg("esp")!=self.STACK:raise ValueError("unbalanced decoder stack")
                cells=sorted(self.dest_writes-set().union(*(set(range(a,a+4)) for a in self.latches)))
                if not cells or cells!=list(range(self.dest,self.dest+len(cells))):
                    raise ValueError("empty/noncontiguous decoded cache")
                output=bytes(self.overlay[a] for a in cells)
                h=fnv1a(output)
                verified=[c for c in self.hash_comparisons if c["values"]==[hex(h),hex(h)]]
                if not self.hash_steps or self.hash_steps[-1]["value"]!=h or not verified:
                    raise ValueError("FNV result/expected comparison not verified")
                return output,{"fnv1a":hex(h),"checksum_comparisons":verified,
                               "hash_iterations":len(self.hash_steps),"steps":self.steps,
                               "latches":[hex(a) for a in sorted(self.latches)],
                               "source_reads":len(self.data_reads),
                               "source_read_ranges":read_ranges(self.data_reads),
                               "source_extent":[hex(min(self.data_reads)),hex(max(self.data_reads)+1)] if self.data_reads else None,
                               "return_value":hex(self.reg("eax"))}
            self.pc=nxt
        raise ValueError("decoder instruction budget exceeded")


def read_ranges(addresses):
    ranges=[]
    for a in sorted(addresses):
        if ranges and a==ranges[-1][1]:
            ranges[-1][1]=a+1
        else:
            ranges.append([a,a+1])
    return [[hex(a),hex(b)] for a,b in ranges]


def render(raw):
    for encoding in ("utf-8","utf-16le"):
        if encoding=="utf-16le" and (len(raw)%2 or not raw.endswith(b"\0\0")):continue
        try:
            text=raw.decode(encoding).rstrip("\0")
            if text and all(c.isprintable() or c in "\n\r\t" for c in text):
                sensitive=bool(re.search(r"(?i)(bearer\s|-----BEGIN|password\s*[:=]|secret\s*[:=]|token\s*[:=]|api[_-]?key\s*[:=])",text))
                sensitive|=bool(re.search(r"\b[A-Za-z0-9_-]{24,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b",text))
                sensitive|=bool(re.search(r"(?i)(https?://\S*(?:[?&](?:key|token|password)=)|[\w.+-]+@[\w.-]+\.[A-Za-z]{2,})",text))
                # Keep target-identification byte signatures out of the public
                # string view; their digest/length still supports data accounting.
                sensitive|=bool(re.fullmatch(r"(?:[0-9A-Fa-f?]{2}\s+){7,}[0-9A-Fa-f?]{2}\s*",text))
                return {"text":"[REDACTED]" if sensitive else text,"encoding":encoding,"redacted":sensitive}
        except UnicodeDecodeError:pass
    return {"text":None,"encoding":"binary","redacted":False}


def self_test():
    assert fnv1a(b"")==0x811c9dc5
    assert fnv1a(b"a")==0xe40c292c
    assert fnv1a(b"foobar")==0xbf9cf968
    assert render(b"train\0")["text"]=="train"
    assert render(b"password=private-value\0")["redacted"]
    assert render(b"\xff\xfe\xfd")["encoding"]=="binary"
    print("self-test: FNV known answers, decoding and redaction passed")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test",action="store_true")
    parser.add_argument("--limit",type=int,default=0)
    args=parser.parse_args()
    if args.self_test:self_test();return
    im=ELF(BASE/"elf_copies/libhotgirl-x86.so")
    overlayfile=BASE/"deep_static/hotgirl_bss_overlay.json"
    ov=json.loads(overlayfile.read_text(encoding="utf8"))
    overlay={int(k,16):v for k,v in ov["overlay"].items()}
    templates,sites,rejected=discover(im)
    pairs,unknown=collect_args(im,sites,overlay)
    pairs.extend(recover_local_arguments(im,unknown))
    unique={}
    for p in pairs:unique.setdefault((p["decoder"],p["source"],p["cache"]),p)
    successes,failures=[],[]
    for index,p in enumerate(list(unique.values())[:args.limit or None]):
        try:
            cpu=BlobCPU(im,templates[int(p["decoder"],16)],p,overlay)
            raw,proof=cpu.run()
            successes.append({**p,**proof,**render(raw),"bytes":len(raw),
                              "decoded_sha256":hashlib.sha256(raw).hexdigest()})
        except (ValueError,KeyError) as exc:
            failures.append({**p,"reason":str(exc)})
        if (index+1)%25==0:
            print(f"interpreted {index+1}/{len(unique)}: verified={len(successes)} unresolved={len(failures)}",flush=True)
    result={"sha256":im.sha,"load_bias":0,
            "overlay_sha256":hashlib.sha256(overlayfile.read_bytes()).hexdigest(),
            "fnv_basis_markers":sum(len(t["seeds"]) for t in templates.values())+sum(len(t["fnv_markers"]) for t in rejected),
            "admitted_function_count":len(templates),"rejected_marker_functions":rejected,
            "call_argument_candidates":pairs,"unresolved_call_arguments":unknown,
            "strings":successes,"unresolved_decodes":failures,
            "templates_without_verified_source":[
                {"entry":hex(a),"fnv_markers":[hex(x) for x in t["seeds"]],
                 "status":"FNV hash scanner; no constant string output" if a==0xd90a04 else "dynamic source/cache arguments unresolved",
                 "qualification":"static classification; no OS operations or runtime caller evaluated"}
                for a,t in templates.items() if hex(a) not in {r["decoder"] for r in successes}],
            "qualification":"checksum-verified only; caller argument discovery linear, static paths conditional on bias-zero overlay, no complete runtime initialization claim",
            "native_payload_execution":False}
    save(BASE/"deep_static/hotgirl_strings_catalog.json",result)
    print(json.dumps({"templates":len(templates),"call_pairs":len(unique),"verified":len(successes),
                      "failures":dict(collections.Counter(p["reason"] for p in failures))},indent=2))


if __name__=="__main__":
    main()
