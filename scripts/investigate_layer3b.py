"""Additional offline evidence and non-overwriting MCP import for Layer 3B."""
import argparse
from collections import defaultdict
import json
import re
import shutil
import struct

from capstone import CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
from catalog_layer3b_seeds import (
    ROOT, OUT, WORK, TARGET, SHA, load, save, sha, instruction, supplement,
    FileBackedImage, Trace, display_text, SENSITIVE_DECODERS,
)


def context():
    assert sha(TARGET) == SHA
    image = FileBackedImage(TARGET)
    trace = Trace(image)
    dec = {int(r["decoder_va"],16): display_text(int(r["decoder_va"],16),r["decoded_string"])
           for r in load(OUT/"recovered_strings_with_bss.json")["records"]
           if isinstance(r.get("decoded_string"),str)}
    return image, trace, dec


def ingest():
    basedir = ROOT/"dist/workspace/workspace/AutoKHT-analysis/layer3b_decompiled"
    dec = {int(r["decoder_va"],16):r["decoded_string"] for r in
           load(OUT/"recovered_strings_with_bss.json")["records"]
           if isinstance(r.get("decoded_string"),str)}
    rows, batches = [], []
    for batch in sorted(basedir.iterdir()):
        for run in batch.iterdir():
            if not (run/"source/index.json").exists():
                continue
            dest = OUT/"layer3b_decompiled"/batch.name/run.name
            for p in run.rglob("*"):
                if not p.is_file() or any(x in p.parts for x in ("ghidra-state","projects")):
                    continue
                target = dest/p.relative_to(run)
                target.parent.mkdir(parents=True,exist_ok=True)
                if target.exists():
                    assert target.read_bytes() == p.read_bytes()
                else:
                    shutil.copyfile(p,target)
            idx = load(dest/"source/index.json")
            batches.append({"batch":batch.name,"run":run.name,"index":str((dest/"source/index.json").relative_to(OUT)),
                            "attempted":idx["attempted"],"emitted":idx["emitted"],"failed":idx["failed"],
                            "fallbacks":[str(p.relative_to(dest)) for p in dest.rglob("*")
                                         if p.is_file() and "fallback" in str(p).lower()]})
            for p in (dest/"source").rglob("*.c"):
                lines, refs = [], []
                for n,line in enumerate(p.read_text(encoding="utf-8").splitlines(),1):
                    for m in re.finditer(r"\b(?:thunk_)?FUN_([a-fA-F0-9]{8})\s*\(",line):
                        va = int(m[1],16)
                        if va in dec:
                            text = display_text(va,dec[va])
                            lines.append("/* decoder "+hex(va)+": "+json.dumps(text,ensure_ascii=True).replace("*/","* /")+" */")
                            refs.append({"line":n,"decoder_va":hex(va),"text":text})
                    lines.append(line)
                target = OUT/"layer3b_annotated"/batch.name/run.name/p.relative_to(dest/"source")
                target.parent.mkdir(parents=True,exist_ok=True)
                text = "\n".join(lines)+"\n"
                if target.exists():
                    assert target.read_text(encoding="utf-8")==text
                else:
                    target.write_text(text,encoding="utf-8")
                rows.append({"va":hex(int(p.name[:8],16)),"source":str(p.relative_to(OUT)),
                             "sha256":sha(p),"annotated":str(target.relative_to(OUT)),
                             "references":refs,"warnings":[l for l in lines if "WARNING:" in l or "unaff_" in l]})
    save("new_C_manifest.json",{"batches":batches,"sources":rows})
    print(json.dumps({"batches":batches,"C_count":len(rows)}))


def show(vas):
    old=load(WORK/"reused_sources.json")
    new=load(WORK/"new_C_manifest.json")["sources"] if (WORK/"new_C_manifest.json").exists() else []
    for va in vas:
        matches=[r for r in new+old if int(r["va"],16)==va]
        if not matches:
            print("MISSING",hex(va))
            continue
        r=matches[0]
        p=OUT/r.get("annotated",r.get("path",""))
        if "annotated" not in r:
            possible=OUT/"layer3_annotated"/r["path"]
            if possible.exists():
                p=possible
        print("SOURCE",str(p),"SHA",sha(p))
        text=p.read_text(encoding="utf-8")
        # Original C contains decoder calls, not plaintext secrets; annotations already redacted.
        print(text)


def discover():
    image,trace,dec=context()
    root=load(WORK/"capstone_supplements/cfg_00be75d0.json")
    closure=[]
    excluded=[]
    for va in sorted({int(c["target_va"],16) for c in root["calls"]}):
        if va in dec or not trace.lo<=va<trace.hi:
            continue
        if va>=0x1000000 or 0x6d0000<=va<0x780000 or 0x810000<=va<0x820000:
            excluded.append({"va":hex(va),"reason":"runtime/general helper candidate; retained boundary, not product export"})
            continue
        d=supplement(image,trace,dec,va)
        closure.append({"va":hex(va),"calls":d["calls"],"issues":d["issues"],
                        "strings":[r for r in d["rows"] if "text" in r]})
    save("deployment_callee_closure.json",{"functions":closure,"excluded":excluded,
         "indirect_coverage":"all indirect sites retained in CFG; no unsupported completeness claim"})
    needles=[0x4f4be0,0x4aadb0,0x4aade0,0x4aae10,0x4aae40,0xb139b0,0x4bab90]
    callers=[]
    for target in needles:
        for site in trace.calls.get(target,[]):
            owner,reach,issues=trace.owner(site)
            callers.append({"target":hex(target),"site":hex(site),"bytes":image.read(site,5).hex(),
                            "owner":hex(owner) if owner else None,"reachable":reach,"issues":issues})
    save("target_callers.json",callers)
    ids=[]
    for number in (2018,2100):
        for m in re.finditer(re.escape(struct.pack("<I",number)),trace.text):
            address=trace.lo+m.start()
            owner,reach,issues=trace.owner(address-1)
            # A hit may be a field displacement or decoder data: keep separate.
            row={"id":number,"immediate_bytes_va":hex(address),"candidate_owner":hex(owner) if owner else None}
            start=max(trace.lo,address-28)
            row["linear_window"]=[instruction(image,trace,dec,i.address)
                                  for i in trace.md.disasm(image.read(start,72),start)]
            if owner:
                seen,_,_=trace.cfg(owner)
                matching=[]
                for pc in sorted(seen):
                    if pc<=address<pc+15:
                        ins=next(trace.md.disasm(image.read(pc,15),pc,count=1),None)
                        if ins and pc<=address<pc+ins.size and any(
                            op.type==X86_OP_IMM and op.imm==number for op in ins.operands):
                            matching.append(instruction(image,trace,dec,pc))
                row["cfg_immediate_instructions"]=matching
            ids.append(row)
    save("activity_id_immediates.json",ids)
    # Read-only data pointer references to the adapter and its observed vtable.
    refs=[]
    for section in image.pe.sections:
        name=section.Name.rstrip(b"\0").decode(errors="replace")
        if name not in (".text",".rdata",".data"):
            continue
        data=section.get_data()
        for target in (0xb139b0,0x134fef8):
            for m in re.finditer(re.escape(struct.pack("<I",target)),data):
                site=image.base+section.VirtualAddress+m.start()
                refs.append({"target":hex(target),"at":hex(site),"section":name,
                             "surrounding_bytes":data[max(0,m.start()-12):m.start()+24].hex()})
    save("adapter_pointer_refs.json",refs)
    print(json.dumps({"closure":[{"va":r["va"],"strings":[x["text"] for x in r["strings"]],
                                 "calls":[x["target_va"] for x in r["calls"]]} for r in closure],
                      "callers":callers,"id_hits":len(ids),"adapter_pointer_refs":refs},ensure_ascii=True,indent=2))


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--ingest",action="store_true")
    ap.add_argument("--discover",action="store_true")
    ap.add_argument("--show",nargs="+",type=lambda x:int(x,0))
    args=ap.parse_args()
    if args.ingest: ingest()
    if args.discover: discover()
    if args.show: show(args.show)


if __name__=="__main__":
    main()
