"""Offline device/task evidence; never executes target bytes or emits account values."""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re

from capstone import CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
from recover_autokht_strings import FileBackedImage
from trace_layer3_callers import Trace
from annotate_layer3 import display_text

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/"workspace/AutoKHT-analysis"
WORK = OUT/"device_tasks_evidence"
TARGET = ROOT/"targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65/AutoKHT.exe"
DEVICE = [0x4021b0,0x9e34e6,0xa222d4,0xa22ebc,0xb40d2c,0xb42122,0xabad10,
          0x672280,0x6833e0,0x671700,0xbed830,0xbed9a0,0xbc07c0]


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(name,data):
    (WORK/name).write_text(json.dumps(data,indent=2,ensure_ascii=True),encoding="utf-8")


def schema_nodes(value,path="",rows=None):
    if rows is None:
        rows={}
    node=rows.setdefault(path,{"path":path,"types":set(),"observations":0})
    node["observations"]+=1
    if isinstance(value,dict) and value.get("redacted") is True and set(value)<= {"redacted","type"}:
        node["types"].add(value["type"])
    elif isinstance(value,dict):
        node["types"].add("object")
        for key,item in value.items():
            schema_nodes(item,path+"/"+key.replace("~","~0").replace("/","~1"),rows)
    elif isinstance(value,list):
        node["types"].add("array")
        node["observed_lengths"]=sorted(set(node.get("observed_lengths",[])+[len(value)]))
        for item in value:
            schema_nodes(item,path+"/*",rows)
    else:
        node["types"].add(type(value).__name__)
    return rows


def main():
    WORK.mkdir(exist_ok=True)
    baseline=WORK/"baseline.json"
    if not baseline.exists():
        existing=[p for p in OUT.rglob("*.c") if "layer3_device_tasks_decompiled" not in p.parts]
        save("baseline.json",{"target_sha256":sha(TARGET),
                             "C_original_hashes":{p.relative_to(OUT).as_posix():sha(p) for p in existing},
                             "protected_source_hashes":{p.relative_to(ROOT).as_posix():sha(p)
                                 for p in (ROOT/"src").rglob("*") if p.is_file()}})
    configs=load(OUT/"configs_redacted.json")
    schemas=[]
    activities=[]
    for config in configs:
        rows=schema_nodes(config["content"])
        rows=[{**r,"types":sorted(r["types"]),"default":"unknown; saved config is not a default"}
              for r in rows.values()]
        schemas.append({"file":config["path"],"original_sha256":config["sha256"],"nodes":rows})
        if config["path"].startswith("Settings/Accounts"):
            rawpath=TARGET.parent/config["path"]
            assert sha(rawpath)==config["sha256"]
            original=load(rawpath)
            for index,account in enumerate(original):
                tree=account.get("gameInfo",{})
                acts=tree.get("activityTab",{}).get("activities",[])
                public_acts=[]
                for item in acts:
                    # Structural IDs only; never copy arbitrary nested task/account values.
                    if isinstance(item,dict):
                        public_acts.append({k:v for k,v in item.items()
                            if k in ("id","bActive","active","enable","enabled","type")
                            and isinstance(v,(int,bool))})
                activities.append({"file":config["path"],"account_index":index,
                                   "activity_structure":public_acts,
                                   "gameInfo_top_level_keys":list(tree)})
    save("config_schema.json",schemas)
    save("observed_activity_ids.json",activities)
    lines=["# Complete Observed Config Key Tree","",
           "Saved-config observations; defaults and empty-array element schemas remain unknown.",""]
    for config in schemas:
        lines += ["## "+config["file"],"","| JSON pointer | Observed type | Array lengths |",
                  "|---|---|---|"]
        for row in config["nodes"]:
            lines.append(f"| `{row['path'] or '/'}` | {', '.join(row['types'])} | "
                         f"{row.get('observed_lengths','')} |")
    (WORK/"CONFIG_KEY_TREE.md").write_text("\n".join(lines)+"\n",encoding="utf-8")

    image=FileBackedImage(TARGET)
    trace=Trace(image)
    catalog=load(OUT/"recovered_strings_with_bss.json")
    dec={int(r["decoder_va"],16):display_text(int(r["decoder_va"],16),r["decoded_string"])
         for r in catalog["records"] if r.get("decoded_string") is not None}
    matches=[]
    for offset in (0x20c4,0x20c8):
        pattern=offset.to_bytes(4,"little")
        for match in re.finditer(re.escape(pattern),trace.text):
            at=match.start()
            candidates=[]
            for start in range(max(0,at-10),at):
                ins=next(trace.md.disasm(trace.text[start:start+15],trace.lo+start,count=1),None)
                if not ins or not (trace.lo+at < ins.address+ins.size):
                    continue
                for op in ins.operands:
                    if op.type==X86_OP_MEM and op.mem.disp==offset:
                        owner,reaches,issues=trace.owner(ins.address)
                        candidates.append({"site":hex(ins.address),"bytes":ins.bytes.hex(),
                            "asm":ins.mnemonic+" "+ins.op_str,"writes":bool(op.access & CS_AC_WRITE),
                            "owner":hex(owner) if owner else None,"CFG_owner_reaches":reaches,
                            "CFG_issues":issues})
            if candidates:
                confirmed=[r for r in candidates if r["CFG_owner_reaches"]]
                matches.append({"offset":hex(offset),"displacement_va":hex(trace.lo+at),
                    "candidates":confirmed or candidates,
                    "instruction_start_authority":"bounded CFG" if confirmed else "ambiguous local decode"})
    save("adapter_port_references.json",matches)
    keys=("window_align","remember_winpos","spacing_time","delay_open_game","runninglist",
          "list2","dnconsole","ldconsole","NoxConsole","memuc","5554","5555","62001","21503")
    refs=[]
    for va,text in dec.items():
        if isinstance(text,str) and any(k.lower() in text.lower() for k in keys):
            for site in trace.calls.get(va,[]):
                owner,reaches,issues=trace.owner(site)
                refs.append({"decoder_va":hex(va),"text":text,"callsite":hex(site),
                             "owner":hex(owner) if owner else None,"CFG_reaches":reaches})
    save("device_keyword_callers.json",refs)
    asm_meta=[]
    for address in (0x42b730,0x436eb0):
        fallback=load(OUT/f"layer3_tasks_decompiled/fallback_{address:08x}.pcode.json")
        rows=[]
        emitted=[]
        all_ranges=[]
        for extent in fallback["body_ranges"]:
            start=int(extent["start"],16)
            end=int(extent["end_inclusive"],16)+1
            insns=list(trace.md.disasm(image.read(start,end-start),start))
            all_ranges.append({"start":hex(start),"end_exclusive":hex(end),
                               "decoded_bytes":sum(i.size for i in insns),"requested_bytes":end-start})
            for ins in insns:
                row={"va":hex(ins.address),"bytes":ins.bytes.hex(),"asm":ins.mnemonic+" "+ins.op_str}
                if ins.mnemonic=="call" and ins.operands[0].type==X86_OP_IMM:
                    target=ins.operands[0].imm & 0xffffffff
                    row["target"]=hex(target)
                    if target in dec:
                        row["decoded_string"]=dec[target]
                rows.append(row)
        for index,row in enumerate(rows):
            if "decoded_string" not in row:
                continue
            window=rows[max(0,index-4):index+34]
            emitted.append({"decoder_callsite":row["va"],"decoder_va":row["target"],
                            "decoded_string":row["decoded_string"],"instruction_window":window,
                            "path_and_default_authority":"requires manual control/data-flow review"})
        save(f"schema_{address:08x}_calls.json",emitted)
        save(f"schema_{address:08x}_instructions.json",rows)
        (WORK/f"schema_{address:08x}.asm").write_text("\n".join(
            r["va"]+" "+r["bytes"]+" "+r["asm"]+
            (" ; "+json.dumps(r["decoded_string"],ensure_ascii=True) if "decoded_string" in r else "")
            for r in rows)+"\n",encoding="utf-8")
        asm_meta.append({"function":hex(address),"ranges":all_ranges,"instructions":len(rows),
                         "decoder_calls":len(emitted),"unique_literals":len({r["decoded_string"] for r in emitted}),
                         "provider_extent_not_full_source":True})
    save("schema_asm_coverage.json",asm_meta)
    print(json.dumps({"schema_nodes":[(c["file"],len(c["nodes"])) for c in schemas],
                      "activity_ids":activities,"port_refs":len(matches),"keywords":refs,
                      "ASM":asm_meta},ensure_ascii=True,indent=2))


if __name__=="__main__":
    main()
