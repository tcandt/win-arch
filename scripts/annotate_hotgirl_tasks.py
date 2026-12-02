"""Attach checksum-verified string comments to selected Ghidra output copies."""
import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from resolve_hotgirl_pic import BASE, save


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def annotate():
    catalog_path=BASE/"deep_static/hotgirl_strings_catalog.json"
    catalog=json.loads(catalog_path.read_text(encoding="utf8"))
    source=BASE/"decompiled_tasks"
    indexes=list(source.glob("*/source/index.json"))
    if len(indexes)!=1:raise ValueError("expected one selected decompile batch")
    index=json.loads(indexes[0].read_text(encoding="utf8"))
    target=BASE/"decompiled_tasks_annotated"
    target.mkdir(exist_ok=True)
    manifest=[]
    for path in sorted(indexes[0].parent.rglob("*.c")):
        text=path.read_text(encoding="utf8")
        addr=int(path.name[:8],16)
        owner=addr-0x10000
        evidence=[]
        for r in catalog["strings"]:
            if int(r["caller"],16)==owner:
                evidence.append(r)
        comments=["/* Static annotations; original Ghidra approximation follows.",
                  f" * ELF VA {owner:#x}; Ghidra VA {addr:#x}.",
                  " * Strings below passed the decoded-byte FNV comparison.",
                  " * Caller argument discovery may be linear PIC candidates.",
                  " * A name is not proof of runtime reachability or task semantics."]
        for r in evidence:
            value="[binary]" if r["text"] is None else r["text"]
            value=json.dumps(value,ensure_ascii=True).replace("*/","* /")
            comments.append(f" * decoder ELF {r['decoder']}, source {r['source']}, cache {r['cache']}, FNV {r['fnv1a']}: {value}")
        comments.append(" */\n")
        body=text
        inline=[]
        for r in evidence:
            name=f"FUN_{int(r['decoder'],16)+0x10000:08x}"
            value="[binary]" if r["text"] is None else r["text"]
            value=json.dumps(value,ensure_ascii=True).replace("*/","* /")
            if name in body:
                body=body.replace(name+"(",f"/* FNV {r['fnv1a']}: {value} */ "+name+"(")
                inline.append(name)
        output=target/path.name
        output.write_text("\n".join(comments)+body,encoding="utf8")
        calls=sorted({int(a,16)-0x10000 for a in re.findall(r"\b(?:FUN_|wa_review_|LAB_)([0-9a-fA-F]{8})\s*\(",text)
                      if int(a,16)>=0x10000})
        manifest.append({"elf_va":hex(owner),"ghidra_va":hex(addr),
                         "raw_file":path.relative_to(BASE).as_posix(),"raw_sha256":sha(path),
                         "annotated_file":output.relative_to(BASE).as_posix(),"annotated_sha256":sha(output),
                         "caller_strings":len(evidence),"inline_decoder_comments":len(inline),
                         "named_calls_from_pseudocode":[hex(a) for a in calls],
                         "qualification":"pseudocode lexical calls, not independently complete native CFG"})
    result={"catalog_sha256":sha(catalog_path),"export_index":indexes[0].relative_to(BASE).as_posix(),
            "export_index_sha256":sha(indexes[0]),"function_count":len(manifest),"functions":manifest,
            "qualification":"all original C retained in raw export; annotated copies add comments only"}
    save(BASE/"deep_static/task_decompile_manifest.json",result)
    print(json.dumps({"functions":len(manifest),"caller_string_annotations":sum(r["caller_strings"] for r in manifest),
                      "output":str(target)},indent=2))


if __name__=="__main__":
    annotate()
