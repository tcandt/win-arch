"""Copy MCP export artifacts and add decoder plaintext to separate C copies."""
import hashlib
import json
from pathlib import Path
import re
import shutil

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"workspace/AutoKHT-analysis"
RUNS={
    "layer3_emulator_decompiled":"AutoKHT.exe-0ddf1760-zej9fix6",
    "layer3_tasks_decompiled":"AutoKHT.exe-0ddf1760-0g6jva9e",
    "layer3_flow_followup":"AutoKHT.exe-0ddf1760-5eiprcke",
    "layer3_protocol_followup":"AutoKHT.exe-0ddf1760-yw7uu24q",
    "layer3_proxy_followup":"AutoKHT.exe-0ddf1760-yrmqt2w2",
}
SENSITIVE_DECODERS = {0x4449b0, 0x507930, 0x65ff60}


def display_text(va, text):
    if va in SENSITIVE_DECODERS:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return f"[REDACTED authentication literal; SHA256={digest}]"
    return text


def main():
    cat=json.loads((OUT/"recovered_strings_with_bss.json").read_text(encoding="utf-8"))
    records={int(r["decoder_va"],16):r for r in cat["records"] if r.get("checksum_verified")}
    sources=[]
    summaries=[]
    for folder,run in RUNS.items():
        source=ROOT/"dist/workspace/workspace/AutoKHT-analysis"/folder/run
        dest=OUT/folder
        dest.mkdir(exist_ok=True)
        for path in (source/"source").rglob("*"):
            if path.is_file():
                target=dest/path.relative_to(source/"source")
                target.parent.mkdir(parents=True,exist_ok=True)
                if target.exists() and target.read_bytes()!=path.read_bytes():
                    raise ValueError(f"different prior export: {target}")
                shutil.copyfile(path,target)
        for name in ("export.json","section-scope.json","analysis-options.json"):
            if (source/name).exists():
                shutil.copyfile(source/name,dest/name)
        index=json.loads((dest/"index.json").read_text())
        summaries.append({"folder":folder,"run":run,"attempted":index["attempted"],
                          "emitted":index["emitted"],"failed":index["failed"]})
        for path in dest.rglob("*.c"):
            body=path.read_text(encoding="utf-8")
            lines=[]
            refs=[]
            for num,line in enumerate(body.splitlines(),1):
                hits=[]
                for m in re.finditer(r"\b(?:thunk_)?FUN_([0-9a-fA-F]{8})\s*\(",line):
                    va=int(m.group(1),16)
                    if va in records and records[va].get("decoded_string") is not None:
                        hits.append((va,records[va]["decoded_string"]))
                for va,text in sorted(set(hits)):
                    shown = display_text(va, text)
                    lines.append(f"/* decoder {va:#010x}: {json.dumps(shown,ensure_ascii=True).replace('*/','* /')} */")
                    refs.append({"original_line":num,"decoder_va":hex(va),"decoded_string":shown,
                                 "redacted":va in SENSITIVE_DECODERS})
                lines.append(line)
            target=OUT/"layer3_annotated"/folder/path.relative_to(dest)
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_text("\n".join(lines)+"\n",encoding="utf-8")
            sources.append({"source":path.relative_to(OUT).as_posix(),
                            "sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
                            "annotated":target.relative_to(OUT).as_posix(),"strings":refs,
                            "warnings":[line for line in body.splitlines() if "WARNING:" in line]})
    result={"target_sha256":cat["sha256"],"exports":summaries,"sources":sources}
    (OUT/"layer3_source_evidence.json").write_text(json.dumps(result,ensure_ascii=True,indent=2),encoding="utf-8")
    print(json.dumps({"exports":summaries,"C_files":len(sources),"annotated_refs":sum(len(x["strings"]) for x in sources)},indent=2))


if __name__=="__main__":
    main()
