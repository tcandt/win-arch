"""Offline Layer 3B catalog and byte-bound call/CFG evidence. Never runs target."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct

from capstone.x86 import X86_OP_IMM, X86_OP_MEM
from annotate_layer3 import display_text, SENSITIVE_DECODERS
from recover_autokht_strings import FileBackedImage
from trace_layer3_callers import Trace, MPK

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/AutoKHT-analysis"
WORK = OUT / "deployment_ipc_evidence"
TARGET = ROOT / "targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65/AutoKHT.exe"
SHA = "0ddf1760da683ea8ddc8557f139558b45b9e70da9a1bd731ad10f7dbb76d0344"
GROUPS = ["Emulator Adapters & Window Control", "ADB Transport & Shell Commands",
          "MPK Deployment, Proxy, Patching & Startup", "IPC / RPC Wire Protocol",
          "Game Logic, Config Keys & Quests", "Unclassified/Runtime"]
ROOTS = {
    "A": [0xbe75d0],
    "B": [0x65a860, 0xc60be0, 0xb9c154, 0xbb8a7a, 0x4f0f40, 0x4ef590,
          0x4ef9f0, 0x4f0480, 0x65ae20, 0x65afc0, 0x65c700, 0x4ef050,
          0x4f2ac0],
    "C": [0x4f4be0, 0x4aadb0, 0x4aade0, 0x4aae10, 0x4aae40, 0x42b2e0,
          0x436eb0, 0x42b730, 0x582340],
    "D": [0xb139b0, 0x4bab90],
}


def load(p):
    return json.loads(p.read_text(encoding="utf-8"))


def sha(p):
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError as e:
        raise RuntimeError(f"Cannot hash {p}: {e}") from e


def save(name, data):
    p = WORK / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=True, indent=2), encoding="utf-8")


def baseline():
    p = WORK / "baseline.json"
    if p.exists():
        return
    protected = {}
    for folder in (ROOT / "src", TARGET.parent, OUT / "device_tasks_evidence"):
        if folder.exists():
            for f in folder.rglob("*"):
                if f.is_file():
                    protected[str(f.relative_to(ROOT))] = sha(f)
    for f in OUT.rglob("*.c"):
        if "layer3b_decompiled" not in f.parts and "layer3b_annotated" not in f.parts:
            protected[str(f.relative_to(ROOT))] = sha(f)
    f = OUT / "DEVICE_AND_TASKS_SPEC_L3.md"
    protected[str(f.relative_to(ROOT))] = sha(f)
    save("baseline.json", {"target_sha256": sha(TARGET), "files": protected})


def sources():
    rows = []
    for f in OUT.rglob("*.c"):
        if any(x in f.parts for x in ("layer3b_decompiled", "layer3b_annotated",
                                     "layer3_annotated", "annotated")):
            continue
        m = re.match(r"([0-9a-fA-F]{8})_", f.name)
        if not m:
            continue
        body = f.read_text(encoding="utf-8")
        refs = []
        for n, line in enumerate(body.splitlines(), 1):
            for x in re.finditer(r"(?:FUN|UNK)_([0-9a-fA-F]{8})\s*\(", line):
                refs.append({"line": n, "target": hex(int(x[1], 16))})
        rows.append({"va": hex(int(m[1], 16)), "path": f.relative_to(OUT).as_posix(),
                     "sha256": sha(f), "bytes": f.stat().st_size,
                     "warnings": [x for x in body.splitlines()
                                  if "WARNING:" in x or "unaff_" in x],
                     "calls_in_C": refs})
    return rows


def category(va, text, old):
    s = text.lower()
    if (0xc2d000 <= va < 0xc48000 or
        re.search(r"ghostengine|hotgirl|patchelf|redsocks|proxy_sh|login\.apk|mobot\.mpk", s)):
        return GROUPS[2]
    if re.search(r"\badb\b|sync:|shell:|tcp:%|am start|monkey -p|chmod |setprop |/sdcard|pm install", s):
        return GROUPS[1]
    if re.search(r"bluestacks|ldplayer|nox|memu|dnconsole|game_win|sandbox|window_align|winpos|bst\.|emulator", s):
        return GROUPS[0]
    if (re.fullmatch(r"(CONN|AUTH|OKAY|BEAT|LOGI|ACTI|CHEK|LICE|TIKE|UTIL|RESP|TREQ|TRES|REQU|AGOL|DUMP|STTS)", text)
        or re.search(r"handshake|socket|scrcpy|mobotremote", s)):
        return GROUPS[3]
    for key, group in (("deployment", 2), ("adb", 1), ("emulator", 0), ("ipc", 3), ("tasks", 4)):
        if key in old:
            return GROUPS[group]
    if re.search(r"(?:Tab$|^n[A-Z]|^b[A-Z]|\.json$)|train|quest|monster|skill|friend|player|nhiệm|hoạt động", text, re.I):
        return GROUPS[4]
    return GROUPS[5]


def instruction(image, trace, dec, pc):
    ins = next(trace.md.disasm(image.read(pc, 15), pc, count=1), None)
    if ins is None:
        return None
    row = {"va": hex(pc), "rva": hex(pc-image.base), "bytes": ins.bytes.hex(),
           "asm": ins.mnemonic + " " + ins.op_str}
    if ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM:
        dest = ins.operands[0].imm & 0xffffffff
        row["target"] = hex(dest)
        if dest in dec:
            row["text"] = dec[dest]
    return row


def supplement(image, trace, dec, head):
    seen, calls, issues = trace.cfg(head)
    rows = [instruction(image, trace, dec, x) for x in sorted(seen)]
    rows = [r for r in rows if r]
    data = {"head": hex(head), "entry_bytes": image.read(head, 24).hex(),
            "coverage": "bounded direct-branch CFG; indirect branches unresolved; predicates not folded",
            "issues": issues, "calls": calls, "rows": rows}
    save(f"capstone_supplements/cfg_{head:08x}.json", data)
    p = WORK / f"capstone_supplements/cfg_{head:08x}.asm"
    p.write_text("\n".join(r["va"]+" "+r["bytes"]+" "+r["asm"]+
                          (" ; "+json.dumps(r["text"], ensure_ascii=True) if "text" in r else "")
                          for r in rows)+"\n", encoding="utf-8")
    return data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--head", type=lambda x: int(x, 0))
    ap.add_argument("--range", nargs=2, type=lambda x: int(x, 0))
    ap.add_argument("--collect", action="store_true")
    args = ap.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    baseline()
    assert sha(TARGET) == SHA
    image = FileBackedImage(TARGET)
    trace = Trace(image)
    cat = load(OUT / "recovered_strings_with_bss.json")
    dec = {int(r["decoder_va"],16): display_text(int(r["decoder_va"],16),r["decoded_string"])
           for r in cat["records"] if r.get("decoded_string") is not None}
    if args.head:
        data = supplement(image, trace, dec, args.head)
        print(json.dumps({k:v for k,v in data.items() if k!="rows"} |
                         {"strings":[r for r in data["rows"] if "text" in r]}, ensure_ascii=True))
        return
    if args.range:
        lo, hi = args.range
        rows = []
        for ins in trace.md.disasm(image.read(lo, hi-lo), lo):
            rows.append(instruction(image, trace, dec, ins.address))
        save(f"capstone_supplements/linear_{lo:08x}_{hi:08x}.json",
             {"start":hex(lo),"end":hex(hi),"coverage":"linear decode; start may be interior; no reachability claim",
              "rows": rows})
        print(json.dumps(rows, ensure_ascii=True))
        return
    old = {int(r["decoder_va"],16):r.get("groups",[]) for r in
           load(OUT / "layer3_string_catalog.json")["all_records"]}
    records = []
    for r in cat["records"]:
        if not isinstance(r.get("decoded_string"), str):
            continue
        va = int(r["decoder_va"], 16)
        records.append({"decoder_va": hex(va), "callers_in_text":r.get("callers_in_text",[]),
                        "decoded_string":dec[va], "redacted":va in SENSITIVE_DECODERS,
                        "group":category(va, r["decoded_string"],old.get(va,[])),
                        "classification_authority":"literal/decoder range/prior context heuristic; exclusive primary category"})
    assert len(records) == 2843
    save("layer3_string_catalog.json", {"source_sha256":sha(OUT/"recovered_strings_with_bss.json"),
         "count":len(records),"group_counts":dict(Counter(r["group"] for r in records)),
         "records":records,"mpk_entry_names_source_sha256":sha(OUT/"mpk_entry_names.json")})
    src = sources()
    save("reused_sources.json", src)
    valid = {int(r["va"],16):r for r in sorted(src,key=lambda r:r["bytes"],reverse=True)}
    roots = {k:set(v) for k,v in ROOTS.items()}
    selected = [r for r in records if int(r["decoder_va"],16) in MPK or
                re.search(r"redsocks|proxy_sh|patchelf|ghostengine|login\.apk|PluginTab|TPStoreTab|SellItemTab|listFriend",r["decoded_string"],re.I)]
    refs = []
    for r in selected:
        dva = int(r["decoder_va"],16)
        group = "C" if re.search(r"PluginTab|TPStoreTab|SellItemTab|listFriend",r["decoded_string"],re.I) else "A"
        for site in trace.calls.get(dva,[]):
            owner, reach, issues = trace.owner(site)
            refs.append({"decoder_va":hex(dva),"text":r["decoded_string"],"callsite":hex(site),
                         "bytes":image.read(site,5).hex(),"owner":hex(owner) if owner else None,
                         "cfg_reaches_callsite":reach,"issues":issues,"cluster":group})
            if owner and reach:
                roots[group].add(owner)
    save("decoder_callers.json", refs)
    clusters = {}
    for name, heads in roots.items():
        functions = []
        for h in sorted(heads):
            d = supplement(image, trace, dec, h)
            functions.append({"va":hex(h),"reused":valid.get(h), "issues":d["issues"],
                              "calls":d["calls"],"instruction_count":len(d["rows"]),
                              "indirect_sites":[r for r in d["rows"] if
                                 (r["asm"].startswith(("call ","jmp ")) and "target" not in r
                                  and "[" in r["asm"])]})
        clusters[name] = functions
    # All direct calls from the deployment root; do not claim computed-call completeness.
    rootdata = load(WORK/"capstone_supplements/cfg_00be75d0.json")
    closure = []
    for dest in sorted({int(c["target_va"],16) for c in rootdata["calls"]}):
        closure.append({"va":hex(dest),"decoder":dest in dec,"reused":valid.get(dest),
                        "in_text":trace.lo<=dest<trace.hi,
                        "selection":"decoder" if dest in dec else "review product/helper boundary before exporting"})
    save("layer3b_seeds.json",{"clusters":clusters,"deployment_direct_callees":closure,
          "limits":["E8 scan candidates are CFG-qualified separately.",
                    "Computed calls and jump tables need explicit target-table evidence; no complete indirect call graph claimed.",
                    "Library/general helpers are kept as boundary evidence, not automatically exported as product seeds."]})
    print(json.dumps({"catalog":len(records),"groups":dict(Counter(r["group"] for r in records)),
                      "roots":{k:len(v) for k,v in roots.items()},
                      "missing":[{"cluster":k,"va":f["va"],"instructions":f["instruction_count"]}
                                 for k,v in clusters.items() for f in v if not f["reused"]],
                      "direct_nondecoder_missing":[c["va"] for c in closure
                                                   if not c["decoder"] and not c["reused"]]},
                     ensure_ascii=True,indent=2))


if __name__ == "__main__":
    main()
