"""Offline, byte-bound supplements for the PC device/task specification."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct

from capstone.x86 import X86_OP_IMM
from annotate_layer3 import display_text
from collect_device_tasks_l3 import schema_nodes
from recover_autokht_strings import FileBackedImage
from trace_layer3_callers import Trace

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/AutoKHT-analysis"
WORK = OUT / "device_tasks_evidence"
TARGET = ROOT / "targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65/AutoKHT.exe"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=True, indent=2), encoding="utf-8")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def context():
    image = FileBackedImage(TARGET)
    assert digest(TARGET) == load(WORK / "baseline.json")["target_sha256"]
    trace = Trace(image)
    dec = {int(r["decoder_va"], 16): display_text(int(r["decoder_va"], 16), r["decoded_string"])
           for r in load(OUT / "recovered_strings_with_bss.json")["records"]
           if r.get("decoded_string") is not None}
    return image, trace, dec


def instructions(image, trace, dec, start, end):
    rows = []
    for ins in trace.md.disasm(image.read(start, end-start), start):
        row = {"va": hex(ins.address), "bytes": ins.bytes.hex(),
               "asm": ins.mnemonic + " " + ins.op_str}
        if ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM:
            dest = ins.operands[0].imm & 0xffffffff
            row["target"] = hex(dest)
            if dest in dec:
                row["text"] = dec[dest]
        rows.append(row)
    return rows


def asm_output(name, rows):
    save(WORK / (name + ".json"), rows)
    (WORK / (name + ".asm")).write_text("\n".join(
        r["va"] + " " + r["bytes"] + " " + r["asm"] +
        (" ; " + json.dumps(r["text"], ensure_ascii=True) if "text" in r else "")
        for r in rows) + "\n", encoding="utf-8")


def copy_run(run):
    source = ROOT / "dist/workspace/workspace/AutoKHT-analysis/layer3_device_tasks_decompiled" / run
    dest = OUT / "layer3_device_tasks_decompiled" / run
    for path in source.rglob("*"):
        if not path.is_file() or "ghidra-state" in path.parts or "projects" in path.parts:
            continue
        target = dest / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            assert target.read_bytes() == path.read_bytes()
        else:
            shutil.copyfile(path, target)
    dec = {int(r["decoder_va"], 16): r["decoded_string"] for r in
           load(OUT / "recovered_strings_with_bss.json")["records"]
           if r.get("checksum_verified") and r.get("decoded_string") is not None}
    evidence = []
    for path in (dest / "source").rglob("*.c"):
        lines, refs = [], []
        for num, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for m in re.finditer(r"\b(?:thunk_)?FUN_([a-fA-F0-9]{8})\s*\(", line):
                va = int(m.group(1), 16)
                if va in dec:
                    text = display_text(va, dec[va])
                    lines.append("/* decoder " + hex(va) + ": " +
                                 json.dumps(text, ensure_ascii=True).replace("*/", "* /") + " */")
                    refs.append({"original_line": num, "decoder_va": hex(va), "text": text})
            lines.append(line)
        target = OUT / "layer3_annotated/layer3_device_tasks_decompiled" / run / path.relative_to(dest / "source")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        evidence.append({"source": path.relative_to(OUT).as_posix(), "sha256": digest(path),
                         "annotated": target.relative_to(OUT).as_posix(), "references": refs})
    save(WORK / ("export_" + run + ".json"), evidence)
    print(json.dumps({"run": run, "C_files": len(evidence)}))


def activity_schema():
    results = []
    for config in load(OUT / "configs_redacted.json"):
        if not config["path"].startswith("Settings/Accounts"):
            continue
        path = TARGET.parent / config["path"]
        assert digest(path) == config["sha256"]
        for ai, account in enumerate(load(path)):
            for activity in account.get("gameInfo", {}).get("activityTab", {}).get("activities", []):
                nodes = schema_nodes(activity.get("config"), "")
                results.append({"source": config["path"], "source_sha256": config["sha256"],
                                "account_index": ai, "activity_id": activity.get("id"),
                                "nodes": [{**n, "types": sorted(n["types"]),
                                           "default": "unknown; observed value is not a default"}
                                          for n in nodes.values()]})
    save(WORK / "activity_schemas_by_id.json", results)
    lines = ["# Activity schemas by observed numeric ID", "",
             "Keys/types only. No saved account values. Defaults require code evidence.", ""]
    for row in results:
        lines += [f"## {row['activity_id']} ({row['source']}, record {row['account_index']})", "",
                  "| Config pointer | Observed type |", "|---|---|"]
        lines += [f"| `{n['path'] or '/'}` | {', '.join(n['types'])} |" for n in row["nodes"]]
        lines.append("")
    (WORK / "ACTIVITY_SCHEMAS.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"activity_schema_records": len(results)}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run")
    parser.add_argument("--head", type=lambda x: int(x, 0))
    parser.add_argument("--range", nargs=2, type=lambda x: int(x, 0))
    parser.add_argument("--collect", action="store_true")
    parser.add_argument("--discover", action="store_true")
    args = parser.parse_args()
    if args.run:
        copy_run(args.run)
        return
    image, trace, dec = context()
    if args.discover:
        windows = []
        for site in trace.calls.get(0x40a4b0, []):
            rows = instructions(image, trace, dec, site, site+180)
            if any(re.search(r"\[eax \+ 0x(?:14|10|20)\]", r["asm"]) for r in rows[:15]):
                owner, reached, _ = trace.owner(site)
                windows.append({"site": hex(site), "owner": hex(owner), "CFG": reached, "rows": rows})
        save(WORK / "appconfig_consumer_windows.json", windows)
        print(json.dumps(windows, ensure_ascii=True, indent=2))
        tables = []
        for table, count, lo, hi in ((0x13402a0, 25, 0x42e7b0, 0x4314fb),
                                    (0x1340304, 101, 0x439ffb, 0x43d488)):
            raw = image.read(table, count*4)
            targets = struct.unpack("<" + "I"*count, raw)
            for idx, target in enumerate(targets):
                rows, todo, seen, issues = [], [target], set(), []
                while todo and len(seen) < 6000:
                    pc = todo.pop()
                    while lo <= pc < hi and pc not in seen:
                        ins = next(trace.md.disasm(image.read(pc, 15), pc, count=1), None)
                        if ins is None:
                            issues.append(hex(pc))
                            break
                        seen.add(pc)
                        row = instructions(image, trace, dec, pc, pc+15)[0]
                        rows.append(row)
                        if ins.mnemonic.startswith("j"):
                            if ins.operands[0].type == X86_OP_IMM:
                                todo.append(ins.operands[0].imm & 0xffffffff)
                            else:
                                issues.append("computed jump " + hex(pc))
                            if ins.mnemonic == "jmp":
                                break
                        if ins.mnemonic in ("ret", "int3", "ud2"):
                            break
                        pc += ins.size
                tables.append({"table_va": hex(table), "index": idx, "activity_id": 2000+idx,
                               "target": hex(target), "rows": sorted(rows, key=lambda r: int(r["va"],16)),
                               "issues": issues, "coverage": "bounded direct branch traversal; predicates not folded"})
        save(WORK / "activity_dispatch_tables.json", tables)
        for t in tables:
            if t["rows"]:
                print(json.dumps({k:v for k,v in t.items() if k!="rows"} |
                      {"strings": [r["text"] for r in t["rows"] if "text" in r]}, ensure_ascii=True))
        return
    if args.range:
        start, end = args.range
        rows = instructions(image, trace, dec, start, end)
        asm_output(f"range_{start:08x}_{end:08x}", rows)
        for row in rows:
            print(row["va"], row["asm"], json.dumps(row.get("text", ""), ensure_ascii=True))
        return
    if args.head:
        seen, calls, issues = trace.cfg(args.head)
        rows = []
        for va in sorted(seen):
            rows += instructions(image, trace, dec, va, va+15)[:1]
        asm_output(f"cfg_{args.head:08x}", rows)
        callers = []
        for site in trace.calls.get(args.head, []):
            head, reached, _ = trace.owner(site)
            callers.append({"site": hex(site), "owner": hex(head) if head else None, "CFG": reached})
        print(json.dumps({"head": hex(args.head), "instructions": len(rows), "issues": issues,
                          "callers": callers, "calls": [r for r in rows if "target" in r]},
                         ensure_ascii=True, indent=2))
        return
    if args.collect:
        activity_schema()
        for start, end in ((0x42e7b0, 0x431d99), (0x439ffb, 0x43d488)):
            rows = instructions(image, trace, dec, start, end)
            asm_output(f"dispatch_gap_{start:08x}_{end:08x}", rows)
            calls = [r for r in rows if "text" in r]
            compares = [r for r in rows if r["asm"].startswith("cmp ") and
                        re.search(r"0x(?:7d|7e|7f|80|81|82|83)[0-9a-f]\b", r["asm"])]
            print(json.dumps({"range": [hex(start), hex(end)], "instructions": len(rows),
                              "compares": compares, "strings": calls}, ensure_ascii=True))
        values = struct.unpack("<" + "I"*29, image.read(0x1340100, 29*4))
        save(WORK / "model_default_rodata.json", {
            "range": ["0x1340100", "0x1340174"], "uint32": values,
            "sha256": hashlib.sha256(image.read(0x1340100, 29*4)).hexdigest()})


if __name__ == "__main__":
    main()
