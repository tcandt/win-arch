"""Build reviewable static evidence for DEVICE_AND_TASKS_SPEC_L3."""
import json
from pathlib import Path
import re
import shutil
import struct

from extend_device_tasks_l3 import (
    ROOT, OUT, WORK, TARGET, context, load, save, digest, instructions, asm_output,
)
from collect_device_tasks_l3 import DEVICE

RUNS = ["AutoKHT.exe-0ddf1760-owxsj84e", "AutoKHT.exe-0ddf1760-re13jqee",
        "AutoKHT.exe-0ddf1760-vockr3r6"]
GETTERS = {
    0x6d1048: ("signed integer conversion", 0),
    0x6d10bc: ("unsigned integer conversion", 0),
    0x6d11fe: ("boolean conversion", False),
    0x6d0ff4: ("signed integer conversion with explicit argument", "inspect push/caller"),
    0x6d1050: ("unsigned integer conversion with explicit argument", "inspect push/caller"),
    0x6d1180: ("boolean conversion with explicit argument", "inspect push/caller"),
    0x6d1206: ("string getter", "not established"),
    0x6d178c: ("object/reference accessor", "parent guard must be reviewed"),
    0x6d17a0: ("array/reference accessor", "parent guard must be reviewed"),
}


def main():
    image, trace, dec = context()
    source_rows = load(OUT / "layer3_source_evidence.json")["sources"]
    reused = []
    for va in DEVICE:
        matches = [r for r in source_rows
                   if Path(r["source"]).name.startswith(f"{va:08x}_")]
        assert len(matches) == 1, hex(va)
        row = matches[0]
        path = OUT / row["source"]
        assert digest(path) == row["sha256"]
        target = OUT / "layer3_device_tasks_decompiled/reused" / path.name
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            assert digest(target) == digest(path)
        else:
            shutil.copyfile(path, target)
        reused.append({"va": hex(va), "original": row["source"], "sha256": digest(path),
                       "copy": target.relative_to(OUT).as_posix(), "warnings": row["warnings"]})
        seen, _, issues = trace.cfg(va)
        rows = [instructions(image, trace, dec, pc, pc+15)[0] for pc in sorted(seen)]
        asm_output(f"device_cfg_{va:08x}", rows)
        reused[-1]["CFG_issues"] = issues
        reused[-1]["CFG_instructions"] = len(rows)
    save(WORK / "reused_device_sources.json", reused)

    # The numeric ID is written to the same stack record, before vector insertion.
    rows = load(WORK / "cfg_00582340.json")
    names = []
    recent = []
    for idx, row in enumerate(rows):
        if "text" in row:
            recent.append(row)
        match = re.fullmatch(r"mov dword ptr \[ebp - 0x1b4\], (0x[0-9a-f]+)", row["asm"])
        if not match:
            continue
        task_id = int(match[1], 16)
        assert 2000 <= task_id <= 2100
        name = recent[-1]
        names.append({"activity_id": task_id, "label": name["text"],
                      "label_callsite": name["va"], "decoder_va": name["target"],
                      "id_store": row, "nearby_instructions": rows[max(0,idx-12):idx+4],
                      "authority": "same 0x198-byte record, label copy then immediate ID store"})
        recent = []
    assert len(names) == 20
    save(WORK / "activity_identity.json", names)

    # Linear coverage includes regions omitted by the old Ghidra body inventory.
    # These windows bind bytes and decoder calls, not source-level nested paths.
    all_schema = []
    for start, end in ((0x42b730, 0x433b77), (0x436eb0, 0x43f306)):
        rows = instructions(image, trace, dec, start, end)
        asm_output(f"schema_full_{start:08x}", rows)
        for idx, row in enumerate(rows):
            if "text" not in row:
                continue
            next_idx = next((k for k in range(idx+1,min(idx+110,len(rows))) if "text" in rows[k]),
                            min(idx+110,len(rows)))
            window = rows[idx:next_idx]
            getters = []
            for wi, ins in enumerate(window):
                dest = int(ins.get("target", "0"), 16)
                if dest in GETTERS:
                    kind, fallback = GETTERS[dest]
                    if dest in (0x6d0ff4, 0x6d1050, 0x6d1180):
                        prior = window[max(0,wi-3):wi]
                        pushed = [p for p in prior if re.fullmatch(r"push -?(?:0x[0-9a-f]+|[0-9]+)",p["asm"])]
                        if len(pushed) == 1:
                            fallback = int(pushed[0]["asm"].split()[1], 0)
                            if dest == 0x6d1180:
                                fallback = bool(fallback)
                    getters.append({"site": ins["va"], "getter": hex(dest),
                                    "conversion": kind, "scalar_fallback_when_invoked": fallback})
            all_schema.append({"function": hex(start), "key_literal": row["text"],
                               "decoder_va": row["target"], "decoder_callsite": row["va"],
                               "accessors": getters, "instructions": window,
                               "path_authority": "literal only; use config tree/dispatch table for path",
                               "missing_parent_behavior": "guard-dependent; no global default inferred"})
    save(WORK / "schema_accessor_evidence.json", all_schema)
    lines = ["# Schema conversion and scalar fallback evidence", "",
             "Fallback applies only if the enclosing branch invokes the accessor.",
             "Missing parent objects can preserve constructed state. Repeated keys require path review.", "",
             "| Function | Key | Decoder call | Getter site | Conversion | Scalar fallback |",
             "|---|---|---|---|---|---|"]
    for row in all_schema:
        if row["function"] != "0x42b730":
            continue
        for getter in row["accessors"]:
            lines.append(f"| `{row['function']}` | `{row['key_literal']}` | `{row['decoder_callsite']}` | "
                         f"`{getter['site']}` | {getter['conversion']} | "
                         f"`{json.dumps(getter['scalar_fallback_when_invoked'])}` |")
    (WORK / "SCHEMA_DEFAULTS.md").write_text("\n".join(lines)+"\n",encoding="utf-8")

    tables = load(WORK / "activity_dispatch_tables.json")
    by_id = {r["activity_id"]: r for r in names}
    configs = load(WORK / "activity_schemas_by_id.json")
    contract = []
    for task_id in sorted(set(by_id) | {2018,2100}):
        row = {"activity_id": task_id, "identity": by_id.get(task_id),
               "saved_schemas": [s for s in configs if s["activity_id"] == task_id],
               "reader": next((t for t in tables if t["activity_id"] == task_id and
                               t["table_va"] == "0x13402a0"), None),
               "writer": next((t for t in tables if t["activity_id"] == task_id and
                               t["table_va"] == "0x1340304"), None)}
        contract.append(row)
    save(WORK / "activity_contracts.json", contract)
    lines = ["# Activity dispatch evidence", "",
             "Literal reachability can include shared blocks. Conditions are not folded.", "",
             "| ID | Label in initializer | Reader target | Writer target | Saved keys |",
             "|---|---|---|---|---|"]
    for row in contract:
        saved = next(iter(row["saved_schemas"]), None)
        keys = ", ".join(n["path"] for n in saved["nodes"] if n["path"]) if saved else "not observed"
        label = row["identity"]["label"] if row["identity"] else "unresolved initializer label"
        reader = row["reader"]["target"] if row["reader"] else "-"
        writer = row["writer"]["target"] if row["writer"] else "-"
        lines.append(f"| {row['activity_id']} | {label} | `{reader}` | `{writer}` | {keys} |")
    (WORK / "ACTIVITY_DISPATCH.md").write_text("\n".join(lines)+"\n", encoding="utf-8")

    # Resolve only constants used by reviewed code; never evaluate target code.
    bss = load(OUT / "bss_recovery/constants.json")
    overlay = bss.get("bytes", bss.get("overlay", bss))
    if isinstance(overlay, dict) and "0x1502770" not in overlay:
        candidates = [v for v in bss.values() if isinstance(v,dict) and "0x1502770" in v]
        if candidates:
            overlay = candidates[0]
    globals_used = {}
    for start, end in ((0x1502770,0x1502790),(0x1500f7c,0x1500f94),
                       (0x1501420,0x1501438)):
        for va in range(start,end,4):
            values = [overlay.get(hex(va+i)) for i in range(4)]
            if all(isinstance(v,dict) and "value" in v for v in values):
                globals_used[hex(va)] = struct.unpack("<I",bytes(v["value"] for v in values))[0]
    save(WORK / "reviewed_bss_uint32.json", globals_used)
    rodata = {}
    for va, size in ((0x1345d48,4),(0x1340100,0x130),(0x134cea0,0x120)):
        raw = image.read(va,size)
        rodata[hex(va)] = {"hex": raw.hex(), "sha256": __import__("hashlib").sha256(raw).hexdigest(),
                             "float32": struct.unpack("<f",raw)[0] if size==4 else None}
    save(WORK / "reviewed_rodata.json", rodata)
    index = ["# Device and task source index", "",
             "All sources are Ghidra approximations; original bytes and warnings take precedence.", "",
             "## New MCP exports (15 seeds)", ""]
    for run in RUNS:
        base = OUT / "layer3_device_tasks_decompiled" / run
        idx = load(base / "source/index.json")
        index += [f"### {run}", "",
                  f"Attempted {idx['attempted']}; emitted {idx['emitted']}; failed {idx['failed']}.",
                  f"Receipt: `{(base / 'export.json').as_posix()}`.", ""]
        for row in load(WORK / ("export_" + run + ".json")):
            path = OUT / row["source"]
            annotated = OUT / row["annotated"]
            body = path.read_text(encoding="utf-8")
            warnings = [line.strip() for line in body.splitlines() if "WARNING:" in line]
            index += [f"- [{path.name}]({path.as_posix()}): SHA-256 `{row['sha256']}`; "
                      f"[annotated]({annotated.as_posix()}); {len(row['references'])} literal references."]
            if warnings:
                index.append("  Warning: " + " ".join(warnings).replace("*/", "") + ".")
        index.append("")
    index += ["## Reused device C and Capstone", ""]
    for row in reused:
        path = OUT / row["copy"]
        asm = WORK / f"device_cfg_{int(row['va'],16):08x}.asm"
        index += [f"- `{row['va']}`: [{path.name}]({path.as_posix()}), "
                  f"[ASM]({asm.as_posix()}); SHA-256 `{row['sha256']}`; "
                  f"{row['CFG_instructions']} bounded CFG instructions; "
                  f"{len(row['CFG_issues'])} reported CFG limitations."]
    index += ["", "## Byte windows and schema", ""]
    for name in ("schema_full_0042b730.asm", "schema_full_00436eb0.asm",
                 "cfg_00582340.asm", "cfg_00b139b0.asm", "cfg_004bab90.asm",
                 "range_006d22d0_006d2380.asm", "ACTIVITY_SCHEMAS.md",
                 "SCHEMA_DEFAULTS.md", "ACTIVITY_DISPATCH.md"):
        path = WORK / name
        assert path.exists(), name
        index.append(f"- [{name}]({path.as_posix()}): SHA-256 `{digest(path)}`.")
    index += ["", "CFG ownership is inferred from bounded traversal and padded prologues, not debug symbols.",
              "Linear windows retain all decoded rows, including unreachable/ambiguous byte interpretations.",
              "Dispatch table targets and per-case traversals are separate evidence from linear windows.", ""]
    (WORK / "DEVICE_TASKS_SOURCE_INDEX.md").write_text("\n".join(index), encoding="utf-8")
    print(json.dumps({"reused_device_functions":len(reused),"identified_activities":len(names),
                      "schema_literal_calls":len(all_schema),"new_seed_count":15,
                      "BSS_values":globals_used}, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
