"""Verify static evidence, provenance, redaction and unchanged user artifacts."""
import hashlib
import json
from pathlib import Path
import re
import struct

from annotate_layer3 import SENSITIVE_DECODERS
from extend_device_tasks_l3 import ROOT, OUT, WORK, TARGET, load, save, digest
from recover_autokht_strings import FileBackedImage


def main():
    baseline = load(WORK / "baseline.json")
    assert digest(TARGET) == baseline["target_sha256"]
    for relative, expected in baseline["C_original_hashes"].items():
        assert digest(OUT / relative) == expected, relative
    for relative, expected in baseline["protected_source_hashes"].items():
        assert digest(ROOT / relative) == expected, relative
    originals = load(OUT / "mpk_recovery_validation.json")["original_files"]
    for row in originals:
        assert digest(TARGET.parent / row["path"]) == row["sha256"], row["path"]
    image = FileBackedImage(TARGET)
    bytes_checked = 0
    for path in WORK.glob("*.json"):
        if path.name in ("baseline.json",):
            continue
        pending = [load(path)]
        while pending:
            value = pending.pop()
            if isinstance(value,list):
                pending.extend(value)
            elif isinstance(value,dict):
                pending.extend(value.values())
                if all(k in value for k in ("va","bytes","asm")):
                    raw = bytes.fromhex(value["bytes"])
                    address = int(value["va"],16)
                    assert image.read(address,len(raw)) == raw, (path,address)
                    bytes_checked += 1
                    if "target" in value and raw[0] == 0xe8:
                        assert (address+5+struct.unpack("<i",raw[1:5])[0]) & 0xffffffff == int(value["target"],16)
    for table in load(WORK / "activity_dispatch_tables.json"):
        at = int(table["table_va"],16) + table["index"]*4
        assert struct.unpack("<I",image.read(at,4))[0] == int(table["target"],16)
    names = load(WORK / "activity_identity.json")
    assert len(names) == len({r["activity_id"] for r in names}) == 20
    for row in names:
        raw = bytes.fromhex(row["id_store"]["bytes"])
        assert struct.unpack("<I",raw[-4:])[0] == row["activity_id"]
    schemas = load(WORK / "activity_schemas_by_id.json")
    assert len(schemas) == 40
    assert {r["activity_id"] for r in schemas} == {r["activity_id"] for r in names}
    export_rows = []
    seed_count = 0
    for manifest in WORK.glob("export_AutoKHT*.json"):
        rows = load(manifest)
        export_rows.extend(rows)
        run = manifest.stem.removeprefix("export_")
        index = load(OUT / "layer3_device_tasks_decompiled" / run / "source/index.json")
        seed_count += index["attempted"]
        assert index["attempted"] == index["emitted"] and index["failed"] == 0
        for row in rows:
            original = OUT / row["source"]
            annotated = OUT / row["annotated"]
            assert digest(original) == row["sha256"]
            stripped = [line for line in annotated.read_text(encoding="utf-8").splitlines()
                        if not line.startswith("/* decoder ")]
            assert stripped == original.read_text(encoding="utf-8").splitlines(), original
    assert seed_count == len(export_rows) == 15
    reused = load(WORK / "reused_device_sources.json")
    assert len(reused) == 13
    for row in reused:
        assert digest(OUT / row["original"]) == digest(OUT / row["copy"]) == row["sha256"]
    report = OUT / "DEVICE_AND_TASKS_SPEC_L3.md"
    text = report.read_text(encoding="utf-8")
    assert text.count("```") % 2 == 0
    assert "stateDiagram-v2" in text and "flowchart LR" in text
    for doc in (report, WORK / "DEVICE_TASKS_SOURCE_INDEX.md"):
        for link in re.findall(r"\]\(([^)]+)\)",doc.read_text(encoding="utf-8")):
            assert Path(link).is_file(), (doc,link)
    raw_catalog = load(OUT / "recovered_strings_with_bss.json")
    raw_by_va = {int(r["decoder_va"],16):r for r in raw_catalog["records"]}
    files = [report] + list(WORK.glob("*.json")) + list(WORK.glob("*.md")) + list(WORK.glob("*.asm"))
    files += list((OUT / "layer3_device_tasks_decompiled").rglob("*.c"))
    files += list((OUT / "layer3_annotated/layer3_device_tasks_decompiled").rglob("*.c"))
    for va in SENSITIVE_DECODERS:
        literal = raw_by_va[va]["decoded_string"]
        escaped = json.dumps(literal,ensure_ascii=True)[1:-1]
        for path in files:
            content = path.read_text(encoding="utf-8-sig")
            assert literal not in content and escaped not in content, (path,hex(va))
    result = {
        "passed": True, "target_sha256":digest(TARGET),
        "original_files_verified":len(originals),
        "prior_C_files_unchanged":len(baseline["C_original_hashes"]),
        "protected_src_files_unchanged":len(baseline["protected_source_hashes"]),
        "MCP_new_seed_count":seed_count, "new_C_files":len(export_rows),
        "reused_device_C_files":len(reused),
        "instruction_rows_byte_verified_including_repeated_windows":bytes_checked,
        "dispatch_table_slots_verified":len(load(WORK / "activity_dispatch_tables.json")),
        "identified_activity_records":len(names), "observed_activity_schemas":len(schemas),
        "schema_decoder_callsite_rows":len(load(WORK / "schema_accessor_evidence.json")),
        "redacted_authentication_decoders":len(SENSITIVE_DECODERS),
        "report_sha256":digest(report),
        "limits":["Byte equality is not proof of instruction-boundary or semantic completeness.",
                  "CFG remains bounded; no dynamic execution or Layer 4 write was performed."],
    }
    save(WORK / "device_tasks_validation.json",result)
    print(json.dumps(result,ensure_ascii=True,indent=2))


if __name__ == "__main__":
    main()
