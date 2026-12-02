"""Validate static Layer 3 evidence without executing any target code."""
import hashlib
import json
from pathlib import Path
import re
import struct

from annotate_layer3 import SENSITIVE_DECODERS
from recover_autokht_strings import FileBackedImage

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/AutoKHT-analysis"


def load(name):
    return json.loads((OUT/name).read_text(encoding="utf-8"))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    catalog = load("layer3_string_catalog.json")
    raw = load("recovered_strings_with_bss.json")
    image = FileBackedImage(Path(raw["target"]))
    assert sha(Path(raw["target"])) == raw["sha256"]
    text = next(s for s in image.pe.sections if s.Name.rstrip(b"\0") == b".text")
    low = image.base + text.VirtualAddress
    high = low + min(text.SizeOfRawData, text.Misc_VirtualSize)
    callers = load("layer3_callers.json")
    reaches = 0
    for row in callers["callers"]:
        site = int(row["call_site_va"],16)
        target = int(row["decoder_va"],16)
        binary = image.read(site,5)
        assert low <= site < high and binary[0] == 0xe8
        assert binary.hex() == row["call_bytes"]
        assert (site + 5 + struct.unpack_from("<i",binary,1)[0]) & 0xffffffff == target
        reaches += bool(row["cfg_reaches_callsite"])
    assert callers["mpk_caller_roots"] == ["0xbe75d0"]
    records = catalog["all_records"]
    assert len(records) == catalog["statistics"]["all_text_records"] == 2843
    assert sum(not r["groups"] for r in records) == len(catalog["unassigned_records"])
    for group, rows in catalog["groups"].items():
        assert len(rows) == catalog["statistics"]["group_counts_nonexclusive"][group]
        assert len(rows) == sum(group in r["groups"] for r in records)
    seeds = load("layer3_seeds.json")
    sources = load("layer3_source_evidence.json")
    assert len(seeds["attempts"]) == 95 and len(sources["sources"]) == 90
    assert sum(r["export_status"] == "unavailable" for r in seeds["attempts"]) == 5
    assert len(seeds["quarantined_seeds"]) == 2
    for row in sources["sources"]:
        assert sha(OUT/row["source"]) == row["sha256"]
        original = (OUT/row["source"]).read_text(encoding="utf-8").splitlines()
        annotated = (OUT/row["annotated"]).read_text(encoding="utf-8").splitlines()
        without_annotations = [line for line in annotated if not line.startswith("/* decoder ")]
        assert original == without_annotations,row["source"]
    raw_by_va = {int(r["decoder_va"],16):r for r in raw["records"]}
    new_outputs = [OUT/"LAYER3_EMULATOR_AND_TASKS.md", OUT/"LAYER3_SOURCE_INDEX.md"]
    new_outputs += list(OUT.glob("layer3*.json")) + list(OUT.glob("layer3*.txt"))
    new_outputs += list((OUT/"layer3_annotated").rglob("*.c"))
    for va in SENSITIVE_DECODERS:
        literal = raw_by_va[va]["decoded_string"]
        escaped = json.dumps(literal,ensure_ascii=True)[1:-1]
        for path in new_outputs:
            body = path.read_text(encoding="utf-8-sig")
            assert literal not in body and escaped not in body,("unredacted literal",path,hex(va))
    report = (OUT/"LAYER3_EMULATOR_AND_TASKS.md").read_text(encoding="utf-8")
    assert report.count("```") % 2 == 0
    assert "```mermaid\nsequenceDiagram" in report
    for va in (0xbe75d0,0x65a860,0x65ae20,0x65afc0,0x4f2ac0,0x4aabb0,0x4ef590,0x4f0480):
        assert f"0x{va:08x}" in report
    index = (OUT/"LAYER3_SOURCE_INDEX.md").read_text(encoding="utf-8")
    for link in re.findall(r"\]\(([^)]+)\)",index):
        assert Path(link).is_file(),link
    prior = load("mpk_recovery_validation.json")
    assert prior["all_originals_unchanged"] and prior["original_C_files_unchanged"] == 29
    result = {
        "target_sha256":raw["sha256"],"text_catalog_records":len(records),
        "call_instructions_verified_from_original_bytes":len(callers["callers"]),
        "call_rows_with_bounded_CFG_owner":reaches,
        "function_ownership_remains_heuristic":True,
        "C_files_unchanged_and_annotations_only":len(sources["sources"]),
        "seed_attempts":len(seeds["attempts"]),"fallbacks":5,
        "original_target_files_unchanged":len(prior["original_files"]),
        "earlier_C_files_unchanged":29,"sensitive_literals_redacted":len(SENSITIVE_DECODERS),
        "report_sha256":sha(OUT/"LAYER3_EMULATOR_AND_TASKS.md"),
        "checked_report_source_rows":len(load("layer3_report_sources.json")),
        "passed":True,
    }
    (OUT/"layer3_validation.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps(result,indent=2))


if __name__ == "__main__":
    main()
