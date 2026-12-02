"""Validate the delivered static evidence and record explicit coverage limits."""
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace" / "Mobot-layer4-analysis"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    checks = []

    def check(name, passed, details=None):
        checks.append({"check": name, "passed": bool(passed), "details": details})

    original = ROOT / "workspace" / "AutoKHT-analysis"
    extraction = json.loads((original / "mpk_extraction_manifest.json").read_text(encoding="utf-8"))
    source_rows = extraction["entries"]
    check("all_16_source_payloads_still_match_manifest", all(
        digest(original / "mpk_extracted" / e["output_file"]) == e["output_sha256"] for e in source_rows))
    by_index = {e["index"]: e for e in source_rows}
    for index, name in ((0, "libhotgirl-x86.so"), (1, "entry_01"),
                        (4, "libghostengine.so"), (6, "login.apk")):
        check("copy_hash_" + name, digest(OUT / "elf_copies" / name) == by_index[index]["output_sha256"])
    for index in (9, 10, 11, 12):
        name = by_index[index]["output_file"]
        check("verbatim_config_" + name, (OUT / "configs" / name).read_bytes()
              == (original / "mpk_extracted" / name).read_bytes())
    dex = json.loads((OUT / "dex_analysis.json").read_text(encoding="utf-8"))
    for item in dex["dex"]:
        validation = item["integrity"]
        for key, value in validation.items():
            if isinstance(value, bool):
                check("dex_" + key, value)
    native = json.loads((OUT / "native_analysis.json").read_text(encoding="utf-8"))
    for fn in native["exports"]:
        check("capstone_symbol_extent_" + fn["name"],
              fn["symbol_size"] == fn["decoded_bytes"],
              {"symbol_size": fn["symbol_size"], "decoded_bytes": fn["decoded_bytes"]})
    check("bss_not_treated_as_file_bytes", all(
        s["file_bytes"] == 0 and s["entropy"] is None
        for s in native["sections"] if s["type"] == 8))
    check("jni_layout_matches_six_preload_declarations",
          {r["name"] for r in native["jni_table_candidates"]} ==
          {"GetAutoCheck", "GetLoginMethod", "GetLoginUsername",
           "GetLoginPassword", "UpdateMainLoop", "Log"})
    valid_runs = []
    selected_names = ("hotgirl_corrected", "jni_callbacks", "entry01_main",
                      "entry01_archive", "entry01_fileops", "ghost_corrected")
    for name in selected_names:
        receipts = list((OUT / "decompiled" / name).rglob("adapter_receipt.json"))
        check("adapter_receipt_present_" + name, len(receipts) == 1)
        if not receipts:
            continue
        receipt = json.loads(receipts[0].read_text(encoding="utf-8"))
        index_path = Path(receipt["index"])
        idx = json.loads(index_path.read_text(encoding="utf-8"))
        check("selected_exports_" + name, receipt["ok"]
              and not idx.get("unresolved_selectors")
              and idx.get("failed") == 0,
              {"image_base": idx["image_base"], "emitted": idx["emitted"]})
        check("output_boundary_" + name, index_path.resolve().is_relative_to(OUT.resolve()))
        valid_runs.append({
            "name": name, "index": str(index_path), "image_base": idx["image_base"],
            "emitted": idx["emitted"],
            "auto_analysis_completed": receipt.get("auto_analysis_completed"),
            "whole_program_recovery": False,
        })
    for name in ("inspect_android_agent.py", "inspect_mobot_dex.py", "inspect_mobot_native.py",
                 "inspect_agent_loaders.py", "export_android_agent_c.py", "write_layer4_report.py",
                 "validate_layer4_analysis.py"):
        path = ROOT / "scripts" / name
        try:
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            check("script_syntax_" + name, True)
        except (SyntaxError, OSError) as exc:
            check("script_syntax_" + name, False, str(exc))
    report = (OUT / "LAYER4_ANDROID_AGENT.md").read_text(encoding="utf-8")
    check("report_preserves_partial_recovery_limit",
          "chưa khôi phục đầy đủ" in report and "auto_analysis_completed=false" in report)
    check("wrong_coordinate_export_marked_rejected",
          (OUT / "decompiled" / "hotgirl" / "INVALID_SELECTORS.md").is_file())
    result = {
        "all_checks_passed": all(c["passed"] for c in checks),
        "checks": checks, "valid_ghidra_runs": valid_runs,
        "scope": "validation of recorded static evidence; no target execution",
        "business_logic_recovery": "partial; complete game task state machine not established",
    }
    (OUT / "validation.json").write_text(json.dumps(result, indent=2, ensure_ascii=True), encoding="utf-8")
    print(json.dumps({"all_checks_passed": result["all_checks_passed"],
                      "check_count": len(checks), "valid_ghidra_runs": valid_runs}, indent=2))
    return 0 if result["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
