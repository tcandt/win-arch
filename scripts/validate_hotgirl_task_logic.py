"""Validate the saved static-analysis artifacts without executing target code."""
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from resolve_hotgirl_pic import BASE, EXPECTED, save


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    out=BASE/"deep_static"
    def read(name):
        return json.loads((out/name).read_text(encoding="utf8"))
    overlay=read("hotgirl_bss_overlay.json")
    cat=read("hotgirl_strings_catalog.json")
    checks=read("hotgirl_strings_checks.json")
    init=read("pic_unicorn_checks.json")
    data=read("hotgirl_data_map.json")
    task=read("task_architecture_evidence.json")
    manifest=read("task_decompile_manifest.json")
    receipt=json.loads((BASE/"decompiled_tasks/adapter_receipt.json").read_text(encoding="utf8"))
    tests={}
    tests["input_artifact_unchanged"]=digest(BASE/"elf_copies/libhotgirl-x86.so")==EXPECTED
    tests["overlay_subject_matches"]=overlay["sha256"]==EXPECTED
    tests["catalog_subject_matches"]=cat["sha256"]==EXPECTED
    tests["catalog_uses_current_overlay"]=cat["overlay_sha256"]==digest(out/"hotgirl_bss_overlay.json")
    tests["checks_use_current_catalog"]=checks["catalog_sha256"]==digest(out/"hotgirl_strings_catalog.json")
    tests["checks_use_current_overlay"]=checks["overlay_sha256"]==cat["overlay_sha256"]
    tests["data_uses_current_catalog"]=data["fnv_source_coverage"]["catalog_sha256"]==checks["catalog_sha256"]
    tests["data_uses_current_overlay"]=data["initializer_data_writes"]["overlay_sha256"]==cat["overlay_sha256"]
    tests["task_uses_current_catalog"]=task["recovered_catalog_search"]["catalog_sha256"]==checks["catalog_sha256"]
    tests["annotation_uses_current_catalog"]=manifest["catalog_sha256"]==checks["catalog_sha256"]
    tests["three_initializer_checks"]=len(init["checks"])==3 and all(r["passed"] for r in init["checks"])
    tests["three_decoder_checks"]=len(checks["checks"])==3 and checks["passed"]
    tests["catalog_checksums_all_equal"]=all(
        r["checksum_comparisons"] and
        all(c["values"]==[r["fnv1a"],r["fnv1a"]] for c in r["checksum_comparisons"])
        and r["hash_iterations"]==r["bytes"] for r in cat["strings"])
    tests["expected_marker_inventory"]=cat["fnv_basis_markers"]==419
    tests["catalog_unique_functions"]=len({r["decoder"] for r in cat["strings"]})==len(cat["strings"])==414
    tests["overlay_partition_exact"]=len(overlay["bss_overlay"])+len(overlay["data_overlay"])==len(overlay["overlay"])
    tests["overlay_no_conflicts"]=not overlay["conflicts"]
    tests["data_partition_exact"]=sum(data["partition_including_initializers"]["categories"].values())==data["data_section"]["size"]
    tests["source_reads_bounded"]=data["fnv_source_coverage"]["unique_statically_read_source_bytes"]<=data["fnv_source_coverage"]["union_extent_bytes_upper_bound"]
    tests["no_valid_MPK_at_matches"]=all(not r["known_MPK_profile_valid"] for r in data["mpk_matches_whole_elf"])
    tests["25_selected_C_exports"]=manifest["function_count"]==len(manifest["functions"])==25 and receipt["ok"]
    tests["source_annotation_hashes"]=all(digest(BASE/r["raw_file"])==r["raw_sha256"] and
                                         digest(BASE/r["annotated_file"])==r["annotated_sha256"]
                                         for r in manifest["functions"])
    tests["address_coordinates"]=all(int(r["ghidra_va"],16)-int(r["elf_va"],16)==0x10000 for r in manifest["functions"])
    tests["update_main_loop_FDE_complete"]=task["update_main_loop"]["range_bytes"]==0x544 and task["update_main_loop"]["instruction_count"]==460
    tests["report_present"]=(BASE/"LAYER4_TASK_LOGIC_REPORT.md").exists()
    tests["report_declares_unknowns"]="chưa" in (BASE/"LAYER4_TASK_LOGIC_REPORT.md").read_text(encoding="utf8").lower()
    paths=[out/name for name in (
        "hotgirl_bss_overlay.json","hotgirl_strings_catalog.json","hotgirl_strings_checks.json",
        "pic_bss_checks.json","pic_unicorn_checks.json","hotgirl_data_map.json",
        "hotgirl_initializer_strings.json","task_architecture_evidence.json","task_decompile_manifest.json")]
    result={"tests":tests,"passed":all(tests.values()),
            "artifact_hashes":{p.relative_to(BASE).as_posix():digest(p) for p in paths},
            "report_sha256":digest(BASE/"LAYER4_TASK_LOGIC_REPORT.md"),
            "limitations":["Ghidra whole-image auto-analysis incomplete at 240 seconds.",
                           "Bias-zero conditional static constants do not establish runtime initialization or ASLR invariance.",
                           "Majority of .data and concrete task FSM transitions remain unresolved.",
                           "Requested WinArch emulator refused ELF; local Unicorn receipts are separate."],
            "payload_entrypoint_executed":False}
    save(out/"task_logic_validation.json",result)
    print(json.dumps({"passed":result["passed"],"checks":len(tests),
                      "failed":[k for k,v in tests.items() if not v]},indent=2))
    if not result["passed"]:raise SystemExit(1)


if __name__=="__main__":
    main()
