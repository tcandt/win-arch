"""Join hash-bound RTTI/string inventory to an actual frozen Ghidra export."""
import hashlib
import json
from collections import Counter
from pathlib import Path
import re

import pefile
from winarch_mcp.adapters.ghidra import headless_analysis_completed

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/360Auto-full-src"


def load(path):
    return json.loads(path.read_text(encoding="utf8"))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    result = load(OUT / "validation/rtti/export-frozen.json")
    index_path = Path(result["index"])
    index = load(index_path)
    receipt = load(Path(result["report"]).parent / "analysis-options.json")
    provenance = result.get("execution_provenance")
    if provenance is None:
        provenance = load(OUT / "validation/rtti/export-executable.json")
        if Path(provenance["run_directory"]).resolve() != index_path.parent.parent.resolve():
            raise ValueError("Legacy export provenance belongs to another run.")
    observed_analysis_status = headless_analysis_completed(
        result, index_path.parent.parent / "stdout.log", index_path.parent.parent / "stderr.log")
    types = load(OUT / "rtti_classes.json")
    strings = load(OUT / "strings_catalog.json")
    seeds = load(OUT / "business_seeds.json")
    if len({result["sha256"], types["sha256"], strings["sha256"], seeds["sha256"],
            sha(Path(types["target"]))}) != 1:
        raise ValueError("Evidence refers to different artifact bytes.")
    pe = pefile.PE(types["target"], fast_load=True)
    checked_strings = 0
    redacted_strings = 0
    for string in strings["strings"]:
        if string["redacted"]:
            redacted_strings += 1
            continue
        encoded = string["value"].encode(
            "utf-16-le" if string["encoding"] == "utf-16-le" else "ascii")
        if pe.get_data(int(string["rva"], 0), len(encoded)) != encoded:
            raise ValueError(f"String bytes differ at {string['va']}")
        checked_strings += 1
    pe.close()
    exported = {
        int(row["address"], 16): str(index_path.parent / row["file"])
        for row in index["functions"] if row["status"] == "exported"
    }
    classes = []
    for source in types["classes"]:
        row = {k: source[k] for k in (
            "name", "mangled_name", "type_descriptor_va", "classification",
            "library_indicators", "locators")}
        row["vftables"] = []
        for table in source["vftables"]:
            row["vftables"].append({
                **table, "methods": [
                    {**method, "pseudocode_file": exported.get(int(method["va"], 16)),
                     "mapping_authority": "exact_entry_address_only",
                     "missing_file_meaning": "not_selected_or_not_exported"}
                    for method in table["methods"]
                ],
            })
        classes.append(row)
    mapping = {
        "sha256": result["sha256"], "image_base": types["image_base"],
        "source_index": str(index_path), "source_equivalence": "unknown",
        "business_classes_confirmed": 0, "classes": classes,
    }
    (OUT / "rtti_source_map.json").write_text(
        json.dumps(mapping, indent=2, ensure_ascii=False), encoding="utf8")
    libraries = Counter(lib for c in classes for lib in c["library_indicators"])
    class_counts = Counter(c["classification"] for c in classes)
    terms = ["OpenSSL 3.0.1", "inflate 1.2.11", "compiler:", "ossl-modules",
             "360AutoExt", "SetWindowsHookEx", "Inject", "Capture",
             "nlohmann", "rapidjson", "lua", "python", "curl", "sqlite",
             "opencv", "duilib", "qtcore"]
    summary = {
        "sha256": result["sha256"],
        "installed_frozen_executable_sha256": sha(ROOT / "dist/winarch-mcp.exe"),
        "export_executable_provenance": provenance,
        "type_count": len(classes), "classification_counts": dict(class_counts),
        "library_indicators_overlapping": dict(libraries),
        "vftable_count": sum(len(c["vftables"]) for c in classes),
        "virtual_method_slot_count": sum(
            len(v["methods"]) for c in classes for v in c["vftables"]),
        "unique_virtual_method_addresses": len({
            method["va"] for c in classes for v in c["vftables"] for method in v["methods"]}),
        "string_count": len(strings["strings"]),
        "direct_reference_sites": sum(len(s["direct_references"]) for s in strings["strings"]),
        "automatic_seed_candidates": seeds["candidate_count"],
        "manually_selected_seeds": len(seeds["seeds"]),
        "export": {k: index[k] for k in (
            "inventory_eligible", "attempted", "emitted", "failed", "unattempted",
            "stop_reason", "unresolved_seed_count", "seed_selected_function_count",
            "complete_for_selected_inventory", "business_recovery_established")},
        "auto_analysis_completed": observed_analysis_status,
        "reported_auto_analysis_completed": result.get("auto_analysis_completed"),
        "analysis_status_authority": "full_retained_logs_rechecked",
        "analysis_database_annotations": receipt.get("stack_probe_fixups", []),
        "analysis_options_changed": receipt.get("analysis_options_changed", {}),
        "export_index": str(index_path),
        "string_byte_validation": {
            "matched": checked_strings, "redacted_not_reemitted": redacted_strings,
            "mismatched": 0,
        },
        "original_hashes": {
            name: sha(ROOT / "targets/360Auto" / name)
            for name in ("360Auto.exe", "360Auto.dll", "360AutoExt.dll")
        },
        "pseudocode_warning_counts": {
            row["address"]: len(re.findall(
                r"WARNING:", (index_path.parent / row["file"]).read_text(encoding="utf8")))
            for row in index["functions"] if row["status"] == "exported"
        },
        "term_observations": {
            term: [{"va": s["va"], "value": s["value"],
                    "direct_references": s["direct_references"]}
                   for s in strings["strings"] if term.lower() in s["value"].lower()]
            for term in terms
        },
    }
    (OUT / "validation/rtti/evidence-summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf8")
    print(json.dumps({k: v for k, v in summary.items() if k != "term_observations"}, indent=2))


if __name__ == "__main__":
    main()
