"""Read-only baseline audit; optionally publish new Phase 3 evidence and snapshot."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
L4 = ROOT / "workspace/Mobot-layer4-analysis"
PHASE = L4 / "mvmp_v3_isa"
EV = L4 / "layer4_evidence"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def timestamp(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="microseconds")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def create_once(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=True)


def audit():
    base_path = EV / "baseline.json"
    val_path = EV / "l4_validation.json"
    report_path = L4 / "LAYER4_ANDROID_AGENT_SPEC.md"
    baseline, validation = load(base_path), load(val_path)
    base_time, report_time = base_path.stat().st_mtime, report_path.stat().st_mtime
    historical = {r["path"]: r for r in validation["prior_layer4"].get("delta_hashes", [])}
    records = []
    grouped, extensions, timing = Counter(), Counter(), Counter()
    samples = defaultdict(list)
    for relative, before in baseline["prior_layer4_files"].items():
        path = ROOT / relative
        after = sha(path) if path.is_file() else None
        if after == before:
            continue
        subpath = path.relative_to(L4)
        group = str(subpath.parent) if len(subpath.parts) < 3 else str(Path(*subpath.parts[:2]))
        if group == ".":
            group = "<root>"
        mt = path.stat().st_mtime if path.exists() else None
        bucket = ("DELETED_OR_MISSING" if mt is None else
                  "BEFORE_baseline_mtime" if mt < base_time else
                  "BETWEEN_baseline_AND_L4_report" if mt <= report_time else "AFTER_L4_report")
        row = {"path": relative, "before_sha256": before, "current_sha256": after,
               "phase2_validation_after_sha256": historical.get(relative, {}).get("after_sha256"),
               "unchanged_since_phase2_validation": after == historical.get(relative, {}).get("after_sha256"),
               "mtime_utc": timestamp(mt) if mt else None, "mtime_bucket": bucket,
               "extension": path.suffix.lower(), "group": group,
               "writer_attribution": "UNPROVEN"}
        records.append(row)
        grouped[group] += 1
        extensions[row["extension"]] += 1
        timing[bucket] += 1
        if len(samples[group]) < 3:
            samples[group].append({k: row[k] for k in ("path", "mtime_utc", "mtime_bucket")})

    script_names = [
        "inventory_layer4_mpk.py", "trace_layer4_contracts.py", "inspect_layer4_contract_resources.py",
        "export_layer4_contract_c.py", "supplement_layer4_ipc.py", "collect_layer4_final_evidence.py",
        "write_layer4_contract_spec.py", "validate_layer4_contract_spec.py",
        "disasm_hotgirl_mvmp.py", "finalize_hotgirl_mvmp_executor.py",
        "decode_hotgirl_mvmp_instructions.py", "analyze_hotgirl_mvmp_executor.py",
    ]
    scripts = []
    for name in script_names:
        path = ROOT / "scripts" / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        parsed = ast.parse(text)
        writes = []
        for node in ast.walk(parsed):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in ("write_text", "write_bytes", "save"):
                    writes.append({"line": node.lineno, "expression": ast.get_source_segment(text, node)[:450]})
        scripts.append({"path": str(path.relative_to(ROOT)), "sha256": sha(path),
                        "mtime_utc": timestamp(path.stat().st_mtime),
                        "write_sites_not_executed": writes,
                        "old_output_literals": [s for s in ("deep_static", "resource_disasm", "LAYER4_MVMP_AND_FSM_REPORT.md",
                                "layer4_evidence", "final_static") if s in text]})
    binary_changes = [r["path"] for r in records if r["extension"] in (".bin", ".so", ".apk")]
    missing = [r["path"] for r in records if r["current_sha256"] is None]
    return {
        "scope": "All prior_layer4_files compared directly; no recursive unrelated validation records.",
        "baseline_mtime_utc": timestamp(base_time), "phase2_report_mtime_utc": timestamp(report_time),
        "baseline_sha256": sha(base_path), "validation_sha256": sha(val_path),
        "historical_validation_delta_count": len(historical), "current_delta_count": len(records),
        "by_directory": dict(grouped.most_common()), "by_extension": dict(extensions.most_common()),
        "timing_buckets": dict(timing), "samples_per_directory": dict(samples),
        "changed_again_since_phase2_validation": sum(not r["unchanged_since_phase2_validation"] for r in records),
        "records": records, "script_write_sites": scripts,
        "phase3_stop_required": bool(binary_changes or missing), "changed_binary_paths": binary_changes,
        "missing_paths": missing,
        "conclusions": [
            "mtime orders current metadata only; it does not identify a writer or prove when current bytes first appeared.",
            "A BETWEEN timestamp disproves blanket before-baseline timing for that file, but does not prove Phase2 script overwrite.",
            "Retained disasm/finalize executor scripts explicitly publish to the changed old directories. This is a concrete writer candidate, not a historical execution receipt.",
            "Do not rerun legacy main entry points. Phase3 imports only reviewed pure functions and writes exclusively to a new directory.",
            "No old validation, report, script or resource was corrected or restored by this audit.",
        ],
        "target_execution": False, "network": False, "ADB": False,
    }


def snapshot():
    source = ROOT / "targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65"
    files = {}
    for folder in (ROOT/"src", source, ROOT/"workspace/AutoKHT-analysis", L4):
        for path in folder.rglob("*"):
            if path.is_file() and not path.is_relative_to(PHASE):
                files[str(path.relative_to(ROOT))] = {"sha256": sha(path), "bytes": path.stat().st_size}
    return {"created_utc": datetime.now(timezone.utc).isoformat(),
            "files": files, "file_count": len(files),
            "exclusion": "mvmp_v3_isa itself; newly created output directory",
            "no_historical_baseline_replacement": True}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--publish-and-snapshot", action="store_true")
    args = parser.parse_args()
    result = audit()
    if args.publish_and_snapshot:
        if (PHASE/"baseline_phase3.json").exists() or (PHASE/"evidence/prior_drift_triage.json").exists():
            raise SystemExit("Phase3 audit/snapshot already exists; preserve it.")
        create_once(PHASE/"evidence/prior_drift_triage.json", result)
        if not result["phase3_stop_required"]:
            create_once(PHASE/"baseline_phase3.json", snapshot())
    compact = {k: result[k] for k in (
        "historical_validation_delta_count", "current_delta_count", "by_directory",
        "by_extension", "timing_buckets", "changed_again_since_phase2_validation",
        "phase3_stop_required", "baseline_mtime_utc", "phase2_report_mtime_utc", "conclusions")}
    print(json.dumps(compact, indent=2, ensure_ascii=True))
    return 2 if result["phase3_stop_required"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
