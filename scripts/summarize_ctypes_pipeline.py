"""Summarize actual capture, static bytes and decompiler coverage without recovery claims."""
import json
from pathlib import Path
import pefile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/360Auto-full-src/validation"


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def compare_sections(left, right):
    rows = []
    with pefile.PE(str(left)) as before, pefile.PE(str(right)) as after:
        left_image, right_image = before.get_memory_mapped_image(), after.get_memory_mapped_image()
        for section, current in zip(before.sections, after.sections):
            start = section.VirtualAddress
            size = section.Misc_VirtualSize or section.SizeOfRawData
            one = left_image[start:start + size].ljust(size, b"\0")
            two = right_image[start:start + size].ljust(size, b"\0")
            rows.append({"name": section.Name.rstrip(b"\0").decode("ascii", "replace"),
                         "virtual_size": size, "changed_bytes": sum(a != b for a, b in zip(one, two)),
                         "original_entropy": section.get_entropy(),
                         "result_entropy": current.get_entropy()})
    return rows


def main():
    original = ROOT / "targets/360Auto/360Auto.dll"
    capture = read(ROOT / "sandbox/shared_out/capture_report.json")
    diagnostic = read(ROOT / "sandbox/shared_out/policy_diagnostics.json")
    fixture = read(ROOT / "sandbox/shared_out/ctypes-api-fixture/fixture_result.json")
    static = {}
    for backend in ("static_vmpstatic", "static_lzma"):
        result = read(OUT / (backend + ".json"))
        static[backend] = {k: result.get(k) for k in
                           ("ok", "run_dir", "backend", "stdout", "image", "transformation", "changed_sections")}
        if result.get("image"):
            static[backend]["section_comparison"] = compare_sections(original, Path(result["image"]["path"]))
    export = read(OUT / "captured-core-export.json")
    source = Path(export["output_dir"])
    index = read(source / "index.json") if (source / "index.json").is_file() else {}
    rows = index.get("functions", [])
    summary = {
        "capture": {key: capture.get(key) for key in ("ok", "root_pid", "started_at", "finished_at",
                   "backend", "core_module_observed", "extension_module_observed",
                   "loader_attribution", "errors", "hardware_breakpoints")},
        "module_load_stacks": [e for e in capture["events"] if e["kind"] == "module_load_stack"],
        "api_events": [e for e in capture["events"] if e["kind"] == "api_enter"],
        "observer_terminated": [e for e in capture["events"] if e["kind"] == "observer_termination_requested"],
        "snapshot_files": [{"pid": pid, "path": snap["path"], "sha256": snap["sha256"],
                            "image_size": snap["image_size"], "complete_image": snap["complete_image"]}
                           for pid, snap in capture["snapshots"].items()],
        "diagnostics": {"collected_at": diagnostic["collected_at"], "errors": diagnostic["errors"],
                        "event_3077": [e for e in diagnostic["code_integrity_events"] if e["id"] == 3077],
                        "stdlib_signatures_valid": all(f["signature_status"] == "Valid" for f in diagnostic["files"])},
        "fixture": fixture, "static": static,
        "captured_pe_comparison": compare_sections(original, ROOT / "workspace/360Auto-full-src/360Auto_unpacked.dll"),
        "export": {"ok": export.get("ok"), "source": str(source), "counts": export.get("data"),
                   "files_present": sum(1 for row in rows if row.get("file") and (source / row["file"]).is_file()),
                   "groups": sorted({row.get("group") for row in rows}),
                   "function_names": [row["name"] for row in rows]},
        "original_integrity": read(OUT / "original-integrity-static.json"),
        "full_source_recovery_percent": None,
        "extension_loader": "unknown; extension not observed in these offline captures",
    }
    (OUT / "ctypes-pipeline-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf8")
    print(json.dumps({"capture_ok": capture["ok"], "fixture_ok": fixture["ok"],
                      "c_files": summary["export"]["files_present"],
                      "groups": summary["export"]["groups"],
                      "policy_events": len(summary["diagnostics"]["event_3077"])}))


if __name__ == "__main__":
    main()
