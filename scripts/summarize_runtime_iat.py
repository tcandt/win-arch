"""Summarize retained observations; never promote a synthetic IAT to code recovery."""
import hashlib
import json
import struct
from pathlib import Path

import pefile  # Independent host-side validation oracle, not used by reconstructor/guest.

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/"workspace/360Auto-full-src/validation/runtime-iat"


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    capture = read(ROOT/"sandbox/shared_out/capture_report.json")
    reconstruction = read(ROOT/"workspace/360Auto-full-src/360Auto_iat_rebuilt.dll.json")
    pe = read(OUT/"rebuilt-pe.json")
    export = read(OUT/"business-export.json")
    policy = read(ROOT/"sandbox/shared_out/policy_diagnostics.json")
    raw = Path(reconstruction["source"]).read_bytes()
    metadata = read(Path(reconstruction["metadata"]))
    if (pe["sha256"] != reconstruction["sha256"] or export.get("sha256") != pe["sha256"]
            or metadata["pid"] != capture["root_pid"]
            or hashlib.sha256(raw).hexdigest() != metadata["sha256"]):
        raise ValueError("Capture, reconstruction, PE inspection and Ghidra must bind the same artifacts.")
    base = int(reconstruction["image_base"], 0)
    pointers = []
    for candidate in export["data"]["runtime_pointer_references"]:
        pattern = struct.pack("<I", base+candidate["slot_rva"])
        positions, offset = [], raw.find(pattern)
        while offset >= 0 and len(positions) < 256:
            positions.append(hex(offset))
            offset = raw.find(pattern, offset+1)
        pointers.append({"api": candidate["name"], "slot_rva": hex(candidate["slot_rva"]),
                         "literal_address_occurrences": positions,
                         "scope": "all mapped bytes, unaligned matches; no control-flow inference"})
    original_paths = {name: ROOT/"targets/360Auto"/name
                      for name in ("360Auto.exe", "360Auto.dll", "360AutoExt.dll")}
    expected = {
        "360Auto.exe": "fccb40bfec0602678a73b955cc367c5377524a7512a94a60ee345e3518d99090",
        "360Auto.dll": "129ea204671a887cd651f192631b29d7b4736ecaa09b77a6169b28bd70670726",
        "360AutoExt.dll": "534608ad4a43593bf1e630d111156d5f3aeb0f4891fae487e74520a5fca44431"}
    integrity = {name: {"sha256": sha(path), "unchanged": sha(path) == expected[name]}
                 for name, path in original_paths.items()}
    mapped_before = ROOT/"workspace/360Auto-full-src/360Auto_network_unpacked.dll"
    with pefile.PE(str(mapped_before)) as prior:
        old = [{"dll": d.dll.decode(), "name": i.name.decode() if i.name else None,
                "ordinal": i.ordinal, "slot_rva": i.address-prior.OPTIONAL_HEADER.ImageBase}
               for d in getattr(prior, "DIRECTORY_ENTRY_IMPORT", []) for i in d.imports]
    with pefile.PE(pe["target"]) as rebuilt:
        valid_checksum = rebuilt.verify_checksum()
        slots_preserved = all(rebuilt.get_data(m["slot_rva"], 4) == raw[m["slot_rva"]:m["slot_rva"]+4]
                              for m in reconstruction["pointer_matches"])
    final_snapshot = capture["snapshots"][str(capture["root_pid"])+"-final"]
    early = capture["snapshots"][str(capture["root_pid"])]
    matched_slots = {m["slot_rva"] for m in reconstruction["pointer_matches"] if m["included_in_iat"]}
    result = {
        "capture_ok": capture["ok"], "pid": capture["root_pid"], "configured_observation_seconds": 60,
        "elapsed_including_dump_seconds": capture["finished_at"]-capture["started_at"],
        "api_hits": [e for e in capture["events"] if e["kind"] == "api_enter"],
        "extension_module_observed": capture["extension_module_observed"],
        "extension_loader_candidates": capture["extension_loader_candidates"],
        "core_load_stacks": [e for e in capture["events"] if e["kind"] == "module_load_stack"],
        "snapshot": {key: final_snapshot[key] for key in
                     ("sha256", "BaseAddress", "image_size", "captured_bytes", "complete_image")},
        "early_final_identical": early["sha256"] == final_snapshot["sha256"],
        "runtime_modules": len(metadata["runtime_modules"]),
        "partial_export_modules": [m["name"] for m in metadata["runtime_modules"] if m["coverage"] == "partial"],
        "iat": {"sha256": pe["sha256"], "functions": pe["pe"]["import_count"],
                "dlls": len(pe["pe"]["import_dlls"]),
                "before_synthetic_iat_imports": old,
                "prior_import_slots_matched": sum(i["slot_rva"] in matched_slots for i in old),
                "prior_import_slots_unmatched": [i for i in old if i["slot_rva"] not in matched_slots],
                "pointer_matches": reconstruction["pointer_match_count"],
                "excluded_executable_matches": reconstruction["executable_pointer_matches_excluded"],
                "independent_checksum_valid": valid_checksum,
                "original_slots_preserved": slots_preserved,
                "kind": reconstruction["iat_reconstruction"], "complete_original_iat_proven": False},
        "ghidra": {key: export.get(key) for key in
                   ("ok", "auto_analysis_budget_seconds", "auto_analysis_completed", "output_dir", "index")},
        "business_functions_exported": export["data"]["emitted"],
        "business_recovery_established": export["data"]["emitted"] > 0,
        "literal_pointer_scan": pointers,
        "requested_api_without_pointer": sorted(set(export["data"]["requested_import_apis"])-
                                                 {c["name"] for c in export["data"]["runtime_pointer_references"]}),
        "policy_event_3077_in_returned_rows": sum(e["id"] == 3077 for e in policy["code_integrity_events"]),
        "policy_rows": len(policy["code_integrity_events"]),
        "policy_query_note": "Bounded latest rows, not an exhaustive event-log audit.",
        "integrity": integrity,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT/"summary.json").write_text(json.dumps(result, indent=2), encoding="utf8")
    lines = ["# Runtime Import evidence — 30/11/2026", "",
             f"PID {capture['root_pid']}; IAT phân tích: {pe['pe']['import_count']} hàm / "
             f"{len(pe['pe']['import_dlls'])} DLL. Không khẳng định đã phục hồi toàn bộ IAT nghiệp vụ.",
             "", "| DLL/API khai báo | API | RVA slot gốc | RVA IAT mới | Bằng chứng |",
             "|---|---|---|---|---|"]
    for match in reconstruction["pointer_matches"]:
        if not match["included_in_iat"]:
            continue
        entry = match["selected_export"]
        lines.append(f"| {entry['dll']} | {entry['name'] or '#'+str(entry['ordinal'])} | "
                     f"`0x{match['slot_rva']:x}` | `0x{match['synthetic_iat_rva']:x}` | "
                     f"{match['confidence']} |")
    lines += ["", "Export trực tiếp có thể mang tên DLL đích của forwarder. Danh sách alias đầy đủ",
              "được giữ trong `360Auto_iat_rebuilt.dll.json`; DLL/tên import gốc có thể khác.",
              "", f"Ghidra: budget 180 giây, auto-analysis complete = {export['auto_analysis_completed']},",
              f"xuất {export['data']['emitted']} hàm nghiệp vụ theo xref. Chưa quan sát Ext trong các lượt mạng.",
              "Không có xref trong inventory hiện tại không chứng minh không tồn tại lời gọi runtime.", ""]
    (ROOT/"workspace/360Auto-full-src/RUNTIME_IAT_EVIDENCE.md").write_text("\n".join(lines), encoding="utf8")
    print(json.dumps({"iat": result["iat"]["functions"], "dlls": result["iat"]["dlls"],
                      "baseline_imports": len(old), "checksum": valid_checksum,
                      "original_slots_preserved": slots_preserved,
                      "business_exported": result["business_functions_exported"],
                      "originals_unchanged": all(i["unchanged"] for i in integrity.values())}))
    if not valid_checksum or not slots_preserved or not all(i["unchanged"] for i in integrity.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
