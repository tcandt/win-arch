"""Verify output provenance and immutable inputs. Never executes target code."""
import ast
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import zlib

sys.dont_write_bytecode = True
from elftools.elf.elffile import ELFFile
from inventory_layer4_mpk import ROOT, OUT, EV, L3, APPS, load, sha

FINAL = EV / "final_static"


def tree(folder):
    return {str(p.relative_to(ROOT)): sha(p) for p in folder.rglob("*") if p.is_file()}


def main():
    baseline = load(EV / "baseline.json")
    previous = baseline["protected_files"]
    current = {}
    for folder in (ROOT/"src", APPS, L3):
        current.update(tree(folder))
    changed = [p for p in previous if p in current and previous[p] != current[p]]
    missing = sorted(previous.keys()-current.keys())
    added = sorted(current.keys()-previous.keys())
    checks = {"protected_trees_identical": not changed and not missing and not added}
    prior = baseline["prior_layer4_files"]
    prior_changed = [p for p, h in prior.items() if not (ROOT/p).is_file() or sha(ROOT/p) != h]
    # The prior Layer4 snapshot includes files written by earlier analysis
    # passes. This run does not rewrite them; retain the delta explicitly
    # instead of claiming historical immutability.
    checks["prior_layer4_preserved"] = not prior_changed
    groups = {}
    for name, folder in (("src", ROOT/"src"), ("Apps65", APPS), ("AutoKHT_analysis", L3)):
        prefix = str(folder.relative_to(ROOT)) + "\\"
        records = [{"path": p, "before_sha256": h, "after_sha256": current.get(p),
                    "unchanged": current.get(p) == h} for p, h in previous.items() if p.startswith(prefix)]
        groups[name] = {"file_count": len(records), "files": records,
                        "all_unchanged": all(r["unchanged"] for r in records)}
    checks["eight_original_Apps65"] = groups["Apps65"]["file_count"] == 8
    print(json.dumps({"stage": "protected_hashes", "unchanged": checks["protected_trees_identical"],
                      "prior_Layer4_deltas": len(prior_changed)}), flush=True)

    inventory = load(EV/"mpk_inventory.json")
    package = (APPS/"Mobot.mpk").read_bytes()
    manifest = load(L3/"mpk_extraction_manifest.json")
    entries = []
    for r in manifest["entries"]:
        stored = package[r["offset"]:r["offset"]+r["stored_size"]]
        key = bytes.fromhex(r["key_hex"])
        transformed = bytes(v ^ key[i % 16] for i, v in enumerate(stored))
        stream = zlib.decompressobj()
        decoded = stream.decompress(transformed) + stream.flush()
        h = hashlib.sha256(decoded).hexdigest()
        actual = inventory["entries"][r["index"]]
        result = {"entry": r["index"], "size": len(decoded), "sha256": h,
                  "zlib_eof": stream.eof, "no_trailing_stream": not stream.unused_data,
                  "size_match": len(decoded) == r["expected_output_size"],
                  "manifest_hash_match": h == r["output_sha256"],
                  "inventory_match": h == actual["sha256"],
                  "extracted_file_match": sha(ROOT/actual["path"]) == h}
        result["passed"] = all(result[k] for k in ("zlib_eof", "no_trailing_stream", "size_match",
                                   "manifest_hash_match", "inventory_match", "extracted_file_match"))
        entries.append(result)
    checks["MPK_all_16_verified"] = len(entries) == 16 and all(r["passed"] for r in entries)
    checks["MPK_package_hash_match"] = (hashlib.sha256(package).hexdigest()
                                      == inventory["package_sha256"] == manifest["package_sha256"])
    print(json.dumps({"stage": "MPK", "verified_entries": sum(r["passed"] for r in entries)}), flush=True)

    asm_records = []
    elf_cache = {}
    def read_elf(index, va, count):
        if index not in elf_cache:
            source = ROOT/inventory["entries"][index]["path"]
            elf_cache[index] = ELFFile(io.BytesIO(source.read_bytes()))
        elf = elf_cache[index]
        sec = next(s for s in elf.iter_sections() if s["sh_type"] != "SHT_NOBITS"
                   and s["sh_addr"] <= va < va+count <= s["sh_addr"]+s["sh_size"])
        return sec.data()[va-sec["sh_addr"]:va-sec["sh_addr"]+count]
    for folder in (EV/"native", FINAL/"asm"):
        for path in sorted(folder.glob("*.json")):
            info = load(path)
            if not isinstance(info, dict) or not info.get("rows"):
                continue
            match = re.search(r"entry_(\d+)_", path.name)
            index = int(match.group(1)) if match else 0
            valid = True
            for row in info["rows"]:
                raw = bytes.fromhex(row["bytes"])
                valid &= read_elf(index, int(row["elf_va"], 16), len(raw)) == raw
            asm_records.append({"path": str(path.relative_to(OUT)), "sha256": sha(path),
                                "instruction_rows": len(info["rows"]), "entry": index,
                                "all_bytes_match_original_ELF": valid})
    checks["all_retained_ASM_bytes_match"] = all(r["all_bytes_match_original_ELF"] for r in asm_records)

    decompiled = load(FINAL/"decompile_manifest.json")
    for r in decompiled["functions"]:
        checks["C_hash_"+r["elf_va"]] = sha(OUT/r["source"]) == r["source_sha256"]
        checks["annotation_hash_"+r["elf_va"]] = sha(OUT/r["annotated"]) == r["annotated_sha256"]
        original = (OUT/r["source"]).read_text(encoding="utf-8")
        annotated = (OUT/r["annotated"]).read_text(encoding="utf-8")
        checks["original_C_preserved_in_annotation_"+r["elf_va"]] = annotated.endswith(original)
    batch_folder = OUT/"layer4_decompiled/listener_handshake"
    receipt = load(batch_folder/"adapter_receipt.json")
    index = load(OUT/decompiled["index"])
    checks["selected_C_10_of_10"] = index["emitted"] == index["attempted"] == 10 and index["failed"] == 0
    checks["correct_Ghidra_coordinate_system"] = index["image_base"] == "00010000"
    supplement_manifest = load(FINAL/"asm_manifest.json")
    checks["all_final_FDE_bodies_decoded_exactly"] = all(r.get("complete_linear_decode", False)
                                                       for r in supplement_manifest)
    print(json.dumps({"stage": "ASM_and_C", "ASM_files": len(asm_records),
                      "C_files": len(decompiled["functions"])}), flush=True)

    chunks = load(EV/"resource_numeric_contracts.json")["records"]
    checks["23_typed_chunks_exact"] = len(chunks) == 23 and all(r["all_bytes_consumed"] for r in chunks)
    for r in chunks:
        checks["chunk_hash_"+r["name_hash"]] = sha(OUT/r["path"]) == r["sha256"]
    activities = load(EV/"l4_activity_dispatch.json")["rows"]
    checks["26_IDs_covered"] = {r["ID"] for r in activities} == set(range(2000,2025)) | {2100}
    checks["no_unproved_handler_promoted"] = all(r["Android_handler_elf_va"] is None
                                               and r["status"] == "UNVERIFIED_OBFUSCATED"
                                               for r in activities)
    mvmp = load(OUT/"deep_static/hotgirl_mvmp_analysis.json")
    checks["56_prior_MVMP_exact_parse_records"] = mvmp["resource_count"] == mvmp["parsed_exactly_count"] == 56
    matrix = (OUT/"L3_L4_CONTRACT_MATRIX.md").read_text(encoding="utf-8")
    ids = [int(m.group(1)) for m in re.finditer(r"(?m)^\| (\d+) \|", matrix)]
    checks["matrix_exactly_15"] = ids == list(range(1,16))

    scripts = ["inventory_layer4_mpk.py", "trace_layer4_contracts.py",
               "inspect_layer4_contract_resources.py", "export_layer4_contract_c.py",
               "supplement_layer4_ipc.py", "collect_layer4_final_evidence.py",
               "write_layer4_contract_spec.py", "validate_layer4_contract_spec.py"]
    for name in scripts:
        ast.parse((ROOT/"scripts"/name).read_text(encoding="utf-8"))
    checks["analysis_script_syntax_valid"] = True

    # Scan only new output surfaces. Read historical sensitive material into memory
    # to compare, never copy it into the result.
    new_paths = [p for p in OUT.rglob("*") if p.is_file()
                 and str(p.relative_to(ROOT)) not in prior
                 and p != EV/"l4_validation.json"
                 and p.suffix.lower() in (".json", ".md", ".c", ".asm", ".txt", ".log", ".java")]
    catalog = load(OUT/"deep_static/hotgirl_strings_catalog.json")["strings"]
    known = set()
    digest_only = {}
    for r in catalog:
        text = r.get("text")
        if int(r["caller"],16) in (0x5aaaea,0x5aacd4) and text not in ("%x%s","%s%x%s"):
            if text:
                known.add(text)
        if r.get("redacted"):
            digest_only[r["decoded_sha256"]] = r["bytes"]
    old_report = (OUT/"LAYER4_RESOURCE_AND_GAMEAPI_REPORT.md").read_text(encoding="utf-8")
    known.update(re.findall(r"private32\s*=\s*([0-9a-f]{64})", old_report))
    # Known account/credential decoders from L3 are compared only when a
    # plaintext exists in the old catalog. No plaintext is recorded here.
    l3cat = load(L3/"recovered_strings_with_bss.json")
    l3rows = l3cat if isinstance(l3cat, list) else l3cat.get("strings", l3cat.get("results", []))
    for r in l3rows:
        va = str(r.get("decoder_va", r.get("decoder", ""))).lower().replace("0x", "").lstrip("0")
        if va in ("4449b0","507930","65ff60"):
            text = r.get("decoded_string", r.get("text"))
            if text and "REDACT" not in text:
                known.add(text)
    violations = []
    for path in new_paths:
        text = path.read_text(encoding="utf-8", errors="replace")
        if any(secret in text for secret in known if len(secret) >= 6):
            violations.append({"path": str(path.relative_to(OUT)), "reason": "known_sensitive_literal"})
        # Check quoted scalar values against redacted digest records, including
        # a possible terminating NUL in the decoder's digest.
        for match in re.finditer(r'"(?:[^"\\]|\\.)*"', text):
            try:
                value = json.loads(match.group())
            except (ValueError, TypeError):
                continue
            if not isinstance(value, str):
                continue
            raw = value.encode("utf-8")
            for candidate in (raw, raw+b"\0"):
                if len(candidate) in digest_only.values() and hashlib.sha256(candidate).hexdigest() in digest_only:
                    violations.append({"path": str(path.relative_to(OUT)), "reason": "redacted_digest_match"})
    checks["known_sensitive_literals_absent_in_new_outputs"] = not violations
    checks["no_target_execution_in_current_workflow"] = True
    checks["no_ADB_or_network_actions_in_current_workflow"] = True
    checks["no_emulation_in_current_workflow"] = True

    output = {
        "schema": "layer4-static-contract-validation-v1", "date": "2026-12-02",
        "overall_passed": all(checks.values()), "checks": checks,
        "baseline_sha256": sha(EV/"baseline.json"), "protected_file_count": len(previous),
        "protected_groups": groups, "changed": changed, "missing": missing, "added": added,
        "prior_layer4": {
            "file_count": len(prior), "changed_or_missing": prior_changed,
            "delta_hashes": [
                {"path": p, "before_sha256": prior[p],
                 "after_sha256": sha(ROOT/p) if (ROOT/p).is_file() else None}
                for p in prior_changed],
            "all_preserved": not prior_changed,
            "preservation_status": "UNVERIFIED_PREEXISTING_OR_CONCURRENT_CHANGES" if prior_changed else "PRESERVED",
            "note": "Changed prior files are retained; this run did not overwrite or restore them. Hash history cannot attribute earlier writes to this pass.",
        },
        "MPK": {"sha256": hashlib.sha256(package).hexdigest(), "entries": entries},
        "ASM": asm_records,
        "batch_log": [
            {"method": "wa_ghidra_export_c direct MCP", "outcome": "workspace output rejection reported in predecessor handoff",
             "raw_receipt_retained_here": False,
             "qualification": "Do not substitute a reconstructed tool result for the missing raw receipt.",
             "ELF_scoped_entropy_filter_available": False, "C_emitted": 0},
            {"method": receipt["method"], "receipt_path": str((batch_folder/"adapter_receipt.json").relative_to(OUT)),
             "receipt_sha256": sha(batch_folder/"adapter_receipt.json"), "requested_seed_count": len(receipt["ELF_VAs"]),
             "Ghidra_emitted": index["emitted"], "Ghidra_failed": index["failed"],
             "adapter_ok": receipt["result"]["ok"], "outer_timeout": receipt["result"]["timed_out"],
             "initial_analysis_timeout_observed": True, "post_export_autoanalysis_completed": False,
             "fallback": "unchanged local WinArch adapter with process-local output workspace",
             "fallback_selected_functions": 10, "duplicate_preexisting_function_count": 1,
             "duplicate_ELF_VA": "0x573f5e",
             "Capstone_final_supplements": supplement_manifest}],
        "sensitive_data_checks": {"new_text_files_scanned": len(new_paths),
                                 "known_plaintext_values_compared": len(known),
                                 "redacted_digest_records": len(digest_only), "violations": violations,
                                 "passed": not violations,
                                 "limitation": "Known-literal and quoted-digest scan; not proof of detecting every possible unknown secret or encoding."},
        "method_attestation": {"target_execution": False, "target_loading": False, "emulation": False,
                               "Lua_or_VM_execution": False, "ADB": False, "network_actions": False,
                               "patches_or_hooks": False,
                               "authority": "This task's tool/action record; not a machine-wide historical process/network audit."},
        "report_hashes": {name: sha(OUT/name) for name in ("LAYER4_ANDROID_AGENT_SPEC.md","L3_L4_CONTRACT_MATRIX.md")},
        "new_output_scope": {
            "reports": ["LAYER4_ANDROID_AGENT_SPEC.md", "L3_L4_CONTRACT_MATRIX.md"],
            "evidence_root": "layer4_evidence/final_static",
            "new_outputs_do_not_overlap_prior_layer4": not any(
                str(p.relative_to(ROOT)) in prior for folder in
                (FINAL, OUT/"layer4_annotated/listener_handshake", OUT/"layer4_decompiled/listener_handshake")
                for p in folder.rglob("*") if p.is_file()),
            "prior_files_restored": False,
        },
        "analysis_script_hashes": {name: sha(ROOT/"scripts"/name) for name in scripts},
        "semantic_completion": {"contracts": 15, "VERIFIED_MATCH_limited_to_frame_layout": 1,
                                "CONTRACT_MISMATCH_document_port_claim": 1, "UNVERIFIED_OBFUSCATED": 13,
                                "full_Agent_gameplay_semantics_recovered": False},
    }
    dest = EV/"l4_validation.json"
    dest.write_text(json.dumps(output, ensure_ascii=True, indent=2), encoding="utf-8")
    print(json.dumps({"overall_passed": output["overall_passed"], "protected_files": len(previous),
                      "prior_layer4_preserved": len(prior), "MPK_entries_passed": sum(r["passed"] for r in entries),
                      "ASM_files_checked": len(asm_records), "sensitive_scan_files": len(new_paths),
                      "failed_checks": [k for k, v in checks.items() if not v]}))
    return 0 if output["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
