"""Validate saved static-analysis outputs and preservation of original artifacts."""
from __future__ import annotations

import hashlib
import json
import re
import struct
from pathlib import Path

from recover_core_strings import DEFAULT_TARGET, ROOT, PRODUCT_LO, PRODUCT_HI, PEImage
from build_platform_evidence import FOLDERS

OUT = ROOT / "workspace/360Auto-full-src"
ORIGINALS = {
    "targets/360Auto/360Auto.exe": "fccb40bfec0602678a73b955cc367c5377524a7512a94a60ee345e3518d99090",
    "targets/360Auto/360Auto.dll": "129ea204671a887cd651f192631b29d7b4736ecaa09b77a6169b28bd70670726",
    "targets/360Auto/360AutoExt.dll": "534608ad4a43593bf1e630d111156d5f3aeb0f4891fae487e74520a5fca44431",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(name):
    return json.loads((OUT / name).read_text(encoding="utf-8"))


def main():
    catalog = load("recovered_core_strings.json")
    image = PEImage(DEFAULT_TARGET)
    assert sha(DEFAULT_TARGET) == catalog["sha256"]
    for relative, expected in ORIGINALS.items():
        assert sha(ROOT / relative) == expected, relative
    for relative, expected in catalog["source_hashes"].items():
        assert sha(ROOT / relative) == expected, relative
    callers = load("core_subsystems_callers.json")
    assert callers["catalog_sha256"] == sha(OUT / "recovered_core_strings.json")
    assert len(callers["callers"]) == 14
    assert all(row["same_sites"] for row in callers["catalog_crosscheck"])
    for row in callers["callers"]:
        site, decoder = int(row["call_site_va"], 16), int(row["decoder_va"], 16)
        data = image.read(site, 5)
        assert data.hex() == row["call_bytes"]
        assert data[0] == 0xE8 and site + 5 + struct.unpack("<i", data[1:])[0] == decoder
        assert PRODUCT_LO <= int(row["caller_function_va"], 16) <= site < PRODUCT_HI
    manifest = load("core_strings_source_manifest.json")
    for row in manifest["originals"]:
        original, annotated = OUT / row["source"], OUT / row["annotated"]
        assert sha(original) == row["sha256"], original
        assert sha(annotated) == row["annotated_sha256"], annotated
        stripped = "".join(line for line in annotated.read_text(encoding="utf-8").splitlines(True)
                           if not line.startswith("/* Recovered literal "))
        assert stripped == original.read_text(encoding="utf-8"), original
    evidence = load("platform_static_evidence.json")
    for row in evidence["sources"] + evidence["annotated_assembly"]:
        assert sha(OUT / row["source"]) == row["sha256"]
    for row in evidence["slices"]:
        assert sha(OUT / row["path"]) == row["sha256"]
    attempted, emitted, failures, selected = 0, 0, [], []
    for folder in FOLDERS:
        index = load(folder + "/index.json")
        attempted += index["attempted"]
        emitted += index["emitted"]
        for seed in index["scoped_seed_outcomes"]:
            address = int(seed["function_address"], 16)
            assert PRODUCT_LO <= address < PRODUCT_HI, seed
            selected.append(address)
        for row in index["functions"]:
            if row["status"] != "exported":
                failures.append({"function_va": "0x" + row["address"],
                                 "reason": row.get("reason"),
                                 "status": row["status"]})
    assert (attempted, emitted, len(failures)) == (35, 32, 3)
    assert len(selected) == len(set(selected))
    assert len(evidence["sources"]) == emitted
    report_path = OUT / "PLATFORM_ARCHITECTURE_COMPLETE.md"
    report = report_path.read_text(encoding="utf-8")
    links_checked = 0
    for target in re.findall(r"\]\((C:/[^)]+)\)", report):
        path = Path(re.sub(r":\d+$", "", target))
        assert path.exists(), target
        if match := re.search(r":(\d+)$", target):
            assert int(match[1]) <= len(path.read_text(encoding="utf-8").splitlines()), target
        links_checked += 1
    result = {
        "all_checks_passed": True, "target_sha256": catalog["sha256"],
        "original_module_hashes_checked": len(ORIGINALS),
        "original_c_hashes_checked": len(manifest["originals"]),
        "annotated_c_content_preserved": True,
        "callsite_bytes_verified": len(callers["callers"]),
        "independent_scan_equals_catalog": True,
        "selected_seed_count": attempted, "exported_c_files": emitted,
        "fallback_seed_count": len(failures), "export_failures": failures,
        "all_selected_entries_in_product_range": True,
        "new_c_literal_references": sum(len(r["literal_references"]) for r in evidence["sources"]),
        "new_runtime_capture": False, "report_links_checked": links_checked,
        "report_sha256": sha(report_path),
        "limits": ["Integrity/scope validation does not establish source equivalence or runtime behavior.",
                   "Function ownership and named APIs at protected boundaries remain qualified."],
    }
    (OUT / "platform_validation.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
