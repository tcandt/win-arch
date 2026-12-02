"""Join recovered string/hash evidence with inert MPK outputs; never execute them."""

import hashlib
import json
from pathlib import Path
import re

from collect_autokht_evidence import xxh64

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/AutoKHT-analysis"


def load(name):
    return json.loads((OUT / name).read_text(encoding="utf-8"))


def main():
    baseline = load("recovered_strings.json")
    catalog = load("recovered_strings_with_bss.json")
    manifest = load("mpk_extraction_manifest.json")
    inventory = load("extracted_static_inventory.json")
    constants = load("bss_recovery/constants.json")
    old = {(r["decoder_va"], r["blob_va"]): r for r in baseline["records"]}
    new = [r for r in catalog["records"] if r.get("checksum_verified") and not
           old.get((r["decoder_va"], r["blob_va"]), {}).get("checksum_verified")]
    assert len(new) == 813
    assert xxh64(b"") == 0xef46db3751d8e999
    assert xxh64(b"hello") == 0x26c7827d889f6da3
    targets = {int(r["name_hash"], 16) for r in manifest["entries"]}
    matches = {h: [] for h in targets}
    new_hashes = []
    for row in catalog["records"]:
        text = row.get("decoded_string")
        if not row.get("checksum_verified") or not isinstance(text, str):
            continue
        forms = {"original": text, "lowercase": text.lower()}
        hashes = {form: f"0x{xxh64(value.encode('utf-8')):016x}" for form, value in forms.items()}
        if row in new:
            new_hashes.append({"decoder_va": row["decoder_va"], "blob_va": row["blob_va"],
                               "decoded_string": text, "xxh64_utf8_seed0": hashes})
        for form, value in forms.items():
            h = xxh64(value.encode("utf-8"))
            if h in targets:
                matches[h].append({"decoder_va": row["decoder_va"], "blob_va": row["blob_va"],
                                   "decoded_string": text, "hashed_string": value, "form": form,
                                   "callers_in_text": row.get("callers_in_text", []),
                                   "checksum_verified": True})
    entries = []
    # Separately record filename candidates derived from recovered path literals.
    # A candidate hash equality is not a recovered decoder string.
    candidate_names = set()
    candidate_sources = {}
    for row in catalog["records"]:
        if row.get("checksum_verified") and isinstance(row.get("decoded_string"), str):
            tokens = set(re.findall(r"[A-Za-z0-9_.+-]+", row["decoded_string"]))
            candidate_names.update(tokens)
            for token in tokens:
                if xxh64(token.encode()) in targets:
                    candidate_sources.setdefault(token, []).append(
                        {"decoder_va": row["decoder_va"], "blob_va": row["blob_va"],
                         "decoded_sha256": row.get("decoded_sha256"),
                         "token_only": token != row["decoded_string"]})
    # Entry 1 has ZIP central-directory/CRC diagnostics and an x86 ELF header.
    candidate_names.update(base + suffix for base in ("unzip", "zip", "miniz", "miniunz")
                           for suffix in ("", "-x86", "_x86", "32", "-32", ".bin"))
    candidate_hits = []
    for name in sorted(candidate_names):
        if xxh64(name.encode()) in targets:
            candidate_hits.append({"name": name, "name_hash": f"0x{xxh64(name.encode()):016x}",
                                   "sources": candidate_sources.get(name, []),
                                   "provenance": "token/path or ZIP utility candidate; separate from exact decoder matches"})
    for row in manifest["entries"]:
        found = matches[int(row["name_hash"], 16)]
        names = sorted({r["hashed_string"] for r in found})
        entries.append({**row, "matched_names": names, "name_evidence": found})
    delta = {"baseline_verified": sum(bool(r.get("checksum_verified")) for r in baseline["records"]),
             "current_verified": sum(bool(r.get("checksum_verified")) for r in catalog["records"]),
             "newly_verified": len(new), "new_text_hashes": new_hashes,
             "new_records": new,
             "baseline_sha256": hashlib.sha256((OUT / "recovered_strings.json").read_bytes()).hexdigest(),
             "augmented_sha256": hashlib.sha256((OUT / "recovered_strings_with_bss.json").read_bytes()).hexdigest()}
    (OUT / "bss_recovery/string_recovery_delta.json").write_text(
        json.dumps(delta, ensure_ascii=True, indent=2), encoding="utf-8")
    joined = {"hash_algorithm": "XXH64(seed=0), full recovered UTF-8 string and lowercase",
              "matched_entry_count": sum(bool(r["matched_names"]) for r in entries),
              "candidate_hash_matches": candidate_hits,
              "entries": entries}
    (OUT / "mpk_entry_names.json").write_text(
        json.dumps(joined, ensure_ascii=True, indent=2), encoding="utf-8")
    print(json.dumps({"newly_verified": len(new),
                      "names": [{"index": r["index"], "names": r["matched_names"],
                                 "stored": r["stored_size"], "output": r["expected_output_size"]}
                                for r in entries],
                      "globals": list(constants["globals_in_C"]),
                      "candidate_hits": candidate_hits,
                      "catalog_keys": list(catalog),
                      "entry1_elf": {k: v for k, v in inventory["entries"][1]["elf"].items()
                                     if k in ("file_name_candidates", "needed", "soname", "entry")}},
                     ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
