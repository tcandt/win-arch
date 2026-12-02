"""Record this artifact's manual seed review without inventing business symbols."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "workspace/360Auto-full-src"
EXPECTED = "7d9d985229974ac0cf8f882a9f606a8f905613fb3dd9687abc28ab274c67393c"
# Corrected UTF-16 scan: UI candidates resolve to MFC/CRT or generic wrappers.
# Keep the earlier iphlpapi loader candidate for product-versus-library review.
KEEP = {
    "0x738fbfc0": "iphlpapi.dll loader reference outside the observed MFC/CRT cluster; "
                  "product-versus-library ownership requires pseudocode review",
}


def main():
    path = ROOT / "business_seeds.json"
    data = json.loads(path.read_text(encoding="utf8"))
    if data["sha256"] != EXPECTED:
        raise ValueError("Manual review is bound to a different artifact.")
    archive = ROOT / "validation/rtti/scanner-before-manual-review.json"
    if archive.exists() or "manual_review" in data:
        raise ValueError("Review already recorded; preserve prior evidence.")
    archive.write_text(json.dumps(data, indent=2), encoding="utf8")
    excluded = []
    selected = []
    for seed in data["seeds"]:
        if seed["address"] in KEEP:
            seed["review_note"] = KEEP[seed["address"]]
            selected.append(seed)
        else:
            excluded.append({
                **seed,
                "reason": "SSL/certificate/CRT material, MFC source/UI/vftable evidence, or "
                          "generic system-library wrappers/text without product-specific semantics",
            })
    data.update(
        seeds=selected, selected_count=len(selected),
        manual_review={
            "authority": "analyst_inference_from_catalog_strings",
            "business_functions_confirmed": 0,
            "retained": "Network-library loader review candidate; decompiler validation required",
            "excluded": excluded,
            "scanner_archive": str(archive),
        },
    )
    path.write_text(json.dumps(data, indent=2), encoding="utf8")
    print(json.dumps({"selected": len(selected), "excluded": len(excluded)}))


if __name__ == "__main__":
    main()
