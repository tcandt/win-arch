"""Bind Layer 3 conclusions to static bytes, MCP receipts, and unchanged sources."""
import hashlib
import json
from pathlib import Path
import re
import struct

from annotate_layer3 import RUNS, SENSITIVE_DECODERS
from recover_autokht_strings import FileBackedImage

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/AutoKHT-analysis"
QUARANTINE = {
    0xee8c48: "generic WebSocket/library candidate; no product behavioral conclusion",
    0xe88b47: "library/interior candidate with bad-instruction truncation",
}
SUPPORT = {
    0xba547a,0xba75c4,0xba814e,0xbb890a,0xbb8a7a,0xb9c154,0xc7658e,0xc724a4,
    0x86e7cc,0xe7c978,
}


def load(name):
    return json.loads((OUT / name).read_text(encoding="utf-8"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    catalog = load("layer3_string_catalog.json")
    original = load("recovered_strings_with_bss.json")
    sources = load("layer3_source_evidence.json")
    image = FileBackedImage(Path(original["target"]))
    assert hashlib.sha256(image.bytes).hexdigest() == original["sha256"]
    source_by_va = {int(Path(s["source"]).name[:8],16):s for s in sources["sources"]}
    attempts, batches, copy_checks = [], [], []
    for folder, run in RUNS.items():
        index = load(folder + "/index.json")
        exported = {int(f["address"],16):f for f in index["functions"]}
        batches.append({"folder":folder,"run":run,"attempted":index["attempted"],
                        "C_emitted":index["emitted"],"fallback":index["failed"]})
        for row in index["scoped_seed_outcomes"]:
            requested = int(row["address"],16)
            actual = int(row.get("function_address",row["address"]),16)
            emitted = exported.get(actual,{})
            role = ("quarantined" if actual in QUARANTINE else
                    "supporting_transport" if actual in SUPPORT else "product_candidate")
            item = {"batch":folder,"requested_va":hex(requested),"actual_function_va":hex(actual),
                    "remapped":requested != actual,"selection_status":row["status"],
                    "export_status":emitted.get("status","unknown"),"classification":role,
                    "limitations":QUARANTINE.get(actual)}
            if actual in source_by_va:
                item["C_source"] = source_by_va[actual]["source"]
                item["C_sha256"] = source_by_va[actual]["sha256"]
                item["warnings"] = source_by_va[actual]["warnings"]
            attempts.append(item)
        tool_source = ROOT / "dist/workspace/workspace/AutoKHT-analysis" / folder / run / "source"
        for path in tool_source.rglob("*"):
            if not path.is_file():
                continue
            copied = OUT / folder / path.relative_to(tool_source)
            assert path.read_bytes() == copied.read_bytes(),copied
            copy_checks.append({"file":copied.relative_to(OUT).as_posix(),"sha256":digest(copied)})
    for source in sources["sources"]:
        assert digest(OUT/source["source"]) == source["sha256"]
        assert (OUT/source["annotated"]).exists()
    original_rows = [r for r in original["records"] if isinstance(r.get("decoded_string"),str)]
    assert len(original_rows) == len(catalog["all_records"]) == 2843
    identity = lambda r: (r["decoder_va"],r.get("blob_va"))
    assert [identity(r) for r in original_rows] == [identity(r) for r in catalog["all_records"]]
    for before, after in zip(original_rows,catalog["all_records"]):
        assert before["callers_in_text"] == after["callers_in_text"]
        if int(before["decoder_va"],16) not in SENSITIVE_DECODERS:
            assert before["decoded_string"] == after["decoded_string"]
        else:
            assert after["redacted"] and after["decoded_string"].startswith("[REDACTED")
    manifest = {"target_sha256":original["sha256"],"batches":batches,"attempts":attempts,
                "priority_product_seeds":[r for r in attempts if r["classification"]=="product_candidate"],
                "supporting_transport_seeds":[r for r in attempts if r["classification"]=="supporting_transport"],
                "quarantined_seeds":[r for r in attempts if r["classification"]=="quarantined"],
                "mpk_entry_decoders":load("layer3_callers.json")["mpk_decoders"],
                "known_json_loaders":[hex(v) for v in (0x4aadb0,0x4aade0,0x4aae10,0x42b2e0)],
                "limits":["Product ownership is context-supported, not a compiler/library partition proof.",
                          "Supporting transport helpers are not claimed as proprietary business algorithms.",
                          "Fallback P-code covers the analyzed body only; source equivalence is unknown."]}
    (OUT/"layer3_seeds.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
    constants = []
    for va in (0x134d188,0x134ce7c,0x134ce80,0x133e0b8,0x1349628,0x1349634):
        raw = image.read(va,16)
        constants.append({"va":hex(va),"hex":raw.hex(),"DWORD0":hex(struct.unpack_from("<I",raw)[0]),
                          "FourCC0":raw[:4].decode("ascii",errors="replace")})
    imports = {}
    for library in getattr(image.pe,"DIRECTORY_ENTRY_IMPORT",[]):
        for symbol in library.imports:
            imports[symbol.address] = (library.dll.decode("ascii") + "!" +
                (symbol.name.decode("ascii") if symbol.name else f"ordinal_{symbol.ordinal}"))
    selected_iat = {hex(va):imports.get(va,"unresolved") for va in
                    (0x143087c,0x1430b04,0x14309d4,0x1430ef4,0x1430ef8,0x1430bb4,
                     0x1430b64,0x143084c)}
    bss = load("bss_recovery/constants.json")["overlay"]
    framing_globals = []
    for va in range(0x14f3630,0x14f364c,4):
        cells = [bss.get(hex(va+k)) or bss.get(f"0x{va+k:08x}") for k in range(4)]
        if all(c is not None for c in cells):
            value = int.from_bytes(bytes(c["value"] for c in cells),"little")
            framing_globals.append({"va":hex(va),"value":value})
    boundaries = []
    for source in sources["sources"]:
        body = (OUT/source["source"]).read_text(encoding="utf-8")
        for number,line in enumerate(body.splitlines(),1):
            for match in re.finditer(r"\b(?:FUN|UNK)_([0-9a-fA-F]{8})\b",line):
                va = int(match.group(1),16)
                section = next((s.Name.rstrip(b"\0").decode("ascii") for s in image.pe.sections
                    if image.base+s.VirtualAddress <= va <
                    image.base+s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)),None)
                if section and section.startswith(".fucker"):
                    boundaries.append({"source":source["source"],"original_C_line":number,
                                       "target_va":hex(va),"section":section,"C_line":line.strip()})
    pointers = []
    for section in image.pe.sections:
        if section.Name.rstrip(b"\0") != b".rdata":
            continue
        raw = section.get_data()
        for offset in range(0,len(raw)-3,4):
            if struct.unpack_from("<I",raw,offset)[0] == 0xbe75d0:
                pointers.append(hex(image.base+section.VirtualAddress+offset))
    result = {"target_sha256":original["sha256"],"raw_rdata_constants":constants,
              "selected_IAT_names":selected_iat,"framing_BSS_DWORDs":framing_globals,
              "mpk_root_rdata_pointers":pointers,"protected_C_references":boundaries,
              "warning_sources":[{"source":s["source"],"warnings":s["warnings"]}
                                 for s in sources["sources"] if s["warnings"]],
              "validation":{"catalog_records_preserved":2843,
                            "C_originals_match_MCP":len(sources["sources"]),
                            "all_copied_artifacts_match_MCP":len(copy_checks),
                            "annotations":sum(len(s["strings"]) for s in sources["sources"]),
                            "seed_attempts":len(attempts),"remaps":[r for r in attempts if r["remapped"]],
                            "sensitive_annotation_literals_redacted":len(SENSITIVE_DECODERS)},
              "copied_artifact_hashes":copy_checks}
    (OUT/"layer3_static_evidence.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    selected_sources = []
    for va in (0xbe75d0,0x4021b0,0x4a75d0,0xb42122,0xbc07c0,0x6856d0,0x671700,
               0x672280,0x6833e0,0xbed830,0xbed9a0,0x4a92b0,0x48d0e0,0x48d770,
               0x4aa2c0,0x4e5770,0x5f9450,0x5f9cd0,0x5fa900,0x41dc80,0x4aabb0,
               0x42b2e0,0x65a860,0x65ae20,0x65afc0,0x65c700,0xb9c154,0xbb8a7a,
               0xc7658e,0x4ef050,0x4ef590,0x4ef9f0,0x4f0480,0x4f0f40,0x4f1420,
               0x4f1850,0x4f19e0,0x4f2ac0,0xcc1fd0):
        source = source_by_va[va]
        selected_sources.append({
            "va":hex(va),"original_C":source["source"],"annotated_C":source["annotated"],
            "sha256":source["sha256"],"original_line_refs":source["strings"],
            "warnings":source["warnings"]})
    (OUT/"layer3_report_sources.json").write_text(json.dumps(selected_sources,indent=2),
                                                encoding="utf-8")
    appendix = ["# Layer 3: Source Evidence Index", "",
                "C files are decompiler approximations, not original source.",
                "JSON line references refer to original C before adding annotations.",
                "", "| VA | Original C | Annotated C |", "|---|---|---|"]
    for source in selected_sources:
        original_path = (OUT/source["original_C"]).as_posix()
        annotated_path = (OUT/source["annotated_C"]).as_posix()
        appendix.append(f"| `{source['va']}` | [C]({original_path}) | [C + strings]({annotated_path}) |")
    (OUT/"LAYER3_SOURCE_INDEX.md").write_text("\n".join(appendix)+"\n",encoding="utf-8")
    print(json.dumps({"validation":result["validation"],"rdata":constants,
                      "IAT":selected_iat,"BSS":framing_globals,"root_pointers":pointers},indent=2))


if __name__ == "__main__":
    main()
