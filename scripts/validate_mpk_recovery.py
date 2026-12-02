"""Cross-check arithmetic initializer results with isolated WinArch MCP receipts."""

import hashlib
import json
from pathlib import Path
import shutil

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"workspace/AutoKHT-analysis"


def main():
    constants=json.loads((OUT/"bss_recovery/constants.json").read_text())
    initializers={int(r["entry_va"],16):r for r in constants["initializers"]}
    cases=[(0x79F910,"slice-vsevh18q"),(0x79F650,"slice-gbotq6hk"),(0x79F8B0,"slice-syjw4zuz")]
    receipts=OUT/"bss_recovery/mcp_receipts"
    receipts.mkdir(exist_ok=True)
    checks=[]
    for address,run in cases:
        source=ROOT/"dist/workspace/emulation"/run/"result.json"
        data=source.read_bytes()
        observed=json.loads(data)
        assert observed["completed"] and observed["stop_reason"]=="range_end"
        assert observed["windows_environment"]["enabled"] is False
        assert observed["execution_scope"]=="slice"
        assert observed["sha256"]==constants["target_sha256"]
        assert int(observed["start_rva"],16)+int(observed["image_base"],16)==address
        model=initializers[address]
        bytes_observed={}
        for row in observed["read_back"]:
            base=int(row["address"],16)
            for offset,value in enumerate(bytes.fromhex(row["hex"])):
                bytes_observed[base+offset]=value
        compared=0
        for va,value in model["final_bytes"].items():
            if int(va,16) not in bytes_observed: continue
            assert bytes_observed[int(va,16)]==value,(address,va)
            compared+=1
        assert compared==len(model["final_bytes"])
        shutil.copyfile(source,receipts/f"{address:08x}_unicorn.json")
        checks.append({"initializer_va":hex(address),"compared_bytes":compared,
                       "all_bytes_equal":True,"MCP_steps":observed["steps"],
                       "receipt_sha256":hashlib.sha256(data).hexdigest()})
    inventory=json.loads((OUT/"inventory.json").read_text())
    files=[]
    for row in inventory["entries"]:
        if row["kind"]!="file": continue
        data=(Path(inventory["root"])/row["path"]).read_bytes()
        actual=hashlib.sha256(data).hexdigest()
        assert actual==row["sha256"] and len(data)==row["bytes"]
        files.append({"path":row["path"],"bytes":len(data),"sha256":actual,"unchanged":True})
    manifest=json.loads((OUT/"mpk_extraction_manifest.json").read_text())
    constants_hash=hashlib.sha256((OUT/"bss_recovery/constants.json").read_bytes()).hexdigest()
    assert manifest["constants_sha256"]==constants_hash
    self_tests=json.loads((OUT/"mpk_self_test.json").read_text())
    assert self_tests["constants_sha256"]==constants_hash and self_tests["all_four_json_passed"]
    extraction=[]
    for row in manifest["entries"]:
        data=(OUT/"mpk_extracted"/row["output_file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest()==row["output_sha256"]
        assert len(data)==row["expected_output_size"]
        extraction.append({"index":row["index"],"hash_and_size_match":True})
    source_hashes=json.loads((OUT/"source_hashes.json").read_text())
    for path,expected in source_hashes.items():
        assert hashlib.sha256((OUT/path).read_bytes()).hexdigest()==expected,path
    catalog=json.loads((OUT/"recovered_strings_with_bss.json").read_text(encoding="utf-8"))
    assert catalog["bss_overlay_sha256"]==constants_hash
    assert all(r.get("checksum_verified") for r in catalog["records"])
    names=json.loads((OUT/"mpk_entry_names.json").read_text())
    assert len(names["entries"])==16
    for a,b in zip(names["entries"],manifest["entries"]):
        assert a["output_sha256"]==b["output_sha256"] and a["index"]==b["index"]
    delta=json.loads((OUT/"bss_recovery/string_recovery_delta.json").read_text())
    assert delta["newly_verified"]==813
    assert delta["augmented_sha256"]==hashlib.sha256((OUT/"recovered_strings_with_bss.json").read_bytes()).hexdigest()
    evidence={"initializer_MCP_cross_checks":checks,"all_originals_unchanged":True,"original_files":files,
              "all_extracted_hashes_and_sizes_match":True,"extracted_checks":extraction,
              "original_C_files_unchanged":len(source_hashes),"all_decoder_records_verified":len(catalog["records"]),
              "newly_recovered_decoder_records":813,"constants_sha256":constants_hash,
              "self_test_and_catalog_provenance_match":True}
    (OUT/"mpk_recovery_validation.json").write_text(json.dumps(evidence,indent=2),encoding="utf-8")
    print(json.dumps({"MCP_cross_checked_initializers":len(checks),"original_files_unchanged":len(files),
                      "extracted_files_verified":len(extraction),"original_C_files_unchanged":len(source_hashes),
                      "FNV_records_verified":len(catalog["records"])},indent=2))


if __name__=="__main__":
    main()
