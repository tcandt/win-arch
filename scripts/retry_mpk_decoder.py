"""Retry only unresolved AutoKHT decoder records with an explicit larger budget."""

import hashlib
import json
from pathlib import Path

import recover_core_strings as core
from recover_autokht_strings import FileBackedImage

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"workspace/AutoKHT-analysis"


def main():
    path=OUT/"recovered_strings_with_bss.json"
    catalog=json.loads(path.read_text(encoding="utf-8"))
    constants=json.loads((OUT/"bss_recovery/constants.json").read_text())
    FileBackedImage.overlay={int(k,16):v["value"] for k,v in constants["overlay"].items()}
    image=FileBackedImage(Path(catalog["target"]))
    assert hashlib.sha256(image.bytes).hexdigest()==catalog["sha256"]
    core.PRODUCT_LO,core.PRODUCT_HI=[int(x,16) for x in catalog["product_code_range"]]
    core.DATA_LO,core.DATA_HI=[int(x,16) for x in catalog["blob_scan_range"]]
    templates=core.discover_decoders(image)
    trials=[]
    for row in catalog["records"]:
        if row.get("checksum_verified"):continue
        address=int(row["decoder_va"],16)
        model=core.DecoderInterpreter(image,templates[address],int(row["blob_va"],16))
        model.step_budget=2000000
        trial={"decoder_va":row["decoder_va"],"budget":model.step_budget,
               "original_error":row.get("error"),"template_instructions":len(templates[address]["instructions"])}
        try:
            raw,checksum,latch=model.run()
            expected=templates[address]["expected"]
            if expected is None and checksum in templates[address].get("checksum_candidates",[]):
                expected=checksum
            text,encoding=core.decode_text(raw)
            verified=checksum==expected and latch==1 and model.regs["eax"]==model.DEST
            trial.update(checksum_verified=verified,checksum=hex(checksum),expected=hex(expected) if expected else None)
            if verified:
                row.pop("error",None)
                row.update(checksum_verified=True,decoded_string=text,encoding=encoding,
                           decoded_bytes=len(raw),decoded_sha256=hashlib.sha256(raw).hexdigest(),
                           checksum=hex(checksum),expected_checksum=hex(expected),
                           interpreter_steps=model.steps,decoder_ret_va=hex(templates[address]["ret"]),
                           status_cell_va=hex(templates[address]["latch"]),
                           blob_in_requested_range=True,decoder_variant=templates[address].get("variant","compact atomic/FNV"),
                           retry_budget=model.step_budget)
        except (ValueError,KeyError) as exc:
            trial.update(error=str(exc),last_pc=hex(model.pc),registers={k:hex(v) for k,v in model.regs.items()})
        trial["steps"]=model.steps
        trials.append(trial)
    for key in ("checksum_verified","decoded_texts","requested_range_verified"):
        catalog["statistics"][key]=sum(bool(r.get("checksum_verified")) and (
            r.get("decoded_string") is not None if key=="decoded_texts" else
            r.get("blob_in_requested_range") if key=="requested_range_verified" else True)
            for r in catalog["records"])
    catalog["retry_trials"]=trials
    path.write_text(json.dumps(catalog,ensure_ascii=False,indent=2),encoding="utf-8")
    (OUT/"bss_recovery/decoder_retry.json").write_text(json.dumps(trials,indent=2),encoding="utf-8")
    print(json.dumps({"statistics":catalog["statistics"],"trials":trials},indent=2))


if __name__=="__main__":
    main()
