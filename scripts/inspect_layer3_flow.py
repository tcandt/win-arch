"""Bounded static summaries for adaptive seed selection."""
import json
from pathlib import Path
import re
import struct
from recover_autokht_strings import FileBackedImage
from trace_layer3_callers import Trace
from annotate_layer3 import display_text

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"workspace/AutoKHT-analysis"
TARGET=ROOT/"targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65/AutoKHT.exe"


def main():
    t=Trace(FileBackedImage(TARGET))
    cat=json.loads((OUT/"recovered_strings_with_bss.json").read_text(encoding="utf-8"))
    dec={int(r["decoder_va"],16):display_text(int(r["decoder_va"],16),r["decoded_string"])
         for r in cat["records"] if r.get("decoded_string")}
    addresses=[0xbe75d0,0x65a860,0x658020,0x666750,0x666400,0x666300,0xbed830,0xbed9a0,
               0xc724a4,0xb9c154,0x8677ec,0x86e7cc,0xbe9ce0,0x5b5e20,0x5b46b0,0x5b61f0,
               0x4ef9f0,0x4f2ac0,0x4e5d20,0x671700,0x672280,0x6833e0,0x6669d0,
               0x48d0e0,0x48d770,0x4aa2c0,0x4a92b0,0x4aabb0]
    results=[]
    for head in addresses:
        seen,calls,issues=t.cfg(head)
        callers=[]
        for site in t.calls.get(head,[]):
            owner,reaches,problems=t.owner(site)
            callers.append({"site":hex(site),"owner":hex(owner) if owner else None,"CFG":reaches})
        strings=[{"target":c["target_va"],"site":c["call_site_va"],"text":dec[int(c["target_va"],16)]}
                 for c in calls if int(c["target_va"],16) in dec]
        results.append({"va":hex(head),"instructions":len(seen),"callers":callers,"strings":strings,
                        "calls":list(dict.fromkeys(c["target_va"] for c in calls)),"issues":issues})
    (OUT/"layer3_adaptive_flow.json").write_text(json.dumps(results,ensure_ascii=True,indent=2),encoding="utf-8")
    for r in results:
        print(json.dumps(r,ensure_ascii=True))


if __name__=="__main__":
    main()
