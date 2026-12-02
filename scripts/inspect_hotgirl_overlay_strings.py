"""Inspect only constant-store .data overlay bytes; no additional decryption."""
import hashlib
import json
import re
import sys

sys.dont_write_bytecode = True
from recover_hotgirl_strings import render
from resolve_hotgirl_pic import ELF, BASE, save


def main():
    im=ELF(BASE/"elf_copies/libhotgirl-x86.so")
    overlay_path=BASE/"deep_static/hotgirl_bss_overlay.json"
    overlay=json.loads(overlay_path.read_text(encoding="utf8"))
    known={int(a,0):v for a,v in overlay["data_overlay"].items()}
    owners={}
    for row in overlay["initializer_rows"]:
        if row["status"]!="recovered":continue
        for w in row["writes"]:
            a,n=int(w["address"],0),w["size"]
            for x in range(a,a+n):owners[x]=row["entry"]
    s=im.ss[".data"]
    buf=bytearray(im.blob(s))
    for a,v in known.items():buf[a-s["addr"]]=v
    rows=[]
    for match in re.finditer(rb"[\x20-\x7e]{4,}\0",buf):
        a,b=s["addr"]+match.start(),s["addr"]+match.end()
        if not all(x in known for x in range(a,b)):continue
        raw=bytes(match.group())
        rows.append({"elf_va":hex(a),"bytes_including_nul":len(raw),
                     **render(raw),"sha256":hashlib.sha256(raw).hexdigest(),
                     "initializers":sorted({owners[x] for x in range(a,b)}),
                     "authority":"all bytes including terminator explicitly written by admitted constant initializers"})
    task_terms=("activityTab","toolTab","hatgiong","train","tree","collect","bag","skill","faction","monster","quest")
    evidence={"artifact_sha256":im.sha,"overlay_sha256":hashlib.sha256(overlay_path.read_bytes()).hexdigest(),
              "record_count":len(rows),"strings":rows,
              "library_markers":[r for r in rows if r["text"] and re.search(r"(?i)(libcurl|curl\.se|CURLOPT_|CURL_SSL)",r["text"])],
              "exact_task_terms":{term:sum(r["text"]==term for r in rows) for term in task_terms},
              "qualification":"additional non-FNV family: constant stores expose library strings. No claim of complete string/object coverage or task ownership"}
    save(BASE/"deep_static/hotgirl_initializer_strings.json",evidence)
    print(json.dumps({"strings":len(rows),"library_markers":len(evidence["library_markers"]),
                      "exact_task_terms":evidence["exact_task_terms"]},indent=2))


if __name__=="__main__":
    main()
