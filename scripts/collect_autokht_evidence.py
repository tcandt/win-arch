"""Bind AutoKHT static evidence, annotate copies, and verify original hashes."""

import bisect
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct

from recover_autokht_strings import FileBackedImage
from recover_core_strings import disassembler, fnv1a
import trace_core_callers as trace

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/AutoKHT-analysis"
TARGET = ROOT / "targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65/AutoKHT.exe"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=True, indent=2), encoding="utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def xxh64(data):
    """Unsigned arithmetic counterpart of the observed five-prime hash backend."""
    mask = (1 << 64)-1
    p1,p2,p3,p4,p5 = (0x9E3779B185EBCA87,0xC2B2AE3D27D4EB4F,0x165667B19E3779F9,
                      0x85EBCA77C2B2AE63,0x27D4EB2F165667C5)
    def rol(x,n):
        x &= mask
        return ((x << n) | (x >> (64-n))) & mask
    def round64(acc,lane):
        return (rol(acc+lane*p2,31)*p1) & mask
    pos = 0
    if len(data) >= 32:
        values = [(p1+p2)&mask,p2,0,(-p1)&mask]
        while pos+32 <= len(data):
            for i in range(4):
                values[i] = round64(values[i],struct.unpack_from("<Q",data,pos+8*i)[0])
            pos += 32
        result = sum(rol(v,n) for v,n in zip(values,(1,7,12,18))) & mask
        for v in values:
            result = ((result ^ round64(0,v))*p1+p4) & mask
    else:
        result = p5
    result = (result+len(data)) & mask
    while pos+8 <= len(data):
        result = (rol(result ^ round64(0,struct.unpack_from("<Q",data,pos)[0]),27)*p1+p4) & mask
        pos += 8
    if pos+4 <= len(data):
        result = (rol(result ^ (struct.unpack_from("<I",data,pos)[0]*p1),23)*p2+p3) & mask
        pos += 4
    while pos < len(data):
        result = (rol(result ^ (data[pos]*p5),11)*p1) & mask
        pos += 1
    result ^= result >> 33
    result = (result*p2) & mask
    result ^= result >> 29
    result = (result*p3) & mask
    return (result ^ (result >> 32)) & mask


def independent_decoder_check(image, records):
    # These five transforms were transcribed from the separately exported C.
    rol = lambda x, n: ((x << n) | (x >> (8-n))) & 255
    specs = {
        0x4AAF30: (30, 20, lambda x: ((x ^ 0x24) - 0x2F) & 255, "Mobot.mpk", 0xA4C8C616),
        0x4AB020: (28, 12, lambda x: rol(((x ^ 0x58) + 0x38) & 255, 1), "%s\\%s", 0xC88BACB9),
        0x4AB120: (21, 30, lambda x: rol((x + 0x49) & 255, 6), "item_sell.json", 0xB914839F),
        0x4AB230: (24, 46, lambda x: (x + 0x1F) & 255, "blacklist_monster.json", 0xDE42C085),
        0x4AB330: (23, 28, lambda x: ((x ^ 0x8E) + 100) & 255, "tp_store.json", 0x0D92DBA7),
    }
    results = []
    for address, (cycle, count, transform, expected, expected_fnv) in specs.items():
        record = next(r for r in records if int(r["decoder_va"],16) == address)
        blob = image.read(int(record["blob_va"],16), cycle+count)
        decoded = bytearray()
        previous = 0
        for index in range(count):
            key_index = index % cycle
            key = blob[key_index]
            mixed = transform(blob[cycle+index])
            value = (~(((mixed+previous)&255) ^ key) if (key_index*key)&1 == 0
                     else -(((mixed-previous)&255) ^ key)) & 255
            previous = value ^ key
            decoded.append(previous)
        text = decoded.decode("utf-16le").rstrip("\0")
        passed = text == expected == record["decoded_string"] and fnv1a(decoded) == expected_fnv
        assert passed, hex(address)
        results.append({"decoder_va": hex(address), "decoded_string": text,
                        "checksum": hex(expected_fnv), "passed": passed,
                        "basis": "independent arithmetic transcribed from exported C; no native execution"})
    return results


def main():
    image = FileBackedImage(TARGET)
    catalog = load(OUT/"recovered_strings.json")
    assert digest(image.bytes) == catalog["sha256"]
    records = catalog["records"]
    verified = {int(r["decoder_va"],16): r for r in records if r.get("checksum_verified")}
    plain = load(OUT/"rtti/strings_catalog.json")
    trace.PRODUCT_LO = int(catalog["product_code_range"][0],16)
    trace.PRODUCT_HI = int(catalog["product_code_range"][1],16)
    bounds = trace.Boundaries(image)
    # This image contains genuine unaligned clang/MSVC ABI prologues.
    for signature in (b"\x55\x89\xe5\x53\x57\x56", b"\x55\x8b\xec\x53\x57\x56", b"\x55\x53\x57\x56"):
        for match in re.finditer(re.escape(signature), bounds.text):
            offset = match.start()
            if offset and bounds.text[offset-1] == 0xCC:
                bounds.heads.append(trace.PRODUCT_LO + offset)
    bounds.heads = sorted(set(bounds.heads))
    wanted = re.compile(r"Mobot[.]mpk|[.]mpk$|Settings|^-remote$|screencap|image/jpeg|MobotRemote|hctn_monster[.]json|item_sell[.]json|blacklist_monster[.]json|tp_store[.]json", re.I)
    callers = []
    for record in verified.values():
        if not wanted.search(record.get("decoded_string") or ""):
            continue
        for site in record["callers_in_text"]:
            address = int(site["call_site_va"],16)
            target = int(record["decoder_va"],16)
            raw = image.read(address,5)
            assert raw[0] == 0xE8 and address+5+struct.unpack("<i",raw[1:])[0] == target
            head = bounds.owner(address)
            flow = bounds.cfg(head,address) if head else {}
            callers.append({"text": record["decoded_string"], "decoder_va": hex(target),
                            "call_site_va": hex(address), "call_bytes": raw.hex(),
                            "caller_entry_candidate": hex(head) if head else None,
                            "cfg_reaches_site": flow.get("reaches_callsite"),
                            "cfg_issues": flow.get("issues",[]),
                            "qualification": "instruction bytes verified; ownership is a prologue/CFG inference"})
    cfiles = []
    exports = []
    symbols = {}
    for directory in ("decompiled","decompiled_followup"):
        index = load(OUT/directory/"index.json")
        exports.append({"directory": directory, "attempted": index["attempted"],
                        "emitted": index["emitted"], "failed": index["failed"],
                        "unattempted": index["unattempted"], "scoped_seeds": index["scoped_seed_outcomes"]})
        for path in (OUT/directory).rglob("*.c"):
            body = path.read_text(encoding="utf-8")
            address = int(re.search(r"Address:\s*([0-9a-f]{8})",body).group(1),16)
            name = re.search(r"\b([A-Za-z_]\w*_"+f"{address:08x}"+r")\s*\(",body)
            if name:
                symbols[name.group(1)] = address
            cfiles.append((path,address,body))
    annotated = OUT/"annotated"
    annotated.mkdir(exist_ok=True)
    source_evidence = []
    graph = []
    root_functions = {0x4aabb0,0x781d7e,0x79465e,0x78f86e,0x783386,0x786908,0x78c476,0xe857bc}
    for path, address, body in cfiles:
        references = []
        comments = []
        call_targets = set()
        for line_number, line in enumerate(body.splitlines(),1):
            for match in re.finditer(r"\b([A-Za-z_]\w*)\s*\(",line):
                name = match.group(1)
                va = symbols.get(name)
                if va is None and (raw := re.fullmatch(r"(?:thunk_)?FUN_([0-9a-f]{8})",name)):
                    va = int(raw.group(1),16)
                if va is not None and va != address:
                    call_targets.add(va)
                if va in verified and va != address:
                    text = verified[va].get("decoded_string")
                    if text is not None:
                        comments.append(f"/* Verified string at decoder {va:#x}: {json.dumps(text,ensure_ascii=True)} */")
                        references.append({"line":line_number,"decoder_va":hex(va),"decoded_string":text})
        destination = annotated/(path.parent.parent.name+"_"+path.name)
        destination.write_text("\n".join(comments)+"\n\n"+body,encoding="utf-8")
        source_evidence.append({"source":path.relative_to(OUT).as_posix(),"source_sha256":digest(path.read_bytes()),
                                "annotated":destination.relative_to(OUT).as_posix(),
                                "address":hex(address),"verified_strings":references,
                                "callee_mentions_in_C":[hex(x) for x in sorted(call_targets)]})
        if address in root_functions:
            flow = bounds.cfg(address)
            graph.append({"function_va":hex(address),"direct_calls":flow["direct_calls"],
                          "issues":flow["issues"],"instruction_starts":flow["instruction_starts"],
                          "qualification":"static direct flow only; computed/protected continuations remain unknown"})
    patterns = {
        "MFC":r"^CMFC|^CDialog$|^CWinApp$",
        "VIE_UI":r"^CVIE",
        "OpenSSL":r"OpenSSL|openssl-3[.]0[.]1",
        "curl":r"CLIENT libcurl",
        "zlib":r"inflate 1[.]2[.]11|deflate 1[.]2[.]11",
        "OpenCV":r"OpenCV|opencv|cv::|matchTemplate",
        "Lua":r"^Lua|LuaJIT|lua_[A-Za-z]|[.]lua$",
        "OCR":r"Tesseract|tesseract|^OCR$",
        "ImGui":r"ImGui",
        "memory_bot":r"^ReadProcessMemory$|^WriteProcessMemory$",
        "graphics":r"^DXGI|^D3D[0-9]|^Direct3D",
    }
    tech = {}
    alltext = [(r["va"],r["value"],"plaintext") for r in plain["strings"]]
    alltext += [(r["decoder_va"],r["decoded_string"],"verified_decoder")
                for r in verified.values() if r.get("decoded_string")]
    for category, pattern in patterns.items():
        hits = [{"va_or_decoder":va,"text":text,"kind":kind} for va,text,kind in alltext if re.search(pattern,text,re.I)]
        tech[category] = {"match_count":len(hits),"examples":hits[:8],
                          "scope":"only admitted plaintext and checksum-verified decoded strings"}
    data_section = next(s for s in image.pe.sections if s.Name.rstrip(b"\0") == b".data")
    raw_end = image.base+data_section.VirtualAddress+data_section.SizeOfRawData
    virtual_end = image.base+data_section.VirtualAddress+data_section.Misc_VirtualSize
    hash_assembly = [f"{i.address:#x} {i.mnemonic} {i.op_str}" for i in disassembler().disasm(image.read(0xc7ea1c,0x900),0xc7ea1c)]
    (OUT/"filename_hash_backend.asm").write_text("\n".join(hash_assembly),encoding="ascii")
    assert xxh64(b"") == 0xEF46DB3751D8E999
    assert xxh64(b"hello") == 0x26C7827D889F6DA3
    entries = load(OUT/"mpk_structure.json")["entries"]
    name_matches = []
    for text in sorted({r["decoded_string"] for r in verified.values() if r.get("decoded_string")}):
        if not re.fullmatch(r"[A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}",text):
            continue
        value = f"0x{xxh64(text.lower().encode('utf-8')):016x}"
        matched = [e["index"] for e in entries if e["name_hash_candidate"] == value]
        if matched:
            name_matches.append({"name":text,"hash64":value,"matching_entry_indices":matched,
                                 "basis":"XXH64 seed zero over lowercase UTF-8; exact table hash equality"})
    result = {"target_sha256":catalog["sha256"],"scope":"disk-only static; no target code execution",
              "string_statistics":catalog["statistics"],"independent_C_checks":independent_decoder_check(image,records),
              "data_raw_end_va":hex(raw_end),"data_virtual_end_va":hex(virtual_end),
              "missing_runtime_constant_cells":["0x14f9450","0x14f9454","0x14f9458","0x14f945c","0x14f9460","0x14f9464","0x14f9468"],
              "targeted_callers":callers,"exports":exports,"sources":source_evidence,
              "direct_call_graph":graph,"tech_stack_evidence":tech,
              "mpk_resource_name_matches":name_matches,
              "mpk_magic_operand_candidates":[hex(trace.PRODUCT_LO+m.start())
                  for m in re.finditer(re.escape(b"MPK\0"),bounds.text)],
              "limitations":["A C file emitted by Ghidra may represent an incomplete or mistyped body.",
                             "Names supplied as seeds are analyst labels, not recovered original symbols.",
                             "No match in the admitted string set never establishes absence of a library."]}
    save(OUT/"static_evidence.json",result)
    save(OUT/"source_hashes.json",{r["source"]:r["source_sha256"] for r in source_evidence})
    run_receipts = OUT/"mcp_receipts"
    run_receipts.mkdir(exist_ok=True)
    base = ROOT/"dist/workspace/workspace/AutoKHT-analysis"
    for label, folder, run in (("primary","decompiled","AutoKHT.exe-0ddf1760-q0iwbqi4"),
                                ("followup","decompiled_followup","AutoKHT.exe-0ddf1760-boy0iakl")):
        for name in ("export.json","section-scope.json","analysis-options.json"):
            source = base/folder/run/name
            if source.exists():
                shutil.copyfile(source,run_receipts/(label+"_"+name))
    inventory = load(OUT/"inventory.json")
    original_root = Path(inventory["root"])
    checks = []
    for row in inventory["entries"]:
        if row["kind"] == "file":
            data = (original_root/row["path"]).read_bytes()
            checks.append({"path":row["path"],"sha256":digest(data),
                           "unchanged":len(data)==row["bytes"] and digest(data)==row["sha256"]})
    assert all(c["unchanged"] for c in checks)
    save(OUT/"integrity_verification.json",{"all_originals_unchanged":True,"files":checks})
    print(json.dumps({"targeted_calls":len(callers),"C_files":len(cfiles),
                      "independent_C_checks":len(result["independent_C_checks"]),
                      "originals_unchanged":len(checks),"tech_counts":{k:v["match_count"] for k,v in tech.items()}},indent=2))


if __name__ == "__main__":
    main()
