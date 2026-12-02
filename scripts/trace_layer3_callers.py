"""Byte-bound direct CALL evidence and qualified x86 function ownership."""
import bisect
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct

from recover_autokht_strings import FileBackedImage
from recover_core_strings import disassembler
from capstone.x86 import X86_OP_IMM

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/AutoKHT-analysis"
MPK = [0xc2d620,0xc315a0,0xc367e0,0xc38c10,0xc3a6f0,0xc3c270,0xc401a0,0xc431b0,0xc476c0]
KNOWN = [0x40a590,0x40adf0,0x4a75d0,0x4aabb0,0x4aadb0,0x4aade0,0x4aae10,0x42b2e0]


class Trace:
    def __init__(self, image):
        self.image = image
        s = next(s for s in image.pe.sections if s.Name.rstrip(b"\0") == b".text")
        self.lo = image.base+s.VirtualAddress
        self.text = s.get_data()[:s.Misc_VirtualSize]
        self.hi = self.lo+len(self.text)
        heads = set(KNOWN)
        for sig in (b"\x55\x89\xe5", b"\x55\x8b\xec", b"\x55\x53\x57\x56", b"\x53\x57\x56",
                    b"\x56\x8b\xf1", b"\x53\x8b\xdc"):
            for m in re.finditer(re.escape(sig), self.text):
                p = m.start()
                if p and self.text[p-1] in (0xcc,0x90,0xc3):
                    heads.add(self.lo+p)
        self.calls = defaultdict(list)
        for m in re.finditer(b"\xe8", self.text):
            p = m.start()
            if p+5 <= len(self.text):
                site = self.lo+p
                target = site+5+struct.unpack_from("<i", self.text, p+1)[0]
                if self.lo <= target < self.hi:
                    self.calls[target].append(site)
        signatures = (b"\x55\x89\xe5", b"\x55\x8b\xec", b"\x55\x53\x57\x56",
                      b"\x53\x57\x56", b"\x56\x8b\xf1", b"\x53\x8b\xdc")
        for target in self.calls:
            if self.text[target-self.lo:target-self.lo+8].startswith(signatures):
                heads.add(target)
        for section in image.pe.sections:
            if section.Name.rstrip(b"\0") != b".rdata":
                continue
            raw = section.get_data()
            for p in range(0,len(raw)-3,4):
                target = struct.unpack_from("<I",raw,p)[0]
                if self.lo <= target < self.hi and self.text[target-self.lo:target-self.lo+8].startswith(signatures):
                    heads.add(target)
        self.heads = sorted(heads)
        self.cache = {}
        self.md = disassembler()

    def cfg(self, head):
        if head in self.cache:
            return self.cache[head]
        seen, pending, calls, issues = set(), [head], [], []
        high = min(self.hi, head+0x30000)
        while pending and len(seen) < 65000:
            pc = pending.pop()
            while head <= pc < high and pc not in seen:
                p = pc-self.lo
                i = next(self.md.disasm(self.text[p:p+15], pc, count=1), None)
                if i is None:
                    issues.append({"va": hex(pc), "reason": "undecodable"})
                    break
                seen.add(pc)
                if i.mnemonic == "call":
                    if i.operands[0].type == X86_OP_IMM:
                        calls.append({"call_site_va": hex(pc), "target_va": hex(i.operands[0].imm & 0xffffffff)})
                if i.mnemonic in ("ret","int3","ud2"):
                    break
                if i.mnemonic.startswith("j"):
                    if i.operands[0].type == X86_OP_IMM:
                        dest = i.operands[0].imm & 0xffffffff
                        if head <= dest < high:
                            pending.append(dest)
                        else:
                            issues.append({"va": hex(pc), "target": hex(dest), "reason": "branch outside CFG window"})
                    else:
                        issues.append({"va": hex(pc), "reason": "computed jump"})
                    if i.mnemonic == "jmp":
                        break
                pc += i.size
        if pending:
            issues.append({"reason": "instruction budget", "remaining": len(pending)})
        self.cache[head] = (seen, calls, issues)
        return self.cache[head]

    def owner(self, site):
        at = bisect.bisect_right(self.heads, site)
        candidates = self.heads[max(0,at-8):at][::-1]
        for head in candidates:
            if site-head > 0x30000:
                continue
            seen, calls, issues = self.cfg(head)
            if site in seen:
                return head, True, issues
        return (candidates[0] if candidates else None), False, []


def main():
    cat = json.loads((OUT/"layer3_string_catalog.json").read_text())
    source = json.loads((OUT/"recovered_strings_with_bss.json").read_text(encoding="utf-8"))
    image = FileBackedImage(Path(source["target"]))
    assert hashlib.sha256(image.bytes).hexdigest() == source["sha256"]
    trace = Trace(image)
    selected = {int(r["decoder_va"],16): r for r in cat["all_records"] if r["groups"]}
    rows = []
    byhead = defaultdict(list)
    for dec, record in selected.items():
        declared = {int(c["call_site_va"],16) for c in record["callers_in_text"]}
        for site in trace.calls.get(dec,[]):
            head, reaches, issues = trace.owner(site)
            item = {"decoder_va":hex(dec),"decoded_string":record["decoded_string"],
                    "groups":record["groups"],"call_site_va":hex(site),
                    "call_bytes":image.read(site,5).hex(),"caller_function_va":hex(head) if head else None,
                    "cfg_reaches_callsite":reaches,"cfg_issues":issues,"catalog_also_contains":site in declared,
                    "boundary_authority":"padded prologue plus bounded direct CFG; no symbol/debug authority"}
            rows.append(item)
            if head is not None:
                byhead[head].append(item)
    functions = []
    for head, refs in sorted(byhead.items()):
        seen, calls, issues = trace.cfg(head)
        functions.append({"function_va":hex(head),"instruction_count":len(seen),
                          "references":refs,"direct_calls":calls,"cfg_issues":issues,
                          "groups":sorted({g for r in refs for g in r["groups"]}),
                          "function_start_bytes":image.read(head,20).hex()})
    roots = {int(r["caller_function_va"],16) for r in rows
             if int(r["decoder_va"],16) in MPK and r["cfg_reaches_callsite"]}
    for head in sorted(roots):
        for site in trace.calls.get(head,[]):
            owner, reaches, issues = trace.owner(site)
            if owner is not None and owner not in byhead:
                seen,calls,flow_issues = trace.cfg(owner)
                functions.append({"function_va":hex(owner),"instruction_count":len(seen),
                                  "references":[],"direct_calls":calls,"cfg_issues":flow_issues,
                                  "groups":["deployment_parent"],"calls_mpk_root":hex(head),
                                  "call_site_va":hex(site),"cfg_reaches_callsite":reaches})
    output = {"target":source["target"],"target_sha256":source["sha256"],
              "image_base":hex(image.base),"text_range":[hex(trace.lo),hex(trace.hi)],
              "mpk_decoders":[hex(x) for x in MPK],"mpk_caller_roots":[hex(x) for x in sorted(roots)],
              "callers":rows,"functions":functions,
              "limits":["Raw E8 scans can include data/interior false positives; CFG evidence is separate.",
                        "Function entry ownership remains inferred; computed jumps/protected branches may truncate traversal.",
                        "Business references rank candidates; they do not prove every byte is original product code."]}
    (OUT/"layer3_callers.json").write_text(json.dumps(output,ensure_ascii=True,indent=2),encoding="utf-8")
    summary = []
    for f in functions:
        if any(g in f["groups"] for g in ("deployment","deployment_parent","adb","ipc")) or (
                len(f["references"]) > 7 and int(f["function_va"],16)>0x500000):
            summary.append({"va":f["function_va"],"instructions":f["instruction_count"],
                            "groups":f["groups"],"refs":[r["decoded_string"][:120] for r in f["references"]][:18],
                            "calls":list(dict.fromkeys(c["target_va"] for c in f["direct_calls"]))[:30],
                            "issues":f["cfg_issues"][:3]})
    (OUT/"layer3_function_preview.json").write_text(json.dumps(summary,ensure_ascii=True,indent=2),encoding="utf-8")
    print(json.dumps({"callers":len(rows),"functions":len(functions),"mpk_roots":output["mpk_caller_roots"]}))


if __name__ == "__main__":
    main()
