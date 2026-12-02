"""Cross-check three recognized ELF decoder ranges in isolated Unicorn memory."""
import hashlib
import json
import struct
import sys

sys.dont_write_bytecode = True
import unicorn as uc
from unicorn import x86_const as xr
from recover_hotgirl_strings import BlobCPU, discover, fnv1a
from resolve_hotgirl_pic import ELF, BASE, StaticCPU, save


def check(im, template, row, overlay):
    cpu=BlobCPU(im,template,row,overlay)
    expected,proof=cpu.run()
    entry,end=template["entry"],template["end"]
    m=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
    pages=set()
    def ensure(a,n):
        for p in range(a & ~4095,(a+n+4095) & ~4095,4096):
            if p in pages:continue
            m.mem_map(p,4096);pages.add(p)
            for s in im.sections:
                if not s["flags"] & 2 or s["type"]==8:continue
                lo,hi=max(p,s["addr"]),min(p+4096,s["addr"]+s["file_bytes"])
                if lo<hi:m.mem_write(lo,im.read_file(lo,hi-lo))
            for a0,v in im.reloc_bytes.items():
                if p<=a0<p+4096:m.mem_write(a0,bytes([v]))
            for a0,v in overlay.items():
                if p<=a0<p+4096:m.mem_write(a0,bytes([v]))
    ensure(entry,end-entry)
    ensure(StaticCPU.STACK-0x10000,0x11000)
    stop=0x71000000
    ensure(stop,4096)
    for offset,value in ((0,stop),(4,int(row["cache"],16)),(8,int(row["source"],16))):
        m.mem_write(StaticCPU.STACK+offset,struct.pack("<I",value))
    dest=int(row["cache"],16)
    latches=[int(a,16) for a in proof["latches"]]
    ensure(dest,len(expected))
    for a in latches:
        ensure(a,4)
        m.mem_write(a,b"\0"*4)
    m.reg_write(xr.UC_X86_REG_ESP,StaticCPU.STACK)
    for name in ("eax","ebx","ecx","edx","esi","edi","ebp"):
        m.reg_write(getattr(xr,"UC_X86_REG_"+name.upper()),0xa5a5a5a5)
    writes=[]
    def missing(u,access,a,n,value,user):
        s=im.section(a)
        if all(p in overlay for p in range(a,a+n)):
            ensure(a,n)
            return True
        if s is None or s["type"]==8 or a+n>s["addr"]+s["file_bytes"]:return False
        ensure(a,n)
        return True
    def guard_write(u,access,a,n,value,user):
        if StaticCPU.STACK-0x10000<=a and a+n<=StaticCPU.STACK+0x100:return
        if not (dest<=a and a+n<=dest+len(expected) or
                any(l<=a and a+n<=l+4 for l in latches)):
            raise ValueError(f"slice wrote outside declared cache/latch: {a:#x}")
        writes.append((a,n,value))
    executed=0
    def guard_code(u,a,n,user):
        nonlocal executed
        executed+=1
        if a not in template["code"]:
            raise ValueError(f"slice left admitted decoder instructions: {a:#x}")
        instruction=template["code"][a]
        if instruction.mnemonic in ("int","syscall","sysenter"):
            raise ValueError("system operation refused")
    m.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED,missing)
    m.hook_add(uc.UC_HOOK_MEM_WRITE,guard_write)
    m.hook_add(uc.UC_HOOK_CODE,guard_code)
    m.emu_start(entry,stop,count=2000000)
    observed=bytes(m.mem_read(dest,len(expected)))
    return {
        "decoder":row["decoder"],"source":row["source"],"cache":row["cache"],
        "slice_end_exclusive":hex(end),"windows_environment":False,
        "initial_gpr_pattern":"0xa5a5a5a5","instructions":executed,
        "output_bytes":len(expected),"sha256":hashlib.sha256(observed).hexdigest(),
        "fnv1a":hex(fnv1a(observed)),"expected_fnv1a":row["fnv1a"],
        "all_bytes_match_python":observed==expected,
        "checksum_matches_catalog":fnv1a(observed)==int(row["fnv1a"],16),
        "returned_to_sentinel":m.reg_read(xr.UC_X86_REG_EIP)==stop,
        "latch_values":{hex(a):int.from_bytes(m.mem_read(a,4),"little") for a in latches},
        "native_loader_used":False}


def main():
    im=ELF(BASE/"elf_copies/libhotgirl-x86.so")
    catalog_path=BASE/"deep_static/hotgirl_strings_catalog.json"
    catalog=json.loads(catalog_path.read_text(encoding="utf8"))
    overlay_path=BASE/"deep_static/hotgirl_bss_overlay.json"
    overlay={int(k,16):v for k,v in json.loads(overlay_path.read_text(encoding="utf8"))["overlay"].items()}
    templates,_,_=discover(im)
    rows=catalog["strings"]
    chosen=[]
    for text in ("GameAPI","AddNpc","SendGameStatus"):
        row=next((r for r in rows if r["text"]==text),None)
        if row is not None:chosen.append(row)
    if len(chosen)!=3:raise ValueError("three selected public samples unavailable")
    checks=[check(im,templates[int(r["decoder"],16)],r,overlay) for r in chosen]
    result={"sha256":im.sha,"unicorn_version":uc.__version__,"load_bias":0,
            "catalog_sha256":hashlib.sha256(catalog_path.read_bytes()).hexdigest(),
            "overlay_sha256":hashlib.sha256(overlay_path.read_bytes()).hexdigest(),
            "requested_wa_tool_status":"ELF unsupported: PEFormatError; see pic_bss_checks.json",
            "checks":checks,
            "passed":all(r["all_bytes_match_python"] and r["checksum_matches_catalog"] and r["returned_to_sentinel"] for r in checks),
            "scope":"private decoder slices, source constants, explicit overlay, cache/latch and stack; no payload entrypoint, imports or system calls"}
    save(BASE/"deep_static/hotgirl_strings_checks.json",result)
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
