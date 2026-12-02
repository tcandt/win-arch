"""Read-only FDE-bound direct call and resource-edge inventory for selected ELF."""
import collections
import hashlib
import json
import struct
import sys

sys.dont_write_bytecode = True
from capstone.x86 import X86_OP_IMM
from resolve_hotgirl_pic import ELF, BASE, save


def main():
    im=ELF(BASE/"elf_copies/libhotgirl-x86.so")
    hdr=im.ss[".eh_frame_hdr"]
    pairs=list(struct.iter_unpack("<ii",im.blob(hdr)[12:]))
    fdes={hdr["addr"]+a:hdr["addr"]+f for a,f in pairs}
    spans={}
    for a,f in fdes.items():
        data=im.read_file(f,16)
        length,cie_delta,rel,size=struct.unpack("<IIiI",data)
        if f+8+rel!=a:
            raise ValueError("FDE start differs from header inventory")
        spans[a]=size
    syms=list(struct.iter_unpack("<IIIBBH",im.blob(".dynsym")))
    strings=im.blob(".dynstr")
    names={n:strings[s[0]:].split(b"\0")[0].decode("utf8","replace") for n,s in enumerate(syms)}
    plt={im.ss[".plt"]["addr"]+16*(n+1):names[info>>8]
         for n,(a,info) in enumerate(struct.iter_unpack("<II",im.blob(".rel.plt")))}
    selected={0x64c17a,0x68d4c0,0x77a46c,0x7bffde,
              0x6da746,0x6d996c,0x779798,0x68c3f2,0x68caae,0x68d3f0,
              0x6d8185,0x6e0254,0x6dfede,0x6e1074,0x6e6852,
              0x76cb14,0x7765d1,0x70b67d,0x806164,0x85f3f0,
              0x6dcfba,0x6dcf80,0x6ddaab,0x6de874,0x739044,0x7390b8,
              0x739733,0x758e14,0x75890c,0x70ba11,0x76b667,0x70df94,
              0xd673bd,0xd6806c,0xd6b03a,0x783266,0x7abccc,0x7a6c7c}
    # Whole-inventory direct CALL scan, not a raw E8-byte occurrence scan.
    target=0x85f3f0
    callers=[]
    relevant_callers=collections.defaultdict(list)
    functions=[]
    consumed=0
    for a,size in sorted(spans.items()):
        section=im.section(a)
        if section is None or section["name"]!=".text":continue
        code=im.read_file(a,size)
        calls,system=[],[]
        for address,n,mnemonic,operands in im.decoder.disasm_lite(code,a):
            consumed+=n
            if mnemonic=="call":
                try:destination=int(operands,0)
                except ValueError:destination=None
                if destination==address+n:continue
                row={"callsite":hex(address),"destination":hex(destination) if destination is not None else None,
                     "operand":operands,"import":plt.get(destination),
                     "kind":"direct" if destination is not None else "indirect"}
                calls.append(row)
                if destination==target:
                    callers.append({"caller":hex(a),"caller_FDE_bytes":size,**row})
                if destination in selected:
                    relevant_callers[hex(destination)].append({"caller":hex(a),**row})
            elif mnemonic in ("int","syscall","sysenter"):
                system.append({"pc":hex(address),"instruction":mnemonic+" "+operands})
        if a in selected:
            functions.append({"elf_va":hex(a),"ghidra_va":hex(a+0x10000),"FDE_bytes":size,
                              "end_exclusive":hex(a+size),"body_sha256":hashlib.sha256(code).hexdigest(),
                              "calls":calls,"system_operations":system})
    relocations=[r for r in im.relocations if r["resolved_bias_zero"]==hex(target)]
    result={"artifact_sha256":im.sha,"fde_count":len(spans),"decoded_FDE_instruction_bytes":consumed,
            "functions":functions,"direct_callers_by_selected_entry":dict(relevant_callers),
            "dynamic_fnv":{"entry":hex(target),"direct_callers":callers,
                           "relocation_function_pointers":relocations,
                           "qualification":"all listed .text FDE bodies scanned at instruction boundaries. Computed calls not resolved by this inventory."},
            "imports_by_plt":{hex(a):n for a,n in plt.items()},
            "native_payload_execution":False}
    save(BASE/"deep_static/hotgirl_resource_edges.json",result)
    print(json.dumps({"fde_count":len(spans),"selected_functions":len(functions),
                      "dynamic_fnv_direct_callers":callers},indent=2))


if __name__=="__main__":
    main()
