"""Bounded direct-call and disassembly supplements; no native execution."""
import bisect
import io
import re
import struct
import sys
sys.dont_write_bytecode=True
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from inventory_layer4_mpk import OUT,EV,load,publish,sha


def main():
    path=OUT/'elf_copies/libhotgirl-x86.so';data=path.read_bytes()
    elf=ELFFile(io.BytesIO(data));text=elf.get_section_by_name('.text')
    raw=text.data();base=text['sh_addr'];md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    ranges=sorted((e['initial_location'],e['initial_location']+e['address_range'])
                  for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e,FDE))
    starts=[a for a,b in ranges]
    def owner(a):
        i=bisect.bisect_right(starts,a)-1
        return ranges[i] if i>=0 and a<ranges[i][1] else None
    def body(a,b):
        blob=raw[a-base:b-base]
        return [{'elf_va':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str}
                for i in md.disasm(blob,a)]
    targets={0x5a9bda,0x5ac308,0x5ac5f6,0x5accd4,0x5295fa,0x529512,0x528476,0x529be4}
    callers=[]
    for m in re.finditer(b'\xe8',raw):
        off=m.start()
        if off+5>len(raw):continue
        a=base+off;dst=(a+5+struct.unpack_from('<i',raw,off+1)[0])&0xffffffff
        if dst in targets:
            own=owner(a)
            callers.append({'target_elf_va':hex(dst),'callsite_elf_va':hex(a),'bytes':raw[off:off+5].hex(),
                'owner_FDE':[hex(x) for x in own] if own else None,
                'local_window':body(max(a-55,own[0] if own else base),a+10),
                'qualification':'raw E8 target plus FDE ownership; local window start may be interior'})
    seeds={0x5ac5f6,0x5accd4,0x528476,0x5281ac,0x529be4}
    seeds|={int(r['owner_FDE'][0],16) for r in callers if r['owner_FDE'] and r['target_elf_va']=='0x5a9bda'}
    outputs=[]
    for head in sorted(seeds):
        extent=owner(head)
        if not extent or extent[0]!=head:continue
        rows=body(*extent);name=f'native/ipc_{head:08x}.json'
        publish(name,{'artifact_sha256':sha(path),'ELF_VA_range':[hex(x) for x in extent],
            'rows':rows,'qualification':'linear exact FDE extent; computed control flow may be unresolved'})
        outputs.append({'head_elf_va':hex(head),'end':hex(extent[1]),'path':'layer4_evidence/'+name})
    publish('ipc_callers.json',{'callers':callers,'supplements':outputs})
    print('IPC seeds',outputs)
    print('constructor callers',[r for r in callers if r['target_elf_va']=='0x5a9bda'])


if __name__=='__main__':main()
