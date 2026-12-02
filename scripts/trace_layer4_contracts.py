"""Static ELF callsite/constant and inert resource-contract cross references."""
import bisect
import io
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode=True
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from inventory_layer4_mpk import ROOT, OUT, L3, EV, KEYS, load, publish, sha

NETWORK={'socket','bind','listen','accept','accept4','connect','recv','send','recvfrom','sendto',
         'read','write','htons','htonl','ntohs','ntohl','setsockopt','getsockname','setns','unshare'}
TAGS='LOGI ACTI UTIL RESP STTS CONN AUTH OKAY BEAT CHEK LICE TIKE TREQ TRES REQU AGOL DUMP'.split()


def analyze_native(row):
    path=ROOT/row['path']
    data=path.read_bytes()
    elf=ELFFile(io.BytesIO(data))
    sec=elf.get_section_by_name('.text')
    if sec is None:return {}
    raw,base=sec.data(),sec['sh_addr']
    md=Cs(CS_ARCH_X86,CS_MODE_32 if elf.elfclass==32 else CS_MODE_64);md.detail=True
    ranges=[]
    try:
        for entry in elf.get_dwarf_info().EH_CFI_entries():
            if isinstance(entry,FDE):
                ranges.append((entry['initial_location'],entry['initial_location']+entry['address_range']))
    except Exception as exc:
        publish(f'native/entry_{row["entry_index"]:02d}_FDE_error.json',{'error':str(exc)})
    ranges=sorted(set(ranges)); starts=[a for a,b in ranges]
    def owner(va):
        n=bisect.bisect_right(starts,va)-1
        return ranges[n] if n>=0 and va<ranges[n][1] else None
    def read(va,n):
        for s in elf.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
                return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
        return b''
    plt=elf.get_section_by_name('.plt')
    rel=elf.get_section_by_name('.rel.plt') or elf.get_section_by_name('.rela.plt')
    imports={}
    if plt is not None and rel is not None:
        syms=elf.get_section(rel['sh_link'])
        for i,r in enumerate(rel.iter_relocations()):
            target=plt['sh_addr']+(i+1)*16
            ins=next(md.disasm(read(target,16),target,count=1),None)
            # Standard i386 PLT starts with jmp [GOT+disp]; x64 starts RIP-relative.
            if ins is not None and ins.mnemonic=='jmp':
                imports[target]={'name':syms.get_symbol(r['r_info_sym']).name,
                                 'GOT_slot':hex(r['r_offset']),'PLT_va':hex(target),
                                 'stub_bytes':read(target,16).hex(),'authority':'PLT order and relocation; stub retained for audit'}
    calls=[]
    for match in re.finditer(b'\xe8',raw):
        off=match.start()
        if off+5>len(raw):continue
        site=base+off
        dst=(site+5+struct.unpack_from('<i',raw,off+1)[0])&((1<<elf.elfclass)-1)
        if dst in imports and imports[dst]['name'] in NETWORK:
            own=owner(site)
            calls.append({'entry_index':row['entry_index'],'callsite_elf_va':hex(site),
                          'bytes':raw[off:off+5].hex(),'callee':imports[dst],
                          'owner_FDE':[hex(x) for x in own] if own else None,
                          'qualification':'direct E8 candidate within FDE; no computed-call completeness claim'})
    markers=[]
    values={int.from_bytes(tag.encode(),'little'):'tag:'+tag for tag in TAGS}
    values.update({8000:'port_candidate:8000',0x401f:'port_candidate:network_word',
                   0x401f0002:'sockaddr_candidate:AF_INET/8000'})
    for val,label in values.items():
        for m in re.finditer(re.escape(struct.pack('<I',val)),raw):
            address=base+m.start()
            own=owner(address)
            if not own:continue
            # Retain exact immediate-containing decode as a candidate; competing starts remain explicit.
            rows=[]
            for at in range(max(base,address-10),address+1):
                ins=next(md.disasm(read(at,15),at,count=1),None)
                if ins and any(op.type==X86_OP_IMM and op.imm&0xffffffff==val for op in ins.operands):
                    rows.append({'elf_va':hex(at),'bytes':ins.bytes.hex(),'asm':ins.mnemonic+' '+ins.op_str})
            if rows:markers.append({'label':label,'bytes_va':hex(address),'owner_FDE':[hex(x) for x in own],
                                    'instruction_candidates':rows,'qualification':'immediate occurrence does not prove protocol semantics'})
    heads={tuple(int(x,16) for x in c['owner_FDE']) for c in calls if c['owner_FDE'] and c['callee']['name'] in
           {'socket','bind','listen','accept','connect','setns','unshare'}}
    heads|={tuple(int(x,16) for x in r['owner_FDE']) for r in markers if r['label'].startswith('tag:')}
    selected=[]
    for a,b in sorted(heads):
        size=min(b-a,70000)
        code=read(a,size)
        insns=[{'elf_va':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str}
               for i in md.disasm(code,a)]
        p=f'native/entry_{row["entry_index"]:02d}_{a:08x}.json'
        publish(p,{'sha256':sha(path),'ELF_VA_range':[hex(a),hex(b)],
                   'bytes_requested':size,'bytes_decoded':sum(len(bytes.fromhex(i['bytes'])) for i in insns),
                   'rows':insns,'qualification':'linear FDE extent; not resolved CFG or full semantic recovery'})
        selected.append({'elf_va':hex(a),'end_exclusive':hex(b),'evidence':'layer4_evidence/'+p,
                         'imports':sorted({c['callee']['name'] for c in calls if c['owner_FDE']==[hex(a),hex(b)]}),
                         'tags':sorted({r['label'] for r in markers if r['owner_FDE']==[hex(a),hex(b)]})})
    result={'entry_index':row['entry_index'],'sha256':sha(path),'FDE_count':len(ranges),
            'PLT':list(imports.values()),'network_calls':calls,'protocol_immediates':markers,'selected_functions':selected}
    publish(f'native/entry_{row["entry_index"]:02d}_xref.json',result)
    print('native',row['entry_index'],'network candidates',len(calls),'selected FDE',len(selected),flush=True)
    return result


def resource_hits():
    raw=load(EV/'l4_contract_string_hits.json')
    hits=raw['hits']
    sources={}
    def add_source(path):
        sources[str(path.relative_to(OUT))]=sha(path)
    fnv=OUT/'deep_static/hotgirl_strings_catalog.json'; add_source(fnv)
    for r in load(fnv)['strings']:
        if r.get('redacted'):continue
        text=r.get('text') or ''
        keys=[k for k in KEYS if k==text]
        if keys:
            hits.append({'entry_index':0,'layer':'FNV_recovered','decoder_elf_va':r['decoder'],
                'caller_elf_va':r['caller'],'callsite_elf_va':r['call_site'],'source_elf_va':r['source'],
                'text':text,'keywords':keys,'source':'deep_static/hotgirl_strings_catalog.json',
                'qualification':'prior checksum-verified decoder, not a proven IPC handler'})
    mvmp=OUT/'deep_static/hotgirl_mvmp_analysis.json';add_source(mvmp)
    names=load(OUT/'deep_static/hotgirl_resource_name_map.json')['mappings']
    name_byhash={x['name_hash_u64']:x for x in names}
    for r in load(mvmp)['resources']:
        for s in r.get('strings',[]):
            text=s.get('text') or ''
            keys=[k for k in KEYS if k==text]
            if not keys:continue
            mapping=name_byhash.get(r['name_hash_u64'],{})
            hits.append({'entry_index':0,'layer':'MVMP_constant','resource_names':r['resource_names'],
                'name_hash':r['name_hash_u64'],'record_elf_va':mapping.get('record_elf_va'),
                'MVMP_offset':hex(s['offset']),'prototype':s['prototype'],'string_index':s['string_index'],
                'text':text,'keywords':keys,'source':'deep_static/hotgirl_mvmp_analysis.json',
                'qualification':'UNVERIFIED_OBFUSCATED: constant membership, opcode/operand-use not recovered'})
    chunks=OUT/'deep_static/hotgirl_mpk_chunks.json';add_source(chunks)
    for r in load(chunks)['chunks']:
        mapping=name_byhash.get(r['name_hash_u64'],{})
        for s in r['string_constants']:
            text=s.get('text') or ''
            keys=[k for k in KEYS if k==text]
            if keys:
                hits.append({'entry_index':0,'layer':'patched_MPK_constant','resource_names':mapping.get('resource_names'),
                    'record_elf_va':mapping.get('record_elf_va'),'name_hash':r['name_hash_u64'],'resource_offset':s['offset'],
                    'prototype_offset':s['prototype_offset'],'constant_index':s['constant_index'],
                    'text':text,'keywords':keys,'source':'deep_static/hotgirl_mpk_chunks.json',
                    'qualification':'constant inventory only; no standard-Lua opcode assumption'})
    raw.update(hits=hits,reused_source_hashes=sources)
    publish('l4_contract_string_hits.json',raw)
    grouped={k:[i for i,r in enumerate(hits) if k in r['keywords']] for k in KEYS}
    publish('contract_hit_index.json',{'indices_into':'l4_contract_string_hits.json/hits','by_keyword':grouped,
            'hit_count':len(hits),'not_observed':[k for k,v in grouped.items() if not v]})
    print('contract literal/constant hits',len(hits),flush=True)


def main():
    resource_hits()
    inventory=load(EV/'mpk_inventory.json')
    summaries=[]
    for row in inventory['entries']:
        if row['entry_index'] in (0,1,2,3,4,5):
            r=analyze_native(row)
            summaries.append({'entry_index':row['entry_index'],'selected_functions':r.get('selected_functions',[])})
    publish('native_seed_candidates.json',summaries)


if __name__=='__main__':main()
