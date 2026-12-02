"""Read-only PE/Capstone supplements. No target execution, emulation or network."""
import argparse
import json
import re
import struct
from collections import Counter
from pathlib import Path
from catalog_layer3b_seeds import ROOT, OUT, WORK, TARGET, SHA, load, sha
from investigate_layer3b import context

FOLLOW = WORK / 'followup_20261202'


def save(name, value):
    p = FOLLOW / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(value, ensure_ascii=True, indent=2), encoding='utf-8')


def baseline():
    p = FOLLOW / 'baseline.json'
    if not p.exists():
        protected = {}
        for folder in (ROOT/'src', OUT/'device_tasks_evidence', OUT/'layer3b_decompiled', OUT/'layer3b_annotated'):
            for f in folder.rglob('*'):
                if f.is_file(): protected[str(f.relative_to(ROOT))] = sha(f)
        for f in OUT.rglob('*.c'):
            protected[str(f.relative_to(ROOT))] = sha(f)
        for f in TARGET.parent.rglob('*'):
            if f.is_file(): protected[str(f.relative_to(ROOT))] = sha(f)
        f = OUT/'DEVICE_AND_TASKS_SPEC_L3.md'
        protected[str(f.relative_to(ROOT))] = sha(f)
        save('baseline.json', {'target_sha256':sha(TARGET),'protected_files':protected,
             'previous_report_sha256':sha(OUT/'LAYER3_DEPLOYMENT_AND_IPC_SPEC.md')})


def collect():
    baseline()
    image, trace, dec = context()
    def row(ins):
        r={'va':hex(ins.address),'rva':hex(ins.address-image.base),
           'bytes':ins.bytes.hex(),'asm':ins.mnemonic+' '+ins.op_str}
        if ins.mnemonic=='call' and ins.operands[0].type==2:
            dst=ins.operands[0].imm&0xffffffff
            r['target']=hex(dst)
            if dst in dec: r['text']=dec[dst]
        return r
    def linear(lo,hi,label):
        rows=[row(i) for i in trace.md.disasm(image.read(lo,hi-lo),lo)]
        save('capstone_supplements/'+label+'.json',{'start':hex(lo),'end':hex(hi),
             'authority':'linear byte decoding; alternate starts do not establish reachability','rows':rows})
        return rows
    def cfg(head,label=None):
        seen,calls,issues=trace.cfg(head)
        rows=[]
        for pc in sorted(seen):
            ins=next(trace.md.disasm(image.read(pc,15),pc,count=1),None)
            if ins: rows.append(row(ins))
        save('capstone_supplements/'+(label or f'cfg_{head:08x}')+'.json',
             {'head':hex(head),'calls':calls,'issues':issues,'rows':rows,
              'authority':'bounded direct CFG; indirect destinations unresolved'})
        return rows,calls,issues
    windows=[(0x439d98,0x439ffb,'serializer_filter'),(0x43f152,0x43f320,'serializer_tool_shared'),
             (0x42e630,0x42e715,'reader_filter'),
             (0x43a0c5,0x43a109,'activity_sellTab_copy'),
             (0x43a460,0x43a4bd,'activity_sellTab_copy_conditional'),
             (0x43a9f4,0x43aab2,'activity_switch_and_sell_copy'),
             (0x81b9c2,0x81bb60,'memory_stream_helpers'),
             (0xb0fb60,0xb0fbd0,'adapter_discovery_record_write'),
             (0x4bac6b,0x4bace5,'align_normal_return'),(0x4bac72,0x4bace5,'align_alternate_return'),
             (0x4bad09,0x4bad3b,'align_cleanup_normal'),(0x4bad0a,0x4bad3b,'align_cleanup_alternate'),
             (0x4efc10,0x4efdb0,'login_2100'),(0x4f2f50,0x4f3100,'response_2100')]
    for lo,hi,name in windows: linear(lo,hi,name)
    for h in [0x4f4be0,0x826280,0x826530,0x666920,0x4badb0,
              0xb135c0,0xb168b0,0xb13cb0,0xb13f80,0xb0fa80,0x4e5770,
              0x4ef050,0x4f0f40,0x65b120,0x65b160,0xc7658e,
              0x81bafe,0x81b9c2,0x64f1d0,0xd59290,0x65ae20,0x65afc0,0x826350]:
        rows,calls,issues=cfg(h)
        print(json.dumps({'head':hex(h),'rows':len(rows),'issues':issues[:4],
                          'strings':[r for r in rows if 'text' in r],
                          'direct_callees':sorted(set(c['target_va'] for c in calls))},ensure_ascii=True))
    # Resolve actual table base through contiguous pointer inventory, then raw table references.
    table_lo, table_hi=0x13546c0,0x13547b0
    ptrs=[{'slot_va':hex(a),'target':hex(struct.unpack('<I',image.read(a,4))[0])}
          for a in range(table_lo,table_hi,4)]
    save('adapter_vtable_window.json',ptrs)
    refs=[]
    candidates={int(r['target'],16) for r in ptrs if trace.lo<=int(r['target'],16)<trace.hi}
    for sec in image.pe.sections:
        if sec.Name.rstrip(b'\0') not in (b'.text',b'.rdata'): continue
        data=sec.get_data()
        for target in range(0x13546d0,0x13546fc,4):
            for m in re.finditer(re.escape(struct.pack('<I',target)),data):
                site=image.base+sec.VirtualAddress+m.start()
                owner,reach,issues=trace.owner(site) if trace.lo<=site<trace.hi else (None,False,[])
                refs.append({'table_candidate':hex(target),'site':hex(site),
                             'section':sec.Name.rstrip(b'\0').decode(),
                             'owner':hex(owner) if owner else None,'site_is_instruction_boundary':reach,
                             'near_bytes':image.read(max(image.base+sec.VirtualAddress,site-8),32).hex()})
    save('adapter_vtable_refs.json',refs)
    print('ADAPTER_TABLE_REFS',json.dumps(refs))
    # Exhaustive short immediate encodings for task IDs in reviewed model/UI area.
    hits=[]
    for number in (2018,2100):
        for m in re.finditer(re.escape(struct.pack('<I',number)),trace.text):
            address=trace.lo+m.start()
            if address>=0x6d0000: continue
            matches=[]
            for start in range(max(trace.lo,address-8),address+1):
                ins=next(trace.md.disasm(image.read(start,15),start,count=1),None)
                if ins and start<=address<start+ins.size and any(
                    op.type==2 and op.imm==number for op in ins.operands):
                    matches.append(row(ins))
            hits.append({'number':number,'bytes_va':hex(address),'instruction_candidates':matches})
    save('task_id_immediates_model.json',hits)
    print('TASK_IDS',json.dumps(hits))
    # Reuse pre-existing computed dispatch tables, keeping original bytes and source hash.
    p=OUT/'device_tasks_evidence/activity_dispatch_tables.json'
    rows=load(p)
    selected=[r for r in rows if r.get('activity_id') in (2018,2100)]
    save('task_id_cases.json',{'source':str(p.relative_to(ROOT)),'sha256':sha(p),'cases':selected})
    for case in selected:
        print('CASE',json.dumps({k:v for k,v in case.items() if k!='rows'}),
              json.dumps([r for r in case['rows'] if 'text' in r]))
    # Scan pointers to the MPK Entry 1 name hash in the selected target only.
    hashvalue=0x4fdcca5ddb678139
    matches=[]
    for width,value in ((8,hashvalue),(4,hashvalue&0xffffffff),(4,hashvalue>>32)):
        needle=value.to_bytes(width,'little')
        for sec in image.pe.sections:
            if sec.Name.rstrip(b'\0') not in (b'.text',b'.rdata',b'.data'): continue
            for m in re.finditer(re.escape(needle),sec.get_data()):
                matches.append({'width':width,'value':hex(value),'va':hex(image.base+sec.VirtualAddress+m.start())})
    save('entry1_hash_references.json',{'name_hash':hex(hashvalue),'matches':matches,
         'limits':'No plaintext hash occurrence cannot exclude computed or protected name access.'})


if __name__=='__main__': collect()
