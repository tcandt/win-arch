"""Inventory typed constants as data. Does not dispatch Lua/MVMP instructions."""
import json
import struct
import sys
sys.dont_write_bytecode=True
from inventory_layer4_mpk import OUT, EV, load, publish, sha
from inspect_hotgirl_mpk_chunks import Chunk


class Constants(Chunk):
    def proto(self,depth=0):
        if depth>80:raise ValueError('depth budget')
        start=self.p
        self.string()
        self.take(8+3)
        code_count=self.count()
        self.take(4*code_count)
        constants=[]
        for i in range(self.count()):
            at=self.p;tag=self.integer(1)
            if tag in (8,24):
                raw=self.string()
                value=(raw or b'').decode('utf-8','replace');kind='string'
            elif tag==21:
                value=int.from_bytes(self.take(8),'little',signed=True);kind='integer'
            elif tag==5:
                value=struct.unpack('<d',self.take(8))[0];kind='float'
            elif tag==2:value=self.integer(1)!=0;kind='boolean'
            elif tag==0:value=None;kind='nil'
            else:raise ValueError(f'unknown tag {tag}')
            constants.append({'index':i,'offset':hex(at),'tag':tag,'kind':kind,'value':value})
        self.take(2*self.count())
        children=self.count()
        for _ in range(children):self.proto(depth+1)
        self.take(4*self.count())
        for _ in range(self.count()):self.string();self.take(8)
        for _ in range(self.count()):self.string()
        # Publish only semantic labels and bounded integers, not arbitrary raw constants/secrets.
        rows=[]
        for i,r in enumerate(constants):
            v=r['value']
            if r['kind']=='integer' and (2000<=v<=2100 or v in (108,301)):
                adjacent=constants[i-1] if i else None
                rows.append({**r,'preceding_string_candidate':adjacent if adjacent and adjacent['kind']=='string' else None,
                    'qualification':'typed constant; adjacency is not proven assignment or handler dispatch'})
        self.protos.append({'prototype_offset':hex(start),'end_exclusive':hex(self.p),
                            'instruction_count':code_count,'selected_numeric_constants':rows})


def main():
    mapping={r['name_hash_u64']:r for r in load(OUT/'deep_static/hotgirl_resource_name_map.json')['mappings']}
    artifact=load(OUT/'deep_static/hotgirl_mpk_chunks.json')
    numeric=[]
    for r in artifact['chunks']:
        path=OUT/r['path']
        assert sha(path)==r['sha256']
        parsed=Constants(path.read_bytes()).parse()
        numeric.append({'name_hash':r['name_hash_u64'],'resource_names':mapping.get(r['name_hash_u64'],{}).get('resource_names',[]),
            'record_elf_va':mapping.get(r['name_hash_u64'],{}).get('record_elf_va'),'path':r['path'],'sha256':r['sha256'],
            'all_bytes_consumed':parsed['all_bytes_consumed'],'prototypes':parsed['prototypes']})
    publish('resource_numeric_contracts.json',{'records':numeric,'execution':False})
    hits=load(EV/'l4_contract_string_hits.json')['hits']
    initializer=[2000,2001,2002,2003,2004,2005,2006,2007,2008,2009,2010,2011,2012,2014,2015,2016,2017,2022,2023,2024]
    rows=[]
    for ident in range(2000,2025):
        rows.append(activity(ident,initializer,numeric,hits))
    rows.append(activity(2100,initializer,numeric,hits))
    publish('l4_activity_dispatch.json',{'rows':rows,'ID_count':len(rows),
        'qualification':'All requested IDs and holes enumerated. No constant-only row is promoted to a verified Android handler.',
        'status':'UNVERIFIED_OBFUSCATED','execution':False})
    print(json.dumps({'typed_chunks_verified':len(numeric),'ID_rows':len(rows),
                      'numeric_ID_observations':sum(len(r['numeric_evidence']) for r in rows)}))


def activity(ident,initializer,numeric,hits):
    records=[]
    for res in numeric:
        for proto in res['prototypes']:
            for row in proto['selected_numeric_constants']:
                if row['value']==ident:
                    records.append({'resource_names':res['resource_names'],'record_elf_va':res['record_elf_va'],
                        'prototype_offset':proto['prototype_offset'],'constant':row,'resource_sha256':res['sha256']})
    return {'ID':ident,'PC_classification':'initializer' if ident in initializer else 'special_requested' if ident in (2018,2100) else 'initializer_hole',
            'numeric_evidence':records,'Android_handler_elf_va':None,'handler_MVMP_prototype':None,
            'check_true_predicate':None,'activation_order':None,'status':'UNVERIFIED_OBFUSCATED',
            'absence_proven':False}


if __name__=='__main__':main()
