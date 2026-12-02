"""Read-only MPK/ELF/APK inventory. Never imports or executes target code."""
import hashlib
import io
import json
import math
from collections import Counter
from pathlib import Path
import re
import struct
import sys
import zipfile
import zlib

sys.dont_write_bytecode = True
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection
from inspect_android_agent import parse_axml

ROOT = Path(__file__).resolve().parents[1]
L3 = ROOT/'workspace/AutoKHT-analysis'
OUT = ROOT/'workspace/Mobot-layer4-analysis'
EV = OUT/'layer4_evidence'
APPS = ROOT/'targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65'
KEYS = ('LOGI ACTI UTIL RESP STTS CONN AUTH OKAY BEAT CHEK LICE TIKE TREQ TRES REQU AGOL DUMP '
        '8000 TrainPos teamTab sellTab followTab PluginTab TPStoreTab toolTab playerTab goalTab '
        'RegFactionTab mList qList bThienMonTran nSliver nSliverCount waitReciveBNCT disconect '
        'train_getpos tree_getpos tree_getAroundpos tree_setpos tree_setAroundpos hatgiong_getpos '
        'collect_getpos bag_getlist get_list_friend get_skill get_faction_skill NextSwitchAcc '
        'ResetSwitchAcc switchAcc restart disconect_one quit updatewinpos optimize interuptTime '
        'FPSValue mapPos mapAroundPos nSitTime nTimeLimit iRestart iRadius radius bSMLK bSMLT '
        'nType nRevive nPoint nSwitch nPos iNumItem iDelayTime bBuyWater bRandomChangePosBuild '
        'lstMonster lstTrade szEmulator bStop nRadius nStep nPlayer lstSkill lstCode attribute '
        'lstLevelReward lstLevelReward10 listBuyItem 108 301').split()+[str(n) for n in range(2000,2025)]+['2100']


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def publish(name, value):
    p=EV/name
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(value,ensure_ascii=True,indent=2),encoding='utf-8')


def baseline():
    EV.mkdir(parents=True,exist_ok=True)
    p=EV/'baseline.json'
    if not p.exists():
        protected={}
        for folder in (ROOT/'src',APPS,L3):
            for f in folder.rglob('*'):
                if f.is_file(): protected[str(f.relative_to(ROOT))]=sha(f)
        prior={str(f.relative_to(ROOT)):sha(f) for f in OUT.rglob('*') if f.is_file() and EV not in f.parents}
        publish('baseline.json',{'protected_files':protected,'prior_layer4_files':prior,
                'scope':'src, Apps65 and entire AutoKHT-analysis remain immutable; prior Layer4 evidence reused',
                'target_execution':False,'network':False,'adb':False})
    return load(p)


def entropy(data):
    return round(math.log2(len(data))-sum(n*math.log2(n) for n in Counter(data).values())/len(data),6) if data else None


def file_strings(data, section='', va=0, file_offset=0):
    for m in re.finditer(rb'[\x20-\x7e]{4,}',data):
        text=m.group().decode('ascii')
        hits=[k for k in KEYS if re.search(r'(?<![A-Za-z0-9_])'+re.escape(k)+r'(?![A-Za-z0-9_])',text)]
        if hits:
            yield {'section':section,'elf_va':hex(va+m.start()),'file_offset':hex(file_offset+m.start()),
                   'keywords':hits,'text':text if len(text)<700 else text[:700],
                   'authority':'literal bytes only; not a handler or runtime-use proof'}


def elf_inventory(data,index,hits):
    elf=ELFFile(io.BytesIO(data))
    sections=[]
    for sec in elf.iter_sections():
        blob=b'' if sec['sh_type']=='SHT_NOBITS' else sec.data()
        sections.append({'name':sec.name,'type':sec['sh_type'],'elf_va':hex(sec['sh_addr']),
                         'file_offset':hex(sec['sh_offset']),'memory_size':sec['sh_size'],
                         'file_bytes':len(blob),'entropy':entropy(blob),'flags':sec['sh_flags']})
        if blob and (sec['sh_flags']&2 or sec.name in ('.comment','.dynstr','.strtab')):
            hits.extend(dict(entry_index=index,**r) for r in file_strings(blob,sec.name,sec['sh_addr'],sec['sh_offset']))
    symbols=[]
    for sec in elf.iter_sections():
        if isinstance(sec,SymbolTableSection):
            for j,sym in enumerate(sec.iter_symbols()):
                if not sym.name: continue
                symbols.append({'table':sec.name,'index':j,'name':sym.name,'elf_va':hex(sym['st_value']),
                    'size':sym['st_size'],'bind':sym['st_info']['bind'],'type':sym['st_info']['type'],
                    'section_index':sym['st_shndx'],'undefined':sym['st_shndx']=='SHN_UNDEF'})
    relocs=[]
    for sec in elf.iter_sections():
        if not isinstance(sec,RelocationSection): continue
        symtab=elf.get_section(sec['sh_link'])
        for rel in sec.iter_relocations():
            sym=symtab.get_symbol(rel['r_info_sym']) if rel['r_info_sym'] else None
            relocs.append({'table':sec.name,'slot_va':hex(rel['r_offset']),'type':rel['r_info_type'],
                           'symbol':sym.name if sym else None,'symbol_index':rel['r_info_sym'],
                           'addend':rel['r_addend'] if rel.is_RELA() else None})
    dynamic={}
    sec=elf.get_section_by_name('.dynamic')
    if sec is not None:
        for tag in sec.iter_tags():
            name=tag.entry.d_tag
            if name=='DT_NEEDED': dynamic.setdefault('needed',[]).append(tag.needed)
            if name in ('DT_SONAME','DT_RPATH','DT_RUNPATH'):
                dynamic[name]=getattr(tag,{'DT_SONAME':'soname','DT_RPATH':'rpath','DT_RUNPATH':'runpath'}[name])
    arrays={}
    pointer_size=elf.elfclass//8
    for name in ('.init_array','.fini_array'):
        sec=elf.get_section_by_name(name)
        if sec is None: arrays[name]=[];continue
        blob=sec.data()
        arrays[name]=[{'slot_va':hex(sec['sh_addr']+j),'raw_pointer':hex(int.from_bytes(blob[j:j+pointer_size],'little')),
                      'relocations':[r for r in relocs if int(r['slot_va'],16)==sec['sh_addr']+j]}
                     for j in range(0,len(blob),pointer_size)]
    comment=elf.get_section_by_name('.comment')
    imports=[s for s in symbols if s['undefined']]
    exports=[s for s in symbols if not s['undefined'] and s['bind'] in ('STB_GLOBAL','STB_WEAK')]
    details={'elf_class':elf.elfclass,'machine':elf.header.e_machine,'type':elf.header.e_type,
             'little_endian':elf.little_endian,'entry_elf_va':hex(elf.header.e_entry),
             'sections':sections,'dynamic':dynamic,'initializers':arrays,
             'compiler_comment':comment.data().decode('utf-8','replace').split('\0') if comment else [],
             'symbols':symbols,'imports':imports,'exports':exports,'relocations':relocs,
             'stripped_symtab_absent':elf.get_section_by_name('.symtab') is None,
             'obfuscation_observations':{'high_entropy_sections':[s['name'] for s in sections if s['entropy'] and s['entropy']>7.2],
                 'fnv_basis_raw_matches':data.count(b'\xc5\x9d\x1c\x81'),
                 'fnv_prime_raw_matches':data.count(b'\x93\x01\x00\x01'),
                 'qualification':'Entropy/marker counts are clues; do not prove packer, encryption or control-flow semantics.'}}
    publish(f'elf/entry_{index:02d}.json',details)
    return {'format':f'ELF{elf.elfclass} {elf.header.e_machine}','entry_elf_va':details['entry_elf_va'],
            'detail_path':f'layer4_evidence/elf/entry_{index:02d}.json',
            'section_count':len(sections),'import_count':len(imports),'export_count':len(exports),
            'needed':dynamic.get('needed',[])}


def apk_inventory(data,index,hits):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        rows=[{'name':x.filename,'compressed_size':x.compress_size,'size':x.file_size,'crc32':hex(x.CRC),
               'sha256':digest(z.read(x)) if not x.is_dir() else None} for x in z.infolist()]
        manifest=parse_axml(z.read('AndroidManifest.xml'))
        dexlist=[]
        for name in z.namelist():
            if re.fullmatch(r'classes\d*\.dex',name):
                raw=z.read(name)
                from inspect_mobot_dex import inspect
                decoded=inspect(raw)
                dexlist.append({'name':name,'sha256':digest(raw),'header_counts':decoded['header_counts'],
                                'integrity':decoded['integrity']})
                for s in decoded['strings']:
                    keys=[k for k in KEYS if k==s['text']]
                    if keys:
                        uses=[u for u in decoded['string_uses'] if u.get('text')==s['text']]
                        hits.append({'entry_index':index,'dex':name,'file_offset':hex(s['offset']),
                                     'string_index':s['index'],'keywords':keys,'text':s['text'],
                                     'uses':uses,'authority':'DEX string bytes; invoke/use evidence separate'})
        detail={'zip_entries':rows,'manifest':manifest,'dex':dexlist,
                'assets':[r['name'] for r in rows if r['name'].startswith('assets/')],
                'native_libs':[r['name'] for r in rows if re.fullmatch(r'lib/[^/]+/.+\.so',r['name'])]}
    publish(f'apk/entry_{index:02d}.json',detail)
    return {'format':'ZIP/APK','detail_path':f'layer4_evidence/apk/entry_{index:02d}.json',
            'zip_entry_count':len(rows),'manifest':manifest.get('manifest',{}),'dex':dexlist}


def main():
    before=baseline()
    package=(APPS/'Mobot.mpk').read_bytes()
    manifest=load(L3/'mpk_extraction_manifest.json')
    assert digest(package)==manifest['package_sha256']
    names={e['index']:e for e in load(L3/'mpk_entry_names.json')['entries']}
    inventory,hits=[],[]
    for record in manifest['entries']:
        i=record['index']
        source=L3/'mpk_extracted'/record['output_file']
        off,size=record['offset'],record['stored_size']
        stored=package[off:off+size]
        assert len(stored)==size
        key=bytes.fromhex(record['key_hex'])
        decrypted=bytes(v^key[j%16] for j,v in enumerate(stored))
        stream=zlib.decompressobj()
        decoded=stream.decompress(decrypted)+stream.flush()
        assert stream.eof and not stream.unused_data and len(decoded)==record['expected_output_size']
        assert digest(decoded)==record['output_sha256']
        if source.exists():
            assert sha(source)==digest(decoded)
            output_path=source
        else:
            output_path=OUT/'extracted_readonly'/record['output_file']
            output_path.parent.mkdir(parents=True,exist_ok=True)
            if output_path.exists(): assert output_path.read_bytes()==decoded
            else: output_path.write_bytes(decoded)
        matched=names[i].get('matched_names',[])
        row={'entry_index':i,'names':matched,'known_name':record.get('known_name'),
             'name_hash':record['name_hash'],'MPK_offset':off,'stored_size':size,'output_size':len(decoded),
             'sha256':digest(decoded),'path':str(output_path.relative_to(ROOT)),
             'zlib_eof':stream.eof,'adler32_verified':True,'manifest_hash_match':True}
        if decoded[:4]==b'\x7fELF': row.update(elf_inventory(decoded,i,hits))
        elif decoded[:4]==b'PK\x03\x04': row.update(apk_inventory(decoded,i,hits))
        else:
            text=decoded.decode('utf-8-sig')
            if text.lstrip().startswith(('[','{')):
                parsed=json.loads(text)
                row.update(format='JSON UTF-8',root_type=type(parsed).__name__,element_count=len(parsed),
                           element_types=sorted({type(x).__name__ for x in parsed}) if isinstance(parsed,list) else [])
            else:
                row.update(format='shell text' if text.startswith('#!') else 'UTF-8 text')
            # These entries are noncredential resources; fail closed if new credential assignments appear.
            if re.search(r"(?i)(?:password|passwd|token|secret)\s*[=:]\s*[^\s\"']+",text):
                row['text']='[REDACTED possible credential assignment]'
                row['text_sha256']=digest(decoded)
            else: row['text']=text
        inventory.append(row)
        print(f'entry {i:02d}: {row["format"]}, {len(decoded)} bytes, manifest verified',flush=True)
    publish('mpk_inventory.json',{'package_sha256':digest(package),'manifest_sha256':sha(L3/'mpk_extraction_manifest.json'),
            'entry_count':len(inventory),'entries':inventory,'execution':False})
    publish('l4_contract_string_hits.json',{'keywords':KEYS,'hits':hits,
            'qualification':'raw literals; recovered FNV and MVMP resource constants added separately by contract analyzer',
            'execution':False})
    now={str(p.relative_to(ROOT)):sha(p) for folder in (ROOT/'src',APPS,L3) for p in folder.rglob('*') if p.is_file()}
    assert now==before['protected_files'],'Protected tree changed'
    print(json.dumps({'entry_count':len(inventory),'raw_contract_hits':len(hits),'protected_paths':len(now)}))


if __name__=='__main__': main()
