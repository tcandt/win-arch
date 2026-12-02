"""Offline audit of Layer 3B outputs; never executes or modifies target artifacts."""
import hashlib
import json
import re
import struct
from collections import Counter
from pathlib import Path
from catalog_layer3b_seeds import ROOT, OUT, WORK, TARGET, SHA, load, sha
from investigate_layer3b import context
from annotate_layer3 import SENSITIVE_DECODERS

FOLLOW = WORK/'followup_20261202'


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=True, indent=2), encoding='utf-8')


def main():
    image, trace, dec = context()
    baseline = load(WORK/'baseline.json')['files']
    follow = load(FOLLOW/'baseline.json')['protected_files']
    older = load(OUT/'device_tasks_evidence/baseline.json')
    expected = dict(baseline)
    for path, digest in follow.items():
        if path in expected:
            assert expected[path] == digest, f'Baseline disagreement: {path}'
        expected[path] = digest
    for path, digest in older['C_original_hashes'].items():
        key = str((OUT/path).relative_to(ROOT))
        assert baseline[key] == digest
    checks = []
    for path, digest in sorted(expected.items()):
        p = ROOT/path
        now = sha(p) if p.is_file() else None
        checks.append({'path':path,'before_sha256':digest,'after_sha256':now,'unchanged':now==digest})
    changed = [r for r in checks if not r['unchanged']]
    write(FOLLOW/'protected_hash_checks.json', checks)
    membership = []
    for folder in (ROOT/'src', TARGET.parent, OUT/'device_tasks_evidence'):
        prefix = str(folder.relative_to(ROOT)) + '\\'
        before = {str(Path(p)) for p in baseline if str(Path(p)).startswith(prefix)}
        after = {str(p.relative_to(ROOT)) for p in folder.rglob('*') if p.is_file()}
        membership.append({'directory':str(folder.relative_to(ROOT)),
                           'added_files':sorted(after-before),'removed_files':sorted(before-after)})

    # Compare every retained instruction byte sequence to the same selected PE.
    instruction_count, byte_count, failures = 0, 0, []
    def walk(value, source):
        nonlocal instruction_count, byte_count
        if isinstance(value, dict):
            va, raw = value.get('va'), value.get('bytes')
            if isinstance(va,str) and isinstance(raw,str) and re.fullmatch(r'[0-9a-fA-F]+',raw) and len(raw)%2==0:
                try:
                    address = int(va,16)
                    wanted = bytes.fromhex(raw)
                    actual = image.read(address,len(wanted))
                    instruction_count += 1
                    byte_count += len(wanted)
                    if actual != wanted:
                        failures.append({'source':source,'va':va,'expected':raw,'actual':actual.hex()})
                except (ValueError, KeyError) as e:
                    failures.append({'source':source,'va':va,'error':str(e)})
            for v in value.values(): walk(v,source)
        elif isinstance(value,list):
            for v in value: walk(v,source)
    evidence_paths = sorted(set((WORK/'capstone_supplements').glob('*.json')) |
                            set((FOLLOW/'capstone_supplements').glob('*.json')))
    evidence_paths += [FOLLOW/'task_id_cases.json']
    for p in evidence_paths: walk(load(p), str(p.relative_to(OUT)))
    table_checks=[]
    for case in load(OUT/'device_tasks_evidence/activity_dispatch_tables.json'):
        addr=int(case['table_va'],16)+4*case['index']
        actual=struct.unpack('<I',image.read(addr,4))[0]
        table_checks.append({'slot_va':hex(addr),'target':case['target'],
                             'match':actual==int(case['target'],16)})
    write(FOLLOW/'byte_validation.json', {'instruction_rows':instruction_count,
          'bytes_compared_with_repeated_observations':byte_count,'failures':failures,
          'jump_table_checks':table_checks,
          'scope':'Byte equality verifies provenance, not reachability, API identity or complete CFG.'})

    manifest=load(WORK/'new_C_manifest.json')
    old_sources=load(WORK/'reused_sources.json')
    index=[]
    for r in old_sources+manifest['sources']:
        p=OUT/r.get('source',r.get('path',''))
        index.append({'va':r['va'],'rva':hex(int(r['va'],16)-image.base),
                      'source':str(p.relative_to(OUT)),'sha256':sha(p),
                      'line_count':len(p.read_text(encoding='utf-8').splitlines()),
                      'warnings':r.get('warnings',[]),'new_export':'source' in r})
    write(FOLLOW/'source_index.json', index)
    batchchecks=[]
    oldvas={int(r['va'],16) for r in old_sources}
    for batch in manifest['batches']:
        folder=(OUT/batch['index']).parent.parent
        idx=load(folder/'source/index.json')
        result=load(folder/'result.json')
        copies=[]
        for r in manifest['sources']:
            p=OUT/r['source']
            if folder in p.parents:
                remote=ROOT/'dist/workspace/workspace/AutoKHT-analysis'/p.relative_to(OUT)
                copies.append({'path':r['source'],'sha256':sha(p),'MCP_copy_equal':sha(p)==sha(remote)})
        heads={int(r['address'],16) for r in idx['scoped_seed_outcomes'] if r.get('address')}
        supplement_paths=[]
        for p in evidence_paths:
            obj=load(p)
            if isinstance(obj,dict) and obj.get('head') and int(obj['head'],16) in heads:
                supplement_paths.append(str(p.relative_to(OUT)))
        batchchecks.append({'batch':batch['batch'],'attempted':batch['attempted'],
            'C_count':batch['emitted'],'fallback_seed_count':batch['failed'],
            'fallback_file_count':len(batch['fallbacks']),
            'process_timed_out':result['timed_out'],
            'function_timeout_failures':[r for r in idx['scoped_seed_outcomes'] if 'timeout' in str(r).lower()],
            'auto_analysis_completed':result.get('auto_analysis_completed'),
            'reexported_existing_function_VAs':[hex(h) for h in sorted(heads & oldvas)],
            'capstone_supplement_count':len(supplement_paths),'supplements':supplement_paths,'copies':copies})

    # Real secret scan: known sensitive decoder literals plus nonempty account fields.
    secrets={}
    for r in load(OUT/'recovered_strings_with_bss.json')['records']:
        if int(r['decoder_va'],16) in SENSITIVE_DECODERS and isinstance(r.get('decoded_string'),str):
            secrets[r['decoded_string']]='decoder '+r['decoder_va']
    short=[]
    def account_values(value,path=''):
        if isinstance(value,dict):
            for k,v in value.items():
                if re.fullmatch(r'user|username|account|pass|password|token|access_token|refresh_token|user_token|oauthCode',k,re.I) and isinstance(v,str) and v:
                    if len(v)>=4: secrets[v]='account field '+k
                    else: short.append({'field':k,'length':len(v),'sha256':hashlib.sha256(v.encode()).hexdigest()})
                account_values(v,path+'/'+k)
        elif isinstance(value,list):
            for v in value: account_values(v,path)
    config_read=[]
    for p in (TARGET.parent/'Settings').glob('*.json'):
        try:
            account_values(load(p)); config_read.append(str(p.relative_to(ROOT)))
        except (ValueError,UnicodeError): pass
    generated=[OUT/'LAYER3_DEPLOYMENT_AND_IPC_SPEC.md']+list(WORK.rglob('*.json'))+list((OUT/'layer3b_annotated').rglob('*.c'))
    hits=[]
    for p in generated:
        if p.name=='l3b_validation.json': continue  # receipt is regenerated below without secret values
        body=p.read_text(encoding='utf-8',errors='replace')
        for secret,source in secrets.items():
            variants={secret,json.dumps(secret,ensure_ascii=True)[1:-1],json.dumps(secret,ensure_ascii=False)[1:-1]}
            if any(v and v in body for v in variants):
                hits.append({'path':str(p.relative_to(ROOT)),'source':source,
                             'secret_sha256':hashlib.sha256(secret.encode()).hexdigest()})
    catalog=load(WORK/'layer3_string_catalog.json')
    groups=Counter(r['group'] for r in catalog['records'])
    prior_report=FOLLOW/'report_before_followup.md'
    validation={'target_sha256':sha(TARGET),'expected_target_sha256':SHA,
        'target_match':sha(TARGET)==SHA,'protected_hash_count':len(checks),
        'changed_protected_files':changed,'original_238_C_verified':len(older['C_original_hashes']),
        'protected_directory_membership':membership,
        'old_C_paths_in_L3B_baseline':sum(p.endswith('.c') for p in baseline),
        'device_task_new_C_count':len([p for p in (OUT/'layer3_device_tasks_decompiled').glob('*/source/seeded_logic/*.c')]),
        'src_file_count':sum(p.startswith('src') for p in baseline),
        'Apps65_hashes':[r for r in checks if 'Apps\\65\\' in r['path']],
        'protected_hash_manifest':str((FOLLOW/'protected_hash_checks.json').relative_to(OUT)),
        'batches':batchchecks,'seed_count':sum(b['attempted'] for b in batchchecks),
        'new_C_count':len(manifest['sources']),'fallback_seed_count':sum(b['fallback_seed_count'] for b in batchchecks),
        'capstone_json_count':len(evidence_paths),'instruction_byte_rows_verified':instruction_count,
        'byte_mismatches':failures,'jump_table_mismatches':[r for r in table_checks if not r['match']],
        'catalog_count':len(catalog['records']),'catalog_groups':dict(groups),'catalog_exhaustive_partition':sum(groups.values())==2843,
        'sensitive_scan':{'actual_unique_literals_checked':len(secrets),'files_checked':len(generated),
            'raw_sensitive_literal_hits':hits,'short_account_values_not_substring_scanned':short,
            'config_sources':config_read,'coverage':'known decoder literals and nonempty textual account fields; not proof of no unknown secrets in opaque bytes'},
        'previous_report_snapshot_sha256':sha(prior_report) if prior_report.exists() else None,
        'report_sha256':sha(OUT/'LAYER3_DEPLOYMENT_AND_IPC_SPEC.md'),
        'limits':['2 per-function decompiler timeouts occurred in batch B despite no outer process timeout.',
          'Indirect computed call graph incomplete; alternate overlap decodes do not prove execution.',
          'No target execution, emulator execution, ADB or external network was performed by this audit script.']}
    write(WORK/'l3b_validation.json',validation)
    print(json.dumps({k:validation[k] for k in ('target_match','protected_hash_count','seed_count','new_C_count','fallback_seed_count','instruction_byte_rows_verified','catalog_count')} |
        {'changed':len(changed),'byte_mismatches':len(failures),'secret_hits':len(hits),'table_mismatches':len(validation['jump_table_mismatches'])}))
    assert not changed and not failures and not hits and not validation['jump_table_mismatches']
    assert all(not r['added_files'] and not r['removed_files'] for r in membership)


if __name__=='__main__': main()
