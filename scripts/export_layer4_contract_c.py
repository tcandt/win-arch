"""Use unchanged WinArch Headless adapter with an isolated Layer4 output boundary."""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'workspace/Mobot-layer4-analysis'
sys.path.insert(0,str(ROOT/'src'))
from winarch_mcp.config import load_config
from winarch_mcp.adapters.ghidra import _headless_export_c


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--target',required=True)
    ap.add_argument('--batch',required=True)
    ap.add_argument('--elf-vas',nargs='+',required=True)
    args=ap.parse_args()
    target=Path(args.target).resolve()
    if not target.is_relative_to(OUT.resolve()): raise ValueError('Use a Layer4 copy')
    if len(args.elf_vas)>20: raise ValueError('At most 20 functions per batch')
    dest=(OUT/'layer4_decompiled'/args.batch).resolve()
    if not dest.is_relative_to((OUT/'layer4_decompiled').resolve()): raise ValueError('Invalid output')
    cfg=load_config(ROOT/'config.yaml')
    cfg.workspace_dir=OUT.resolve()
    cfg.headless_timeout=180
    # Existing ELF imports use image base 0x10000. Validate this in every receipt.
    selectors=[f'{int(x,0)+0x10000:08x}' for x in args.elf_vas]
    result=_headless_export_c(str(target),cfg,len(selectors),10,output_dir=str(dest),
        functions=selectors,extra_entries=selectors,analysis_timeout_seconds=5)
    dest.mkdir(parents=True,exist_ok=True)
    receipt={'method':'unchanged WinArch local adapter; direct MCP workspace/scoped-ELF unavailable',
        'ELF_VAs':args.elf_vas,'Ghidra_selectors':selectors,
        'analysis_timeout_seconds':5,'decompile_timeout_seconds':10,
        'entropy_policy':'selected executable .text seeds only; scoped PE entropy filter unavailable for ELF',
        'target_execution':False,'result':result}
    (dest/'adapter_receipt.json').write_text(json.dumps(receipt,ensure_ascii=True,indent=2),encoding='utf-8')
    print(json.dumps({k:result.get(k) for k in ('ok','error','index','auto_analysis_completed','fallbacks')}))
    return 0 if result.get('ok') else 1


if __name__=='__main__':raise SystemExit(main())
