"""Export eight selected native helpers through the unchanged WinArch adapter."""
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
PHASE = ROOT / "workspace/Mobot-layer4-analysis/mvmp_v3_isa"
sys.path.insert(0, str(ROOT / "src"))
from winarch_mcp.config import load_config
from winarch_mcp.adapters.ghidra import _headless_export_c


def main():
    output = PHASE / "decompiled/native_helpers"
    if output.exists():
        raise SystemExit("Preserve existing helper export; inspect its receipt instead.")
    target = PHASE.parent / "elf_copies/libhotgirl-x86.so"
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    if digest != "f779fbb6694171ecfb805e3094352cffcc347127eaa6440ffbef79ce65239c35":
        raise ValueError("Selected ELF digest mismatch")
    addresses = [0xD8EFBF, 0xD8F22F, 0xD8F0AC, 0xD8F34A,
                 0xD551D4, 0xD40D89, 0xD41596, 0xD4FB11]
    previous = json.loads((PHASE.parent /
                           "deep_static/mvmp_executor_decompile_manifest.json").read_text())
    exported = {int(row["elf_va"], 16) for row in previous["functions"]}
    if exported.intersection(addresses):
        raise ValueError("Do not repeat a prior selected export")
    selectors = [f"0x{address + 0x10000:08x}" for address in addresses]
    cfg = load_config(ROOT / "config.yaml")
    cfg.workspace_dir = PHASE
    cfg.headless_timeout = 100
    result = _headless_export_c(
        str(target), cfg, len(selectors), 10, output_dir=str(output),
        functions=selectors, extra_entries=selectors, analysis_timeout_seconds=5)
    receipt = {
        "coordinate_system": "Ghidra VA = ELF VA + 0x10000",
        "requested_elf_vas": [hex(a) for a in addresses],
        "requested_ghidra_vas": selectors,
        "requested_analysis_timeout_seconds": 5,
        "per_function_timeout_seconds": 10,
        "scope": "ELF .text helper entries; PE section adapter intentionally unused",
        "target_sha256_before": digest,
        "target_sha256_after": hashlib.sha256(target.read_bytes()).hexdigest(),
        "target_execution": False,
        "adapter_result": result,
    }
    output.mkdir(parents=True, exist_ok=True)
    with (output / "phase3_adapter_receipt.json").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2, ensure_ascii=True)
    print(json.dumps({"ok": result.get("ok"), "error": result.get("error"),
                      "index": result.get("index"), "report": result.get("report"),
                      "auto_analysis_completed": result.get("auto_analysis_completed")}))


if __name__ == "__main__":
    main()
