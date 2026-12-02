"""Bounded selected-file validation. Never launches 360Auto natively."""
import argparse
import asyncio
import json
from pathlib import Path
from winarch_mcp.config import load_config
from winarch_mcp.adapters.ghidra import ghidra_export_c
from winarch_mcp.adapters.vmp_devirt import vmp_devirt
from winarch_mcp.workspace import WorkspaceManager

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/360Auto-full-src/validation"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fallback", action="store_true")
    parser.add_argument("--hybrid", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    config = load_config(ROOT / "config.yaml")
    if args.fallback:
        result = asyncio.run(ghidra_export_c(str(ROOT / "targets/360Auto/360Auto.exe"), config,
            max_functions=1, functions=["00406ac0"], output_dir="360Auto-full-src/fallback"))
        (OUT / "decompiler-fallback.json").write_text(json.dumps(result, indent=2), encoding="utf8")
        print(json.dumps({"ok": result.get("ok"), "data": result.get("data"), "fallbacks": result.get("fallbacks")}))
        if not result.get("ok") or not result.get("fallbacks"):
            raise SystemExit(1)
    if args.hybrid:
        result = vmp_devirt(str(ROOT / "targets/360Auto/360Auto.dll"), config, WorkspaceManager(config),
                            "0x14f4e0", execute=True, max_steps=50000)
        (OUT / "core-hybrid.json").write_text(json.dumps(result, indent=2), encoding="utf8")
        print(json.dumps({"ok": result.get("ok"), "steps": result.get("trace", {}).get("steps"),
                          "stop": result.get("trace", {}).get("stop_reason"), "lift": result.get("lift")}))
        if not result.get("ok"):
            raise SystemExit(1)


if __name__ == "__main__":
    main()
