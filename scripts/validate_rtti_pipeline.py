"""Inspect the frozen MCP catalog or exercise bounded RTTI seed export."""
import argparse
import asyncio
import json
from pathlib import Path
import sys
import tempfile
import struct

from fastmcp import Client
from fastmcp.client.transports import StdioTransport
from winarch_mcp.config import load_config
from winarch_mcp.server import create_server
from winarch_mcp.workspace import file_sha256

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/"workspace/360Auto-full-src/validation/rtti"


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["catalog", "fixture", "export"])
    parser.add_argument("--frozen", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    config = load_config(ROOT/"config.yaml")
    config.headless_timeout = 600
    backend = StdioTransport(command=str(ROOT/"dist/winarch-mcp.exe"),
                             args=["--config", str(ROOT/"config.yaml"), "serve"]) if args.frozen else create_server(config)
    execution_provenance = {
        "executable": str(ROOT/"dist/winarch-mcp.exe") if args.frozen else str(Path(sys.executable)),
        "sha256": file_sha256(ROOT/"dist/winarch-mcp.exe") if args.frozen else None,
        "mode": "frozen_stdio" if args.frozen else "source",
    }
    def save(name, value):
        (OUT/(name+".json")).write_text(json.dumps(value, indent=2), encoding="utf8")
    async with Client(backend, timeout=650) as client:
        tools = await client.list_tools()
        schema = next(t.input_schema for t in tools if t.name == "wa_ghidra_export_c")
        catalog = {"tool_count": len(tools), "tools": [t.name for t in tools],
                   "server_info": (await client.call_tool("wa_get_server_info")).data,
                   "export_schema": schema}
        save("catalog-"+("frozen" if args.frozen else "source"), catalog)
        print(json.dumps({"tool_count": len(tools), "export_parameters": list(schema["properties"])}), flush=True)
        if args.mode == "catalog":
            return
        if args.mode == "fixture":
            sys.path.insert(0, str(ROOT/"tests"))
            from test_rtti_scanner import rtti_fixture
            target = rtti_fixture(Path(tempfile.mkdtemp(prefix="fixture-", dir=OUT))/"fixture.dll")
            raw = bytearray(target.read_bytes())
            # Owned x86 function with a real stack-probe call and matching epilogue.
            raw[0x200:0x211] = (bytes.fromhex("558becb820000000e8") +
                               struct.pack("<i", 0x401080-0x40100d) +
                               bytes.fromhex("8be55dc3"))
            signature = bytes.fromhex(
                "518d4c24042bc81bc0f7d023c88bc42500f0ffff3bc8720a8bc159948b00890424c32d001000008500ebe9")
            raw[0x280:0x280+len(signature)] = signature
            target.write_bytes(raw)
            seeds = [{"address": "rva:0x1000", "name": "Capture__vfunc_0", "class_name": "Auto::Capture"},
                     {"address": "rva:0x1020", "name": "Capture__vfunc_1", "class_name": "Auto::Capture"}]
        else:
            target = ROOT/"workspace/360Auto-full-src/360Auto_iat_rebuilt.dll"
            seed_data = json.loads((target.parent/"business_seeds.json").read_text(encoding="utf8"))
            if seed_data["sha256"] != file_sha256(target):
                raise RuntimeError("Scanner seed artifact digest differs from target.")
            seeds = seed_data["seeds"]
        original = ROOT/"targets/360Auto/360Auto.dll"
        before, target_before = file_sha256(original), file_sha256(target)
        result = (await client.call_tool("wa_ghidra_export_c", {
            "target": str(target), "max_functions": 100, "timeout_seconds": 5,
            "allowed_sections": [".text", ".rdata", ".data"],
            "skip_high_entropy_sections": True, "seed_addresses": seeds,
            "analysis_timeout_seconds": 180,
            "output_dir": "360Auto-full-src/validation/rtti/fixture-export" if args.mode == "fixture"
                          else "360Auto-full-src/core_rtti_decompiled"})).data
        save(args.mode+"-"+("frozen" if args.frozen else "source"),
             {**result, "execution_provenance": execution_provenance})
        print(json.dumps({k: v for k, v in result.items() if k in
                          ("ok", "error", "index", "output_dir", "auto_analysis_completed",
                           "auto_analysis_budget_seconds", "explicit_seed_count")}), flush=True)
        if not result.get("ok"):
            raise RuntimeError("Ghidra export operation failed; review retained logs.")
        receipt = json.loads((Path(result["report"]).parent/"analysis-options.json").read_text())
        blocked = [b for b in receipt["blocks"] if b["name"].startswith((".vmp", ".fucker"))]
        if not blocked or any(b["execute_after"] or not b.get("bytes_excluded_from_program") for b in blocked):
            raise RuntimeError("Protector blocks were not excluded from the analysis database.")
        index = json.loads(Path(result["index"]).read_text())
        if args.mode == "fixture" and index["emitted"] != 2:
            raise RuntimeError("Fixture did not export exactly two owned seed functions.")
        if args.mode == "fixture" and len(receipt.get("stack_probe_fixups", [])) != 1:
            raise RuntimeError("Fixture did not recognize its exact x86 stack-probe signature.")
        save("integrity-"+args.mode, {"original_before": before, "original_after": file_sha256(original),
                                     "target_before": target_before, "target_after": file_sha256(target)})
        if before != file_sha256(original) or target_before != file_sha256(target):
            raise RuntimeError("Input file hash changed.")


if __name__ == "__main__":
    asyncio.run(main())
