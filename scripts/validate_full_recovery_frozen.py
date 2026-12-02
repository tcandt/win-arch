"""Exercise the rebuilt MCP, Ghidra fallback and isolated CPU worker over stdio."""
import asyncio
import json
from pathlib import Path
import sys

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_advanced import minimal_pe

OUT = ROOT / "workspace/360Auto-full-src/validation"


async def main():
    OUT.mkdir(parents=True, exist_ok=True)
    results = {"ok": False}
    transport = StdioTransport(command=str(ROOT / "dist/winarch-mcp.exe"),
        args=["--config", str(ROOT / "config.yaml"), "serve"], cwd=str(ROOT))
    try:
        async with Client(transport, timeout=240, init_timeout=60) as client:
            results["catalog"] = [tool.name for tool in await client.list_tools()]
            results["info"] = (await client.call_tool("wa_get_server_info")).data
            assert len(results["catalog"]) == 14 and results["info"]["version"] == "2.0.0"
            print("MCP 2.0.0: 14 tools", flush=True)
            for name, code, is64, reg, expected in [
                ("fs-seh", "64a100000000", False, "eax", "0xffffffff"),
                ("fs-self", "64a118000000", False, "eax", "0x7ffde000"),
                ("gs-peb", "65488b042560000000", True, "rax", "0x7ffdf000"),
            ]:
                fixture = OUT / f"frozen-{name}.exe"
                raw = bytes.fromhex(code)
                minimal_pe(fixture, raw, is64)
                value = (await client.call_tool("wa_emulate_slice", {
                    "target": str(fixture), "start_rva": "0x1000",
                    "end_rva": hex(0x1000 + len(raw))})).data
                results[name] = value
                assert value["completed"] and value["registers"][reg] == expected, value
                assert value["backend"] == "isolated_unicorn_worker", value
            results["extension"] = (await client.call_tool("wa_emulate_slice", {
                "target": str(ROOT / "targets/360Auto/360AutoExt.dll"), "start_rva": "0xcdf0",
                "trace": True, "execution_scope": "module", "max_steps": 1000})).data
            assert results["extension"]["steps"] > 13, results["extension"]
            assert results["extension"]["trace_report"]
            assert not results["extension"]["completed"]
            print("Frozen FS/GS and extension trace: recorded", flush=True)
            results["fallback"] = (await client.call_tool("wa_ghidra_export_c", {
                "target": str(ROOT / "targets/360Auto/360Auto.exe"), "functions": ["00406ac0"],
                "max_functions": 1, "output_dir": "360Auto-full-src/frozen-fallback"})).data
            assert results["fallback"]["ok"] and results["fallback"]["fallbacks"], results["fallback"]
            print("Frozen decompiler fallback: assembly/raw P-code available", flush=True)
            fixture = OUT / "frozen-hybrid.exe"
            minimal_pe(fixture, bytes.fromhex("b80100000031c0ebfe"))
            results["hybrid"] = (await client.call_tool("wa_vmp_devirt", {
                "target": str(fixture), "start_rva": "0x1000",
                "max_steps": 20, "execute": True})).data
            assert results["hybrid"]["ok"], results["hybrid"]
            assert results["hybrid"]["lift"]["blocks_lifted"] > 0, results["hybrid"]
            assert results["hybrid"]["trace"]["stop_reason"] == "step_limit"
            assert results["hybrid"]["equivalence"] == "not_established"
            results["core_guard"] = (await client.call_tool("wa_ghidra_export_c", {
                "target": str(ROOT / "targets/360Auto/360Auto.dll")})).data
            assert results["core_guard"]["error"]["code"] == "protected_target_excluded"
            results["ok"] = True
    finally:
        (OUT / "frozen-full-recovery.json").write_text(json.dumps(results, indent=2), encoding="utf8")
    print(json.dumps({"ok": results["ok"], "tools": len(results["catalog"]),
                      "blocks_lifted": results["hybrid"]["lift"]["blocks_lifted"]}))


if __name__ == "__main__":
    asyncio.run(main())
