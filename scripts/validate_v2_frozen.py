"""Exercise all new packaged adapters on generated/test-owned fixtures."""

import asyncio
import json
import subprocess
import sys
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_advanced import minimal_pe


async def main():
    out = ROOT / "workspace/v2-validation"
    out.mkdir(parents=True, exist_ok=True)
    fixture = out / "synthetic-x86.exe"
    minimal_pe(fixture, bytes.fromhex("b878563412"))
    transport = StdioTransport(
        command=str(ROOT / "dist/winarch-mcp.exe"),
        args=["--config", str(ROOT / "config.yaml"), "serve"], cwd=str(ROOT))
    process = subprocess.Popen([getattr(sys, "_base_executable", sys.executable), "-c",
        "import ctypes,time\nfor _ in range(1200):\n ctypes.WinDLL('version.dll'); time.sleep(.1)"])
    results = {}
    try:
        async with Client(transport, timeout=120, init_timeout=60) as client:
            results["catalog"] = [tool.name for tool in await client.list_tools()]
            assert len(results["catalog"]) == 14
            results["info"] = (await client.call_tool("wa_get_server_info")).data
            assert results["info"]["version"] == "2.0.0"
            results["emulator"] = (await client.call_tool("wa_emulate_slice", {
                "target": str(fixture), "start_rva": "0x1000", "end_rva": "0x1005"})).data
            assert results["emulator"]["registers"]["eax"] == "0x12345678", results["emulator"]
            results["trace"] = (await client.call_tool("wa_frida_trace", {
                "pid": process.pid, "duration": .8, "execute": True})).data
            assert results["trace"]["ok"] and results["trace"]["events"] > 0, results["trace"]
            results["dump"] = (await client.call_tool("wa_memory_dump", {"pid": process.pid})).data
            assert results["dump"]["ok"], results["dump"]
            results["export_core_excluded"] = (await client.call_tool("wa_ghidra_export_c", {
                "target": str(ROOT / "targets/360Auto/360Auto.dll")})).data
            assert results["export_core_excluded"]["error"]["code"] == "protected_target_excluded"
        results["ok"] = True
    finally:
        process.terminate()
        process.wait(10)
        (out / "frozen-adapters.json").write_text(json.dumps(results, indent=2, ensure_ascii=False),
                                                 encoding="utf-8")
    print(json.dumps({"ok": results.get("ok"), "tools": len(results.get("catalog", [])),
                      "trace_events": results.get("trace", {}).get("events")}))


if __name__ == "__main__":
    asyncio.run(main())
