"""Real frozen MCP checks, including native Z3 DLL loading and CPU worker isolation."""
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
    out = ROOT / "workspace/360Auto-v2-analysis/validation"
    out.mkdir(parents=True, exist_ok=True)
    fixture = out / "synthetic-x86.exe"
    minimal_pe(fixture, bytes.fromhex("b878563412"))
    x64 = out / "synthetic-x64.exe"
    minimal_pe(x64, bytes.fromhex("48b87856341200000000"), True)
    pure_x64 = out / "pcode-pure-x64.exe"
    minimal_pe(pure_x64, bytes.fromhex("4889c84831c8c3"), True)
    transport = StdioTransport(command=str(ROOT / "dist/winarch-mcp.exe"),
        args=["--config", str(ROOT / "config.yaml"), "serve"], cwd=str(ROOT))
    process = subprocess.Popen([getattr(sys, "_base_executable", sys.executable), "-c",
        "import ctypes,time\n"
        "for n in ['wintrust','shell32','dxgi','oleacc','winhttp','gdi32']: ctypes.WinDLL(n)\n"
        "for _ in range(1200):\n ctypes.WinDLL('version.dll'); time.sleep(.1)"])
    results = {}
    try:
        async with Client(transport, timeout=180, init_timeout=60) as client:
            results["catalog"] = [tool.name for tool in await client.list_tools()]
            assert len(results["catalog"]) == 14
            results["info"] = (await client.call_tool("wa_get_server_info")).data
            for path, end, register in [(fixture, "0x1005", "eax"), (x64, "0x100a", "rax")]:
                result = (await client.call_tool("wa_emulate_slice", {
                    "target": str(path), "start_rva": "0x1000", "end_rva": end})).data
                assert result["completed"] and result["registers"][register] == "0x12345678", result
                results[f"emulator-{register}"] = result
            results["pcode-z3"] = (await client.call_tool("wa_pcode_z3_simplify", {
                "target": str(ROOT / "targets/360Auto/360Auto.exe"), "start_rva": "0x13f0"})).data
            assert results["pcode-z3"]["ok"], results["pcode-z3"]
            assert results["pcode-z3"]["analysis"]["expressions"][0]["equivalence"]["solver"] == "unsat"
            results["pcode-z3-x64"] = (await client.call_tool("wa_pcode_z3_simplify", {
                "target": str(pure_x64), "start_rva": "0x1000"})).data
            assert results["pcode-z3-x64"]["ok"], results["pcode-z3-x64"]
            assert results["pcode-z3-x64"]["pcode"]["language"] == "x86:LE:64:default"
            results["trace"] = (await client.call_tool("wa_frida_trace", {
                "pid": process.pid, "preset": "api_boundary", "duration": .8, "execute": True})).data
            assert results["trace"]["ok"] and results["trace"]["events"] > 0, results["trace"]
            results["dump"] = (await client.call_tool("wa_vmp_unpack", {
                "pid": process.pid, "execute": True})).data
            assert results["dump"]["ok"], results["dump"]
            results["missing-devirt"] = (await client.call_tool("wa_vmp_devirt", {
                "target": str(x64), "start_rva": "0x1000"})).data
            assert results["missing-devirt"]["error"]["code"] == "build_required"
            results["static-unpack-plan"] = (await client.call_tool("wa_vmp_unpack", {
                "target": str(x64)})).data
            assert results["static-unpack-plan"]["ok"] and not results["static-unpack-plan"]["executed"]
            for tool in ["wa_pcode_z3_simplify", "wa_ghidra_export_c"]:
                args = {"target": str(ROOT / "targets/360Auto/360Auto.dll")}
                if tool == "wa_pcode_z3_simplify":
                    args["start_rva"] = "0x14f4e0"
                result = (await client.call_tool(tool, args)).data
                assert result["error"]["code"] == "protected_target_excluded", result
                results[tool + "-guard"] = result
        results["ok"] = True
    finally:
        process.terminate()
        process.wait(10)
        (out / "frozen-adapters.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf8")
    print(json.dumps({"ok": results.get("ok"), "tools": len(results.get("catalog", [])),
                      "trace_events": results.get("trace", {}).get("events")}))


if __name__ == "__main__":
    asyncio.run(main())
