"""Exercise real MCP tools on offline copies and the already-captured core."""
import argparse
import asyncio
import json
from pathlib import Path
import shutil

from fastmcp import Client
from winarch_mcp.config import load_config
from winarch_mcp.server import create_server
from winarch_mcp.workspace import file_sha256

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/360Auto-full-src/validation"


def save(name, value):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / (name + ".json")).write_text(json.dumps(value, indent=2), encoding="utf8")


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["static", "export", "frozen"])
    args = parser.parse_args()
    config = load_config(ROOT / "config.yaml")
    config.headless_timeout = 240
    config.process_timeout = 120
    original = ROOT / "targets/360Auto/360Auto.dll"
    before = file_sha256(original)
    if args.mode == "frozen":
        from fastmcp.client.transports import StdioTransport
        server = StdioTransport(command=str(ROOT / "dist/winarch-mcp.exe"),
                                args=["--config", str(ROOT / "config.yaml"), "serve"])
    else:
        server = create_server(config)
    async with Client(server, timeout=300) as client:
        tools = await client.list_tools()
        save("ctypes-pipeline-mcp", {"version": "2.0.0", "tool_count": len(tools),
                                     "tools": [tool.name for tool in tools]})
        if args.mode in {"static", "frozen"}:
            parent = ROOT / "workspace/unpack-test"
            parent.mkdir(parents=True, exist_ok=True)
            copied = parent / "360Auto.original-copy.dll"
            if copied.exists():
                if file_sha256(copied) != before:
                    raise RuntimeError("Existing analysis copy differs; preserved.")
            else:
                shutil.copy2(original, copied)
            for backend in ("static_vmpstatic", "static_lzma"):
                result = (await client.call_tool("wa_vmp_unpack", {
                    "target": str(copied), "backend": backend, "execute": True})).data
                save(backend, result)
                print(json.dumps({"backend": backend, "ok": result.get("ok"),
                                  "run_dir": result.get("run_dir"), "error": result.get("error")}), flush=True)
            if args.mode == "frozen":
                import sys
                sys.path.insert(0, str(ROOT / "tests"))
                from test_advanced import minimal_pe
                fixture = parent / "frozen-cpu-fixture.exe"
                minimal_pe(fixture, bytes.fromhex("b82a000000c3"))
                emulation = (await client.call_tool("wa_emulate_slice", {
                    "target": str(fixture), "start_rva": "0x1000",
                    "end_rva": "0x1005", "max_steps": 8})).data
                save("frozen-ctypes-emulator", emulation)
                if not emulation.get("completed") or int(emulation.get("registers", {}).get("eax", "0"), 16) != 42:
                    raise RuntimeError("Frozen emulator fixture did not return expected EAX.")
                signature = next(t.input_schema for t in tools if t.name == "wa_vmp_unpack")
                save("frozen-unpack-schema", signature)
                save("frozen-ctypes-server-info", (await client.call_tool("wa_get_server_info")).data)
        else:
            target = ROOT / "workspace/360Auto-full-src/360Auto_unpacked.dll"
            for name, selected in [("original-core-pe", original), ("captured-core-pe", target)]:
                save(name, (await client.call_tool("wa_inspect_pe", {
                    "target": str(selected), "max_imports": 1000, "max_exports": 100})).data)
            result = (await client.call_tool("wa_ghidra_export_c", {
                "target": str(target), "max_functions": 24, "timeout_seconds": 5,
                "output_dir": "360Auto-full-src/core_decompiled"})).data
            save("captured-core-export", result)
            print(json.dumps({"ok": result.get("ok"), "data": result.get("data"),
                              "output_dir": result.get("output_dir"), "error": result.get("error")}), flush=True)
    after = file_sha256(original)
    save("original-integrity-" + args.mode, {"before": before, "after": after, "unchanged": before == after})
    if before != after:
        raise RuntimeError("Original hash changed.")


if __name__ == "__main__":
    asyncio.run(main())
