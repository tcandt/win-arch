"""Call the MCP contracts on the new capture, preserving reports for review."""
import argparse
import asyncio
import json
import hashlib
import struct
import tempfile
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport
from winarch_mcp.config import load_config
from winarch_mcp.server import create_server

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/"workspace/360Auto-full-src/validation/runtime-iat"
APIS = ["CreateDXGIFactory1", "BitBlt", "AccessibleObjectFromWindow",
        "WinHttpOpen", "PdhAddEnglishCounterW", "WinHttpAddRequestHeaders",
        "GetAdaptersInfo", "WinVerifyTrust"]

def make_fixture():
    """Owned two-section PE; a direct call references the original data slot."""
    from winarch_mcp.pe_reconstruction import reconstruct
    parent = OUT/"fixture"
    parent.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="run-", dir=parent))
    raw = bytearray(0x3000)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 0x3c, 0x80)
    raw[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", raw, 0x84, 0x14c, 2, 0, 0, 0, 0xe0, 0x102)
    opt = 0x98
    struct.pack_into("<H", raw, opt, 0x10b)
    for offset, value in [(16, 0x1000), (28, 0x600000), (32, 0x1000),
                          (36, 0x200), (56, 0x3000), (60, 0x200), (92, 16)]:
        struct.pack_into("<I", raw, opt+offset, value)
    struct.pack_into("<H", raw, opt+68, 3)
    for index, (name, rva, flags) in enumerate([(b".text", 0x1000, 0x60000020),
                                                (b".data", 0x2000, 0xc0000040)]):
        struct.pack_into("<8sIIIIIIHHI", raw, 0x178+index*40, name, 0x200, rva,
                         0x200, rva, 0, 0, 0, 0, flags)
    raw[0x1000:0x1007] = bytes.fromhex("ff1500206000c3")
    struct.pack_into("<I", raw, 0x2000, 0x71001000)
    captured = directory/"fixture.bin"
    captured.write_bytes(raw)
    metadata = {"kind": "raw_mapped_memory", "complete_image": True,
                "sha256": hashlib.sha256(raw).hexdigest(), "image_size": len(raw),
                "BaseAddress": "0x600000", "pid": 42,
                "pages": [{"offset": i, "size": 4096, "status": "captured"}
                          for i in range(0, len(raw), 4096)],
                "export_inventory_authority": "remote_process_eat_at_snapshot",
                "runtime_modules": [{"pid": 42, "name": "fixture.dll", "BaseAddress": "0x71000000",
                                     "SizeOfImage": 0x10000, "coverage": "complete_eat",
                                     "exports": [{"address": "0x71001000", "rva": 0x1000,
                                                  "ordinal": 1, "names": ["WinArchFixtureApi"]}]}]}
    meta = directory/"fixture.json"
    meta.write_text(json.dumps(metadata), encoding="utf8")
    target = directory/"fixture_iat.dll"
    reconstruct(captured, meta, target, True)
    return target


def save(name, data):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT/(name+".json")).write_text(json.dumps(data, indent=2), encoding="utf8")


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--frozen", action="store_true")
    parser.add_argument("--export", action="store_true")
    parser.add_argument("--fixture", action="store_true")
    parser.add_argument("--target", type=Path, default=ROOT/"workspace/360Auto-full-src/360Auto_iat_rebuilt.dll")
    args = parser.parse_args()
    if args.fixture:
        args.target = make_fixture()
    config = load_config(ROOT/"config.yaml")
    config.headless_timeout = 420
    backend = StdioTransport(command=str(ROOT/"dist/winarch-mcp.exe"),
                             args=["--config", str(ROOT/"config.yaml"), "serve"]) if args.frozen else create_server(config)
    async with Client(backend, timeout=450) as client:
        tools = await client.list_tools()
        save("mcp-"+("frozen" if args.frozen else "source"),
             {"tool_count": len(tools), "tools": [t.name for t in tools],
              "export_schema": next(t.input_schema for t in tools if t.name == "wa_ghidra_export_c"),
              "server_info": (await client.call_tool("wa_get_server_info")).data})
        result = (await client.call_tool("wa_inspect_pe", {
            "target": str(args.target.resolve()), "max_imports": 1000, "max_exports": 100})).data
        save("fixture-pe" if args.fixture else "rebuilt-pe", result)
        print(json.dumps({"pe_ok": result.get("ok"), "import_count": result.get("pe", {}).get("import_count"),
                          "tool_count": len(tools)}), flush=True)
        if args.export:
            result = (await client.call_tool("wa_ghidra_export_c", {
                "target": str(args.target.resolve()), "max_functions": 32, "timeout_seconds": 5,
                "analysis_timeout_seconds": 180,
                "import_apis": ["WinArchFixtureApi"] if args.fixture else APIS,
                "output_dir": "360Auto-full-src/validation/runtime-iat/fixture/export"
                    if args.fixture else "360Auto-full-src/core_business_logic"})).data
            save("fixture-export" if args.fixture else "business-export", result)
            print(json.dumps({key: value for key, value in result.items()
                              if key in ("ok", "error", "index", "output_dir", "data",
                                         "auto_analysis_budget_seconds", "auto_analysis_completed")}), flush=True)
            if not result.get("ok"):
                raise SystemExit(1)
            if args.fixture and result.get("data", {}).get("emitted") != 1:
                raise RuntimeError("Owned fixture's one API xref function was not exported.")


if __name__ == "__main__":
    asyncio.run(main())
