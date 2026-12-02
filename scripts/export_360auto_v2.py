"""Export the two inspected unprotected modules through the built MCP server."""

import asyncio
import json
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parents[1]


async def main():
    destination = ROOT / "workspace" / "360Auto-reconstructed"
    destination.mkdir(parents=True, exist_ok=True)
    results = {}
    transport = StdioTransport(command=str(ROOT / "dist/winarch-mcp.exe"),
                               args=["--config", str(ROOT / "config.yaml"), "serve"], cwd=str(ROOT))
    async with Client(transport, timeout=700, init_timeout=60) as client:
        for module in ["360Auto.exe", "360AutoExt.dll"]:
            result = await client.call_tool("wa_ghidra_export_c", {
                "target": str(ROOT / "targets/360Auto" / module),
                "max_functions": 2000, "timeout_seconds": 8,
                "output_dir": "360Auto-reconstructed",
                "extra_entries": ["0x1000cdf0"] if module.endswith("Ext.dll") else [],
            })
            results[module] = result.data
            (destination / f"{module}.result.json").write_text(
                json.dumps(result.data, indent=2, ensure_ascii=False), encoding="utf-8")
            print(json.dumps({"module": module, "ok": result.data.get("ok"),
                              "data": result.data.get("data"), "output": result.data.get("output_dir")}),
                  flush=True)
    (destination / "exports.json").write_text(json.dumps(results, indent=2, ensure_ascii=False),
                                              encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())
