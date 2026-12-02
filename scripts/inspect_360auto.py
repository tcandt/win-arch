"""Run the requested read-only MCP triage and scoped Ghidra queries for 360Auto."""

from __future__ import annotations

import argparse
import asyncio
import json
import hashlib
import shutil
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "workspace" / "360Auto-analysis-2026-11-30"
TARGETS = ROOT / "targets" / "360Auto"


def analysis_input(module: str) -> Path:
    """Work on a byte-identical local copy while preserving original hash evidence."""
    original = TARGETS / module
    digest = hashlib.sha256(original.read_bytes()).hexdigest()
    inputs = REPORT / "inputs"
    inputs.mkdir(parents=True, exist_ok=True)
    copied = inputs / module
    if not copied.exists():
        shutil.copy2(original, copied)
    if hashlib.sha256(copied.read_bytes()).hexdigest() != digest:
        raise ValueError(f"Input copy differs from original: {module}")
    manifest_path = REPORT / "input-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    manifest[module] = {"original": str(original), "copy": str(copied),
                        "sha256": digest, "size": original.stat().st_size}
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return copied


async def run(phase: str, module: str, operation: str, query: str, limit: int) -> None:
    REPORT.mkdir(parents=True, exist_ok=True)
    transport = StdioTransport(
        command=str(ROOT / "dist" / "winarch-mcp.exe"),
        args=["serve", "--transport", "stdio"], cwd=str(ROOT))
    async with Client(transport, timeout=660, init_timeout=30) as client:
        if phase == "triage":
            for filename in ["360AutoExt.dll", "360Auto.exe", "360Auto.dll"]:
                result = await client.call_tool("wa_inspect_pe", {
                    "target": str(analysis_input(filename)), "max_imports": 10000, "max_exports": 10000})
                data = result.data
                (REPORT / f"{filename}.pe.json").write_text(
                    json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
                pe = data.get("pe", {})
                print(json.dumps({"module": filename, "ok": data.get("ok"),
                                  "architecture": pe.get("architecture"),
                                  "imports": pe.get("import_count"), "exports": pe.get("export_count"),
                                  "sha256": data.get("sha256")}))
            return
        if module not in {"360Auto.exe", "360AutoExt.dll"}:
            raise ValueError("Ghidra analysis is restricted to the EXE and extension; 360Auto.dll is excluded.")
        result = await client.call_tool("wa_ghidra_query", {
            "target": str(analysis_input(module)), "operation": operation, "query": query, "limit": limit})
        data = result.data
        import re
        label = re.sub(r"[^A-Za-z0-9._-]+", "_", query or "all")[:100]
        destination = REPORT / f"{module}.{operation}.{label}.json"
        if destination.exists():
            import time
            destination = destination.with_stem(destination.stem + "-" + str(time.time_ns()))
        destination.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"ok": data.get("ok"), "error": data.get("error"),
                          "run_dir": data.get("run_dir"), "report": str(destination),
                          "rows": len(data.get("data", {}).get("rows", [])),
                          "java_home": data.get("java_home")}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["triage", "query"])
    parser.add_argument("--module", default="360Auto.exe")
    parser.add_argument("--operation", default="functions",
                        choices=["functions", "strings", "pseudocode", "references"])
    parser.add_argument("--query", default="")
    parser.add_argument("--limit", type=int, default=1000)
    options = parser.parse_args()
    asyncio.run(run(options.phase, options.module, options.operation, options.query, options.limit))
