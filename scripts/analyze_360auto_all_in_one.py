"""Run requested bounded static/CPU tests through WinArch MCP; never native-launch targets."""
import asyncio
import json
import struct
from pathlib import Path

from fastmcp import Client
from winarch_mcp.config import load_config
from winarch_mcp.server import create_server
from winarch_mcp.workspace import file_sha256

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/360Auto-v2-analysis"
TARGET = ROOT / "targets/360Auto"


async def main():
    OUT.mkdir(parents=True, exist_ok=True)
    result = {"scope": "selected static functions and bounded CPU emulation; no native host execution"}
    result["original_hashes_before"] = {p.name: file_sha256(p) for p in [
        TARGET / "360Auto.exe", TARGET / "360AutoExt.dll", TARGET / "360Auto.dll"]}
    def save(name, data):
        (OUT / f"{name}.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf8")
        result[name] = data
    async with Client(create_server(load_config(ROOT / "config.yaml")), timeout=240) as client:
        save("catalog", [t.name for t in await client.list_tools()])
        for name, rva in [("360Auto.exe", "0x13f0"), ("360AutoExt.dll", "0xcdf0")]:
            report = (await client.call_tool("wa_pcode_z3_simplify", {
                "target": str(TARGET / name), "start_rva": rva,
                "max_ops": 4096 if name.endswith(".dll") else 2048, "timeout_seconds": 30})).data
            save(name + "-pcode", report)
            print(name, "pcode", report.get("ok"), flush=True)
        predicate = result["360Auto.exe-pcode"]
        if predicate.get("ok"):
            from winarch_mcp.adapters.pcode_z3 import simplify_pcode
            data = json.loads(Path(predicate["pcode_report"]).read_text(encoding="utf8"))
            input_id = next(n["id"] for n in data["nodes"] if n.get("name") == "param_1")
            output_id = next(o["inputs"][1] for o in data["operations"] if o["opcode"] == "RETURN")
            expected = {"op": "and", "args": [
                {"op": "ne", "args": [{"var": input_id}, {"const": "0x80096010", "bits": 32}]},
                {"op": "ne", "args": [{"var": input_id}, {"const": "0x800b0100", "bits": 32}]}]}
            save("predicate-independent-claim", simplify_pcode(data, [{
                "node": output_id, "expression": expected}]))
        concrete = []
        for value in [0, 0x80096010, 0x800B0100, 0x800B0101, 0xFFFFFFFF]:
            report = (await client.call_tool("wa_emulate_slice", {
                "target": str(TARGET / "360Auto.exe"), "start_rva": "0x13f0", "end_rva": "0x1409",
                "registers": {"esp": 0x600800}, "max_steps": 32,
                "memory": [{"address": "0x600800", "size": 16, "hex": struct.pack("<II", 0, value).hex()}]
            })).data
            expected = int(value not in {0x80096010, 0x800B0100})
            actual = int(report.get("registers", {}).get("eax", "0"), 16) & 0xFF
            concrete.append({"input": hex(value), "expected_return_byte": expected,
                             "actual_return_byte": actual,
                             "matches": report.get("completed") and actual == expected, "result": report})
        save("predicate-unicorn", concrete)
        for name, rva, end in [
            ("360AutoExt.dll", "0xcdf0", "0xcef0"),
            ("360Auto.dll", "0x14f4e0", "0x14f5e0")]:
            report = (await client.call_tool("wa_emulate_slice", {
                "target": str(TARGET / name), "start_rva": rva, "end_rva": end,
                "max_steps": 48})).data
            save(name + "-unicorn-boundary", report)
            print(name, "boundary", report.get("stop_reason"), flush=True)
        save("x86-devirt-route", (await client.call_tool("wa_vmp_devirt", {
            "target": str(TARGET / "360Auto.dll"), "start_rva": "0x14f4e0"})).data)
        save("x86-static-unpack-gate", (await client.call_tool("wa_vmp_unpack", {
            "target": str(TARGET / "360Auto.dll")})).data)
    result["original_hashes_after"] = {p.name: file_sha256(p) for p in [
        TARGET / "360Auto.exe", TARGET / "360AutoExt.dll", TARGET / "360Auto.dll"]}
    result["originals_unchanged"] = result["original_hashes_before"] == result["original_hashes_after"]
    (OUT / "analysis-results.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf8")
    print(json.dumps({"tools": len(result["catalog"]), "originals_unchanged": result["originals_unchanged"],
                      "predicate_cases_passed": sum(x["matches"] for x in result["predicate-unicorn"])}))


if __name__ == "__main__":
    asyncio.run(main())
