"""Verify a built release through a new stdio MCP connection."""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

EXPECTED_PARAMETERS = {
    "analysis_timeout_seconds", "import_apis", "allowed_sections",
    "skip_high_entropy_sections", "seed_addresses",
}


async def verify(command, arguments, expected_version):
    transport = StdioTransport(command=str(command), args=arguments)
    async with Client(transport, timeout=60) as client:
        info = (await client.call_tool("wa_get_server_info")).data
        tools = await client.list_tools()
        schema = next(t.input_schema for t in tools if t.name == "wa_ghidra_export_c")
        found = EXPECTED_PARAMETERS.intersection(schema["properties"])
        result = {
            "command": str(command), "args": arguments,
            "version": info["version"], "server_ready": info["server_ready"],
            "tool_count": len(tools), "tools": [t.name for t in tools],
            "required_parameters": sorted(EXPECTED_PARAMETERS),
            "parameters_present": sorted(found), "export_schema": schema,
        }
        result["passed"] = (
            info["version"] == expected_version and info["server_ready"]
            and len(tools) == 14 and found == EXPECTED_PARAMETERS
        )
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--start-bat", action="store_true")
    args = parser.parse_args()
    executable = args.executable.resolve(strict=True)
    if args.start_bat:
        command = "cmd.exe"
        arguments = ["/d", "/c", str(executable), "serve", "--transport", "stdio"]
    else:
        command = executable
        arguments = ["serve", "--transport", "stdio"]
    result = asyncio.run(verify(command, arguments, "2.1.0"))
    result["file_sha256"] = hashlib.sha256(executable.read_bytes()).hexdigest()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf8")
    print(json.dumps({k: result[k] for k in (
        "version", "tool_count", "parameters_present", "file_sha256", "passed")}))
    if not result["passed"]:
        raise SystemExit("Release stdio verification failed")


if __name__ == "__main__":
    main()
