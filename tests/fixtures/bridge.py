"""Local MCP fixture for integration tests; contains no debugger operations."""

import argparse

from fastmcp import FastMCP

server = FastMCP("WinArch test bridge")


@server.tool
def list_functions(offset: int = 0, limit: int = 100, filter: str = "") -> dict:
    rows = [{"name": "main", "address": "00401000"}, {"name": "worker", "address": "00401100"}]
    return {"items": [r for r in rows if filter in r["name"]][offset:offset + limit]}


@server.tool
def list_strings(offset: int = 0, limit: int = 100, filter: str = "") -> dict:
    return {"items": [{"value": "test string", "address": "00402000"}]}


@server.tool
def decompile_function_by_address(address: str) -> dict:
    return {"address": address, "code": "int main(void) { return 0; }"}


@server.tool
def GetDebugState() -> dict:
    return {"state": "paused", "pid": 123}


@server.tool
def GetAllRegisters() -> dict:
    return {"rip": "00401000", "rax": "00000000"}


@server.tool
def ReadMemory(address: str, size: int = 64) -> dict:
    return {"address": address, "size": size, "hex": "90" * size}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--transport", default="http")
    args = parser.parse_args()
    server.run(transport=args.transport, host="127.0.0.1", port=args.port, show_banner=False)
