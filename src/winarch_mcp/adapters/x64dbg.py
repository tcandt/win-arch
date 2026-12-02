"""Read debugger observations through an upstream x64dbg MCP session."""

from __future__ import annotations

from typing import Any

from ..config import AppConfig
from .common import failure
from .mcp_client import call_upstream


async def x64dbg_bridge(
    config: AppConfig, operation: str = "status", address: str | None = None, size: int = 256,
    debugger: str = "x64dbg",
) -> dict[str, Any]:
    """Read status, registers or bounded memory from the debugger's active process."""
    if debugger not in {"x32dbg", "x64dbg"}:
        return failure("invalid_argument", "debugger must be x32dbg or x64dbg.")
    if operation not in {"status", "registers", "memory"}:
        return failure("invalid_argument", "operation must be status, registers, or memory.")
    if operation == "memory":
        try:
            if not address or int(address, 16) < 0:
                raise ValueError
        except ValueError:
            return failure("invalid_argument", "Memory address must be a nonnegative hexadecimal string.")
        if not 1 <= size <= 4096:
            return failure("invalid_argument", "Memory read size must be between 1 and 4096 bytes.")
    result = await call_upstream(config.service(debugger), operation, {"address": address, "size": size})
    result["target_binding"] = "upstream_debugger_active_process"
    result["debugger"] = debugger
    return result
