"""Protocol-correct MCP client for configurable local analysis bridges."""

from __future__ import annotations

import os
from typing import Any

import anyio

from ..config import ServiceConfig
from .common import failure


def _arguments(template: Any, values: dict[str, Any]) -> Any:
    if isinstance(template, str) and template.startswith("$"):
        if template[1:] not in values:
            raise ValueError(f"Unknown argument placeholder {template}")
        return values[template[1:]]
    if isinstance(template, dict):
        return {key: _arguments(value, values) for key, value in template.items()}
    if isinstance(template, list):
        return [_arguments(value, values) for value in template]
    return template


async def call_upstream(
    service: ServiceConfig, operation: str, values: dict[str, Any],
) -> dict[str, Any]:
    """Initialize an MCP session, discover the mapped tool, and perform one call."""
    if not service.url:
        return failure("service_not_configured", "Configure the upstream MCP service URL.")
    binding = service.tools.get(operation)
    if not binding:
        return failure("operation_not_configured", f"No MCP tool mapped for {operation}.")
    headers: dict[str, str] = {}
    if service.token_env:
        token = os.getenv(service.token_env)
        if not token:
            return failure("authentication_missing",
                           f"Set the {service.token_env} environment variable for this bridge.")
        headers["Authorization"] = f"Bearer {token}"
    from fastmcp import Client
    from fastmcp.client.transports import SSETransport, StreamableHttpTransport
    transport_cls = SSETransport if service.transport == "sse" else StreamableHttpTransport
    try:
        transport = transport_cls(url=service.url, headers=headers)
        arguments = _arguments(binding.get("arguments", {}), values)
        with anyio.fail_after(service.timeout):
            async with Client(transport, timeout=service.timeout, init_timeout=service.timeout) as client:
                catalog = await client.list_tools()
                available_names = [tool.name for tool in catalog]
                if binding["name"] not in available_names:
                    return failure("upstream_tool_missing", f"Upstream has no tool {binding['name']}.",
                                   available_tools=available_names)
                result = await client.call_tool(binding["name"], arguments, raise_on_error=False)
        return {
            "ok": not result.is_error, "available": True, "upstream_tool": binding["name"],
            "data": result.structured_content,
            "content": [block.model_dump(mode="json", by_alias=True) for block in result.content],
            **({"error": {"code": "upstream_tool_error", "message": "Upstream tool reported an error."}}
               if result.is_error else {}),
        }
    except Exception as exc:
        # HTTP exceptions can contain authentication headers; expose only their type.
        return failure("bridge_error", f"Bridge connection or request failed ({type(exc).__name__}).",
                       url=service.url, operation=operation,
                       hint="Check the local server, transport, authentication and tool mapping.")
