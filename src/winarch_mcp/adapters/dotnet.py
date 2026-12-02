"""ILSpy source extraction and explicit dnSpyEx GUI launch."""

from __future__ import annotations

import os
import subprocess
import threading
from pathlib import Path
from typing import Any

from ..config import AppConfig
from ..workspace import WorkspaceManager
from .common import failure, missing_tool, run_command, target_file


def extract_dotnet_source(
    target: str | Path, config: AppConfig, workspace: WorkspaceManager,
) -> dict[str, Any]:
    """Run ilspycmd project extraction in a fresh target-specific output directory."""
    try:
        path = target_file(target)
        tool = config.tool_path("ilspycmd")
        if not tool.is_file():
            return {**missing_tool(tool), "target": str(path)}
        output = workspace.new_run(path, "dotnet")
        source_dir = output / "source"
        source_dir.mkdir()
        result = run_command(
            [str(tool), "-p", "-o", str(source_dir), str(path)],
            timeout=config.process_timeout, cwd=output, logs_dir=output)
        if result.get("ok") and not any(source_dir.rglob("*.cs")):
            result.update(ok=False, error={"code": "output_missing",
                          "message": "ilspycmd completed without any C# source files."})
        result.update(target=str(path), output_dir=str(source_dir), run_dir=str(output))
        workspace.write_json(output / "result.json", result)
        return result
    except (OSError, ValueError) as exc:
        return failure("extraction_error", str(exc), target=str(target))


def launch_dnspy(target: str | Path, config: AppConfig) -> dict[str, Any]:
    """Open dnSpyEx with the selected target and detach it from MCP standard streams."""
    try:
        path = target_file(target)
        tool = config.tool_path("dnspy")
        if not tool.is_file():
            return {**missing_tool(tool), "target": str(path)}
        process = subprocess.Popen(
            [str(tool), str(path)], cwd=tool.parent, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
            creationflags=subprocess.DETACHED_PROCESS if os.name == "nt" else 0)
        threading.Thread(target=process.wait, daemon=True, name="dnspy-reaper").start()
        return {"ok": True, "available": True, "launched": True,
                "pid": process.pid, "target": str(path), "tool": str(tool),
                "note": "Launch requested; application load/debug readiness is not verified."}
    except (OSError, ValueError) as exc:
        return failure("launch_error", str(exc), target=str(target))
