"""Cross-check native decompiler powered by Avast RetDec."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, missing_tool, run_command, target_file


def retdec_decompile(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    select_ranges: str | None = None,
    select_functions: str | None = None,
    max_preview_chars: int = 32000,
) -> dict[str, Any]:
    """Decompile a native PE/ELF/Mach-O binary or selected ranges via RetDec for cross-checking."""
    if not 256 <= max_preview_chars <= 200000:
        return failure("invalid_argument", "max_preview_chars must be between 256 and 200000.")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    retdec_bin = config.tool_path("retdec")
    if not retdec_bin.is_file():
        return missing_tool(retdec_bin)

    run_dir = workspace.new_run(path, "retdec")
    output_c = run_dir / f"{path.stem}.c"
    cmd = [str(retdec_bin), "--cleanup", "-o", str(output_c)]
    if select_ranges:
        cmd.extend(["--select-ranges", select_ranges.strip()])
    if select_functions:
        cmd.extend(["--select-functions", select_functions.strip()])
    cmd.append(str(path))

    proc = run_command(cmd, timeout=config.headless_timeout, logs_dir=run_dir)
    if not proc.get("ok"):
        return {**proc, "engine": "retdec", "target": str(path), "run_dir": str(run_dir)}

    c_text = output_c.read_text(encoding="utf-8", errors="replace") if output_c.is_file() else ""
    dsm_path = output_c.with_suffix(".c.dsm")
    config_json = output_c.with_suffix(".c.config.json")
    return {
        "ok": True,
        "available": True,
        "engine": "retdec",
        "target": str(path),
        "sha256": file_sha256(path),
        "run_dir": str(run_dir),
        "output_c": str(output_c) if output_c.is_file() else None,
        "output_dsm": str(dsm_path) if dsm_path.is_file() else None,
        "config_json": str(config_json) if config_json.is_file() else None,
        "c_length": len(c_text),
        "c_truncated": len(c_text) > max_preview_chars,
        "pseudocode": c_text[:max_preview_chars],
    }
