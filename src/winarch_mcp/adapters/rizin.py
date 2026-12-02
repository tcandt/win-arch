"""Independent static binary analysis engine powered by Rizin."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, missing_tool, run_command, target_file

OPERATIONS = {
    "info": "ij",
    "sections": "iSj",
    "imports": "iij",
    "exports": "iEj",
    "strings": "izj",
    "functions": "aa;aflj",
    "disasm": "aa;pdfj @ {address}",
    "xrefs": "aa;axtj @ {address}",
    "cfg": "aa;agj @ {address}",
}


def rizin_analyze(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    operation: str = "functions",
    address: str | None = None,
    query: str = "",
    offset: int = 0,
    limit: int = 200,
) -> dict[str, Any]:
    """Run bounded JSON analysis queries against a binary via Rizin CLI."""
    if operation not in OPERATIONS:
        return failure(
            "invalid_argument",
            f"Unsupported Rizin operation '{operation}'. Choose from: {', '.join(OPERATIONS)}.",
        )
    if offset < 0 or not 1 <= limit <= 2000:
        return failure("invalid_argument", "offset must be >= 0 and limit must be between 1 and 2000.")
    if operation in {"disasm", "xrefs", "cfg"} and not address:
        return failure("invalid_argument", f"Operation '{operation}' requires an 'address' (hex or symbol).")

    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    rizin_bin = config.tool_path("rizin")
    if not rizin_bin.is_file():
        return missing_tool(rizin_bin)

    safe_addr = (address or "").strip()
    if safe_addr and any(ch in safe_addr for ch in ";|&`$><\r\n\"'"):
        return failure("invalid_argument", "address contains disallowed command characters.")

    cmd_expr = OPERATIONS[operation].format(address=safe_addr)
    run_dir = workspace.new_run(path, f"rizin_{operation}")
    cmd = [str(rizin_bin), "-q", "-e", "scr.color=0", "-c", cmd_expr, str(path)]
    proc = run_command(cmd, timeout=config.process_timeout, logs_dir=run_dir)
    if not proc.get("ok"):
        return {**proc, "engine": "rizin", "target": str(path), "run_dir": str(run_dir)}

    raw_text = (run_dir / "stdout.log").read_text(encoding="utf-8", errors="replace").strip()
    if not raw_text:
        return {
            "ok": True,
            "available": True,
            "engine": "rizin",
            "operation": operation,
            "target": str(path),
            "sha256": file_sha256(path),
            "run_dir": str(run_dir),
            "data": [] if operation != "info" else {},
            "total": 0,
        }

    # Rizin may emit warning lines before JSON; locate the JSON payload cleanly.
    json_start = min(
        (idx for idx in (raw_text.find("{"), raw_text.find("[")) if idx != -1),
        default=-1,
    )
    if json_start == -1:
        return failure(
            "parse_error",
            "Rizin did not emit JSON output.",
            run_dir=str(run_dir),
            stdout=raw_text[:2048],
        )

    try:
        parsed = json.loads(raw_text[json_start:])
    except ValueError as exc:
        return failure("parse_error", f"Failed to parse Rizin JSON: {exc}", run_dir=str(run_dir))

    needle = query.lower()
    if isinstance(parsed, list):
        if needle:
            parsed = [
                item for item in parsed
                if needle in json.dumps(item, ensure_ascii=False).lower()
            ]
        total = len(parsed)
        sliced = parsed[offset : offset + limit]
        return {
            "ok": True,
            "available": True,
            "engine": "rizin",
            "operation": operation,
            "target": str(path),
            "sha256": file_sha256(path),
            "run_dir": str(run_dir),
            "total": total,
            "offset": offset,
            "limit": limit,
            "truncated": (offset + len(sliced)) < total,
            "data": sliced,
        }

    return {
        "ok": True,
        "available": True,
        "engine": "rizin",
        "operation": operation,
        "target": str(path),
        "sha256": file_sha256(path),
        "run_dir": str(run_dir),
        "data": parsed,
    }
