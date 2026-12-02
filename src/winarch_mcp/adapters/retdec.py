"""Cross-check native decompiler powered by Avast RetDec with strict output validation."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from ..artifacts import validate_artifact
from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, missing_tool, run_command, target_file

# Windows NTSTATUS 0xC0000135 (STATUS_DLL_NOT_FOUND) as signed or unsigned 32-bit int
STATUS_DLL_NOT_FOUND_CODES = {-1073741515, 3221225781}

# Minimal sanity check: RetDec C output must contain C-like declarations, comments, or headers.
C_CONTENT_RE = re.compile(r"(#include|/\*|//|\bvoid\b|\bint\b|\buint\d+_t\b|\bint\d+_t\b|\bfunction_)", re.I)


def retdec_decompile(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    select_ranges: str | None = None,
    select_functions: str | None = None,
    max_preview_chars: int = 32000,
) -> dict[str, Any]:
    """Decompile a native PE/ELF/Mach-O binary or selected ranges via RetDec for cross-checking.

    Strict output contract (P0.03):
    - Never returns ok=True if output C file is missing, empty, unreadable, or malformed.
    - Detects missing runtime DLLs (e.g. OpenSSL 1.1 libcrypto-1_1-x64.dll on Windows).
    """
    if not 256 <= max_preview_chars <= 200000:
        return failure("invalid_argument", "max_preview_chars must be between 256 and 200000.")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    retdec_bin = config.tool_path("retdec")
    if not retdec_bin.is_file():
        res = missing_tool(retdec_bin)
        res["status"] = "UNAVAILABLE"
        return res

    run_dir = workspace.new_run(path, "retdec")
    run_id = run_dir.name
    output_c = run_dir / f"{path.stem}.c"
    cmd = [str(retdec_bin), "--cleanup", "-o", str(output_c)]
    if select_ranges:
        cmd.extend(["--select-ranges", select_ranges.strip()])
    if select_functions:
        cmd.extend(["--select-functions", select_functions.strip()])
    cmd.append(str(path))

    t0 = time.perf_counter()
    proc = run_command(cmd, timeout=config.headless_timeout, logs_dir=run_dir)
    duration = round(time.perf_counter() - t0, 4)

    if proc.get("timed_out"):
        return {
            **proc,
            "status": "TIMEOUT",
            "engine": "retdec",
            "target": str(path),
            "run_dir": str(run_dir),
            "duration_seconds": duration,
        }

    if not proc.get("ok"):
        rc = proc.get("returncode")
        if rc in STATUS_DLL_NOT_FOUND_CODES:
            return failure(
                "missing_runtime_dll",
                "RetDec failed to start (0xC0000135 STATUS_DLL_NOT_FOUND). "
                "RetDec Windows builds require OpenSSL 1.1 runtime (libcrypto-1_1-x64.dll) in tools/retdec/bin or PATH.",
                status="UNAVAILABLE",
                engine="retdec",
                returncode=rc,
                target=str(path),
                run_dir=str(run_dir),
                duration_seconds=duration,
            )
        return {
            **proc,
            "status": "FAILED",
            "engine": "retdec",
            "target": str(path),
            "run_dir": str(run_dir),
            "duration_seconds": duration,
        }

    # P0.03: Subprocess exited 0 — strictly verify the required C output artifact!
    c_artifact = validate_artifact(
        output_c,
        artifact_type="decompiled_c",
        engine_producer="retdec",
        run_id=run_id,
        base_dir=run_dir,
        min_bytes=1,
        require_nonempty_text=True,
    )
    if not c_artifact["valid"]:
        code = "output_missing" if c_artifact["validation_status"] == "MISSING" else (
            "empty_output" if c_artifact["validation_status"] == "EMPTY" else "invalid_output"
        )
        return failure(
            code,
            f"RetDec exited with code 0 but failed artifact validation: {c_artifact.get('error')}",
            status="INVALID_OUTPUT",
            engine="retdec",
            returncode=proc.get("returncode"),
            target=str(path),
            run_dir=str(run_dir),
            duration_seconds=duration,
            artifacts=[c_artifact],
        )

    c_text = output_c.read_text(encoding="utf-8")
    if not C_CONTENT_RE.search(c_text[:8192]):
        c_artifact["validation_status"] = "MALFORMED"
        c_artifact["valid"] = False
        c_artifact["error"] = "RetDec output does not resemble C pseudocode."
        return failure(
            "invalid_output",
            "RetDec produced output that does not contain recognizable C declarations or comments.",
            status="INVALID_OUTPUT",
            engine="retdec",
            returncode=proc.get("returncode"),
            target=str(path),
            run_dir=str(run_dir),
            duration_seconds=duration,
            artifacts=[c_artifact],
        )

    artifacts = [c_artifact]
    dsm_path = output_c.with_suffix(".c.dsm")
    config_json = output_c.with_suffix(".c.config.json")
    if dsm_path.is_file():
        artifacts.append(validate_artifact(
            dsm_path, artifact_type="disassembly", engine_producer="retdec", run_id=run_id, base_dir=run_dir,
        ))
    if config_json.is_file():
        artifacts.append(validate_artifact(
            config_json, artifact_type="decompiler_config", engine_producer="retdec",
            run_id=run_id, base_dir=run_dir, require_json=True,
        ))

    return {
        "ok": True,
        "available": True,
        "status": "SUCCESS",
        "engine": "retdec",
        "output_level": "LEVEL_B_DECOMPILER_PSEUDOCODE",
        "target": str(path),
        "sha256": file_sha256(path),
        "run_dir": str(run_dir),
        "duration_seconds": duration,
        "output_c": str(output_c),
        "output_dsm": str(dsm_path) if dsm_path.is_file() else None,
        "config_json": str(config_json) if config_json.is_file() else None,
        "c_length": len(c_text),
        "c_truncated": len(c_text) > max_preview_chars,
        "pseudocode": c_text[:max_preview_chars],
        "artifacts": artifacts,
    }
