"""Extract Electron ASAR or PyInstaller archives without running target code."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import AppConfig
from ..workspace import WorkspaceManager
from .common import failure, missing_tool, run_command, target_file

PYINSTALLER_COOKIE = b"MEI\014\013\012\013\016"


def _is_pyinstaller(path: Path) -> bool:
    tail = b""
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            if PYINSTALLER_COOKIE in tail + chunk:
                return True
            tail = chunk[-len(PYINSTALLER_COOKIE):]
    return False


def extract_script_app(
    target: str | Path, config: AppConfig, workspace: WorkspaceManager, kind: str = "auto",
) -> dict[str, Any]:
    """Extract to a fresh workspace; kind is auto, asar, or pyinstaller."""
    if kind not in {"auto", "asar", "pyinstaller"}:
        return failure("invalid_argument", "kind must be auto, asar, or pyinstaller.")
    try:
        path = Path(target).expanduser().resolve(strict=True)
        if path.is_dir():
            candidates = [path / "resources" / "app.asar", path / "app.asar"]
            path = next((p for p in candidates if p.is_file()), path)
        path = target_file(path)
        detected = kind
        if kind == "auto":
            detected = "asar" if path.suffix.lower() == ".asar" else (
                "pyinstaller" if _is_pyinstaller(path) else "unknown")
        if detected == "unknown":
            return failure("unsupported_format", "No ASAR extension or PyInstaller archive cookie found.",
                           target=str(path))
        key = "asar" if detected == "asar" else "pyinstxtractor"
        tool = config.tool_path(key)
        if not tool.is_file():
            return {**missing_tool(tool), "target": str(path), "detected_type": detected}
        interpreter = config.python_executable() if tool.suffix.lower() == ".py" else None
        if tool.suffix.lower() == ".py" and not interpreter:
            return failure("python_missing", "Set python_executable for the external extractor script.",
                           tool=str(tool))
        output = workspace.new_run(path, detected)
        if detected == "asar":
            extracted = output / "source"
            command = [str(tool), "extract", str(path), str(extracted)]
        else:
            # pyinstxtractor creates <target.name>_extracted relative to cwd.
            extracted = output / f"{path.name}_extracted"
            command = ([interpreter, str(tool)] if interpreter else [str(tool)]) + [str(path)]
        result = run_command(command, timeout=config.process_timeout, cwd=output, logs_dir=output)
        if result.get("ok") and not extracted.is_dir():
            result.update(ok=False, error={"code": "output_missing",
                          "message": "Extractor exited successfully but created no expected directory."})
        result.update(target=str(path), detected_type=detected, output_dir=str(extracted),
                      run_dir=str(output), note="Extraction is not source decompilation for Python bytecode.")
        workspace.write_json(output / "result.json", result)
        return result
    except (OSError, ValueError) as exc:
        return failure("extraction_error", str(exc), target=str(target))
