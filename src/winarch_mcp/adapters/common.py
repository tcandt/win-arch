"""Shared structured errors, bounded process output, and explicit command launching."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence


def failure(code: str, message: str, **context: Any) -> dict[str, Any]:
    return {"ok": False, "available": False,
            "error": {"code": code, "message": message}, **context}


def missing_tool(path: Path) -> dict[str, Any]:
    return failure("tool_missing", "Install the tool at this path or update config.yaml.",
                   missing=str(path))


def target_file(target: str | Path) -> Path:
    path = Path(target).expanduser().resolve(strict=True)
    if not path.is_file():
        raise ValueError(f"Target is not a regular file: {path}")
    return path


def command_line(command: Sequence[str]) -> list[str] | str:
    """Launch native executables directly; quote Windows batch launchers explicitly."""
    args = [str(part) for part in command]
    if os.name == "nt" and Path(args[0]).suffix.lower() in {".bat", ".cmd"}:
        if any(any(c in part for c in '%!^&|<>"\r\n\x00') for part in args):
            raise ValueError("Batch tool arguments contain shell metacharacters; use a path without them.")
        comspec = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
        quoted = " ".join(f'"{part}"' for part in args)
        return f'"{comspec}" /d /s /c "{quoted}"'
    return args


def run_command(
    command: Sequence[str], *, timeout: float, cwd: Path | None = None,
    logs_dir: Path | None = None, preview_limit: int = 32768,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Capture output to files, return bounded previews, and stop timed-out children."""
    try:
        launched_command = command_line(command)
    except ValueError as exc:
        return failure("invalid_command_argument", str(exc))
    with tempfile.TemporaryFile() as out_tmp, tempfile.TemporaryFile() as err_tmp:
        out = (logs_dir / "stdout.log").open("wb") if logs_dir else out_tmp
        err = (logs_dir / "stderr.log").open("wb") if logs_dir else err_tmp
        try:
            with subprocess.Popen(
                launched_command, cwd=cwd, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                shell=False, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                env={**os.environ, **env} if env is not None else None,
            ) as process:
                timed_out = False
                try:
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    try:
                        if os.name == "nt" and process.poll() is None:
                            subprocess.run(
                                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
                                creationflags=subprocess.CREATE_NO_WINDOW, check=False)
                    finally:
                        if process.poll() is None:
                            process.kill()
                        process.wait()
                returncode = process.returncode
            out.flush()
            err.flush()
            if logs_dir:
                out.close()
                err.close()

            def preview(stream: Any, file: Path | None) -> tuple[str, bool]:
                if file:
                    with file.open("rb") as source:
                        data = source.read(preview_limit + 1)
                else:
                    stream.seek(0)
                    data = stream.read(preview_limit + 1)
                return data[:preview_limit].decode("utf-8", "replace"), len(data) > preview_limit

            stdout, out_cut = preview(out_tmp, logs_dir / "stdout.log" if logs_dir else None)
            stderr, err_cut = preview(err_tmp, logs_dir / "stderr.log" if logs_dir else None)
            result: dict[str, Any] = {
                "ok": returncode == 0 and not timed_out, "available": True,
                "returncode": returncode, "timed_out": timed_out,
                "stdout": stdout, "stderr": stderr,
                "output_truncated": out_cut or err_cut,
            }
            if not result["ok"]:
                result["error"] = {"code": "timeout" if timed_out else "tool_failed",
                                   "message": "Tool exceeded its time limit." if timed_out
                                   else f"Tool exited with code {returncode}."}
            return result
        except (OSError, subprocess.SubprocessError) as exc:
            return failure("process_error", str(exc))
        finally:
            if logs_dir:
                out.close()
                err.close()
