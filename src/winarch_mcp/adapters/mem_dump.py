"""Read a selected process through pe-sieve, retaining independent run evidence."""

from __future__ import annotations

import ctypes
import os
import tempfile
from ctypes import wintypes
from pathlib import Path
from typing import Any

from ..config import AppConfig
from ..workspace import WorkspaceManager
from .common import failure, missing_tool, run_command


def run_pe_sieve(command: list[str], timeout: float, output: Path) -> dict[str, Any]:
    """pe-sieve uses 1/2 for successful scans; 0 is help, -1 is failure."""
    result = run_command(command, timeout=timeout, cwd=output, logs_dir=output)
    if result.get("returncode") in {1, 2} and not result.get("timed_out"):
        result["ok"] = True
        result.pop("error", None)
        result["scan_status"] = "not_detected" if result["returncode"] == 1 else "detected"
    elif result.get("returncode") == 0:
        result.update(ok=False, error={"code": "scan_not_run", "message": "pe-sieve returned info/help."})
    return result


def process_info(pid: int | None, name: str | None = None) -> dict[str, Any]:
    """Resolve a unique local process and obtain bitness without handle truncation."""
    if os.name != "nt":
        raise ValueError("Local process inspection requires Windows.")
    if (pid is None) == (not name) or (pid is not None and (pid <= 0 or pid > 0xFFFFFFFF)):
        raise ValueError("Provide exactly one positive pid or nonempty process_name.")
    import psutil
    if name:
        matches = [p.pid for p in psutil.process_iter(["name"])
                   if (p.info["name"] or "").casefold() == name.casefold()]
        if len(matches) != 1:
            raise ValueError(f"Expected one process named {name}; found {len(matches)}. Select pid.")
        pid = matches[0]
    process = psutil.Process(pid)
    identity = {"pid": pid, "name": process.name(), "exe": process.exe(),
                "created_at": process.create_time()}
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        raise OSError(ctypes.get_last_error(), "Cannot query the selected process.")
    try:
        machine, native = wintypes.USHORT(), wintypes.USHORT()
        if hasattr(kernel, "IsWow64Process2"):
            kernel.IsWow64Process2.argtypes = [
                wintypes.HANDLE, ctypes.POINTER(wintypes.USHORT), ctypes.POINTER(wintypes.USHORT)]
            if not kernel.IsWow64Process2(handle, ctypes.byref(machine), ctypes.byref(native)):
                raise OSError(ctypes.get_last_error(), "IsWow64Process2 failed.")
            actual = machine.value or native.value
            if actual not in {0x14C, 0x8664}:
                raise ValueError(f"Unsupported process architecture: {actual:#x}")
            identity["architecture"] = "x86" if actual == 0x14C else "x64"
        else:
            wow = wintypes.BOOL()
            kernel.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
            if not kernel.IsWow64Process(handle, ctypes.byref(wow)):
                raise OSError(ctypes.get_last_error(), "IsWow64Process failed.")
            native_arch = os.getenv("PROCESSOR_ARCHITEW6432", os.getenv("PROCESSOR_ARCHITECTURE", ""))
            identity["architecture"] = "x86" if wow.value or not native_arch.endswith("64") else "x64"
    finally:
        kernel.CloseHandle(handle)
    return identity


def memory_dump(
    config: AppConfig, workspace: WorkspaceManager, *, pid: int | None = None,
    process_name: str | None = None, architecture: str = "auto",
    import_mode: int = 3, dump_mode: int = 3, execute: bool = True,
) -> dict[str, Any]:
    """Scan/dump one existing process; never starts, patches or terminates it."""
    if architecture not in {"auto", "x86", "x64"} or not 0 <= import_mode <= 5 or not 0 <= dump_mode <= 3:
        return failure("invalid_argument", "Use architecture auto/x86/x64, import_mode 0..5, dump_mode 0..3.")
    try:
        identity = process_info(pid, process_name)
        if architecture != "auto" and architecture != identity["architecture"]:
            return failure("architecture_mismatch", "Requested architecture differs from process.", process=identity)
        architecture = identity["architecture"]
        tool = config.tool_path("pe_sieve32" if architecture == "x86" else "pe_sieve64")
        if not tool.is_file():
            return missing_tool(tool)
        parent = workspace.root / "dumps"
        parent.mkdir(parents=True, exist_ok=True)
        output = Path(tempfile.mkdtemp(prefix=f"pid-{identity['pid']}-{architecture}-", dir=parent))
        command = [str(tool), "/pid", str(identity["pid"]), "/imp", str(import_mode),
                   "/dmode", str(dump_mode), "/dir", str(output),
                   "/json", "/quiet", "/report", "7"]
        result: dict[str, Any] = {
            "ok": True, "available": True, "executed": execute, "process": identity,
            "output_dir": str(output), "command": command,
            "limitations": [
                "/dmode 3 means realigned raw; /imp 3 is restrictive IAT rebuilding.",
                "Only regions detected by pe-sieve are dumped; this is not every loaded module.",
                "Elapsed time or a dump does not prove VMProtect virtualization was removed.",
            ],
        }
        if execute:
            import psutil
            if psutil.Process(identity["pid"]).create_time() != identity["created_at"]:
                return failure("process_changed", "Selected PID was reused before scan.")
            observed = run_pe_sieve(command, config.process_timeout, output)
            result["scan"] = observed
            result["ok"] = observed["ok"]
            if not observed["ok"]:
                result["error"] = observed.get("error")
            files = [p for p in output.rglob("*") if p.is_file()]
            result["files"] = [{"path": str(p.relative_to(output)), "size": p.stat().st_size}
                               for p in files[:256]]
            result["files_truncated"] = len(files) > 256
        workspace.write_json(output / "result.json", result)
        return result
    except (OSError, ValueError) as exc:
        return failure("process_inspection_error", str(exc))
    except Exception as exc:
        return failure("memory_dump_error", f"Could not inspect process ({type(exc).__name__}).")
