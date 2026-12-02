"""Generate and run bounded observational hooks against one existing process."""

from __future__ import annotations

import json
import tempfile
import threading
from pathlib import Path
from typing import Any

from ..config import AppConfig, bundled_path
from ..workspace import WorkspaceManager
from .common import failure
from .mem_dump import process_info

PRESETS = {
    "loader_trust": [("kernel32.dll", "LoadLibraryW"), ("kernel32.dll", "LoadLibraryExW"),
                     ("kernel32.dll", "GetProcAddress"), ("ntdll.dll", "LdrLoadDll"),
                     ("wintrust.dll", "WinVerifyTrust")],
    "graphics_capture": [("gdi32.dll", "BitBlt"), ("msimg32.dll", "AlphaBlend"),
                         ("dxgi.dll", "CreateDXGIFactory1")],
    "ui_automation": [("shell32.dll", "ShellExecuteW"), ("user32.dll", "SetWindowsHookExW"),
                      ("oleacc.dll", "AccessibleObjectFromWindow")],
    "network_io": [("winhttp.dll", "WinHttpConnect"), ("winhttp.dll", "WinHttpSendRequest"),
                   ("winhttp.dll", "WinHttpReceiveResponse"), ("ws2_32.dll", "connect")],
}
PRESETS["dll_loader"] = list(PRESETS["loader_trust"])
PRESETS["graphics_net"] = PRESETS["graphics_capture"] + PRESETS["network_io"] + [
    ("winhttp.dll", "WinHttpAddRequestHeaders")]
PRESETS["api_boundary"] = list(dict.fromkeys(
    PRESETS["loader_trust"] + PRESETS["graphics_net"] + PRESETS["ui_automation"] + [
        ("kernel32.dll", "VirtualProtect"), ("kernel32.dll", "CreateProcessW"),
        ("iphlpapi.dll", "GetAdaptersInfo"), ("pdh.dll", "PdhAddEnglishCounterW"),
        ("user32.dll", "SendMessageW"), ("user32.dll", "PostMessageW"),
        ("kernel32.dll", "CreateToolhelp32Snapshot"), ("kernel32.dll", "SetThreadContext")]))


def make_script(preset: str, max_events: int = 5000) -> str:
    """Render the packaged Frida 17 template without executing target code."""
    if preset not in PRESETS or not 1 <= max_events <= 20000:
        raise ValueError("Unknown preset or max_events outside 1..20000.")
    template = bundled_path("frida_scripts", "observe.js").read_text(encoding="utf-8")
    return template.replace("__WINARCH_OPTIONS__", json.dumps({
        "preset": preset, "hooks": PRESETS[preset], "max_events": max_events}))


def frida_trace(
    config: AppConfig, workspace: WorkspaceManager, *, pid: int | None = None,
    process_name: str | None = None, preset: str = "loader_trust", duration: float = 5.0,
    execute: bool = False, max_events: int = 5000,
) -> dict[str, Any]:
    """Generate hooks by default; optional attachment never spawns/resumes a target."""
    if (pid is None) == (not process_name) or (pid is not None and pid <= 0):
        return failure("invalid_argument", "Provide exactly one positive pid or process_name.")
    if not 0.1 <= duration <= 300:
        return failure("invalid_argument", "duration must be 0.1..300 seconds.")
    try:
        source = make_script(preset, max_events)
    except (ValueError, OSError) as exc:
        return failure("invalid_argument", str(exc))
    parent = workspace.root / "frida"
    parent.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix=f"{preset}-", dir=parent))
    script_path, report_path = output / "trace.js", output / "trace.json"
    script_path.write_text(source, encoding="utf-8")
    result: dict[str, Any] = {
        "ok": True, "available": True, "executed": False, "preset": preset,
        "script": str(script_path), "report": str(report_path),
        "target": {"pid": pid, "process_name": process_name}, "duration": duration,
        "events": [], "script_errors": [], "max_events": max_events,
        "limitations": [
            "Hook entry/leave timings can perturb target execution.",
            "Attach observes existing modules plus subsequent loads; earlier calls are unknown.",
            "Network payloads, headers and ShellExecute parameters are omitted; paths may contain local user data.",
        ],
    }
    session = script = None
    finished = threading.Event()
    try:
        if execute:
            import frida
            import psutil
            identity = process_info(pid, process_name)
            result["target"] = identity
            if psutil.Process(identity["pid"]).create_time() != identity["created_at"]:
                raise ValueError("Selected PID was reused.")
            session = frida.get_local_device().attach(identity["pid"])
            session.on("detached", lambda *args: finished.set())
            script = session.create_script(source)

            def message(data, binary):
                if data.get("type") == "send" and isinstance(data.get("payload"), dict):
                    if len(result["events"]) < max_events:
                        result["events"].append(data["payload"])
                elif len(result["script_errors"]) < 32:
                    result["script_errors"].append(str(data.get("description", data.get("type"))))

            script.on("message", message)
            script.load()
            result["executed"] = True
            finished.wait(duration)
            if not finished.is_set():
                result["counters"] = script.exports_sync.summary()
            result["ended_early"] = finished.is_set()
            result["ok"] = not result["script_errors"]
    except Exception as exc:
        result.update(ok=False, error={"code": "frida_error",
                      "message": f"Frida observation failed ({type(exc).__name__})."})
    finally:
        if script is not None:
            try:
                script.unload()
            except Exception:
                pass
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass
    workspace.write_json(report_path, result)
    return {**result, "events": len(result["events"])}
