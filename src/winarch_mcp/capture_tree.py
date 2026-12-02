"""Guest-only capture of one owned process tree. Readiness is always heuristic."""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
from pathlib import Path
import queue
import tempfile
import threading
import time
from .adapters.mem_dump import run_pe_sieve
from .adapters.frida_bridge import make_script
from .workspace import file_sha256
from .mapped_dump import SnapshotWriter


@dataclass
class CapturePolicy:
    loaded_at: float | None = None
    maximum_grace: float = 8

    def reason(self, telemetry: dict, now: float, wall_ms: float) -> str | None:
        if self.loaded_at is None:
            return None
        elapsed = now - self.loaded_at
        if elapsed >= self.maximum_grace:
            return "module_load_deadline; unpack completion unknown"
        last = telemetry.get("last_iat_ms")
        if (elapsed >= .5 and telemetry.get("protection_candidates", 0) and telemetry.get("iat_calls", 0)
                and isinstance(last, (int, float)) and wall_ms - last >= 1250):
            return "protection_and_IAT_quiet_heuristic; unpack completion unknown"
        return None


def atomic_json(path: Path, data: dict):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf8")
    os.replace(temp, path)


def capture(target: Path, out: Path, scanner: Path | None, grace: float, duration: float) -> int:
    if os.getenv("USERNAME") != "WDAGUtilityAccount" or not str(target.resolve()).casefold().startswith(
            "c:\\winarch\\run\\target\\"):
        raise ValueError("Target execution is permitted only in the configured Sandbox guest.")
    import frida
    import psutil
    out.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="capture-", dir=out))
    dumps = out / "dumps" / run.name
    dumps.mkdir(parents=True)
    report = {
        "ok": False, "target": str(target), "sha256": file_sha256(target), "started_at": time.time(),
        "events": [], "modules": [], "errors": [], "processes": [], "dumps": [], "dump": None,
        "snapshots": {}, "decryption_complete": "unknown",
        "scope": "root and gated descendants; maximum 16 processes, 50000 events",
        "limitations": ["Protection changes and IAT quiet periods do not prove complete unpacking.",
                        "Instrumentation perturbs timing; event/process budgets limit coverage.",
                        "Readable-page snapshots are non-atomic; pe-sieve dumps only detected regions.",
                        "pe-sieve /ofilter 0 enables dumps; /ofilter 2 would suppress all files."]}
    ext = target.parent / "360AutoExt.dll"
    if ext.is_file():
        report["extension_artifact_sha256"] = file_sha256(ext)
    boundary = Path(r"C:\WinArch\tools\frida_scripts\360auto_boundary.js")
    source = boundary.read_text(encoding="utf8") if boundary.is_file() else make_script("api_boundary", 20000)
    device = frida.get_local_device()
    states, owned, writers, children = {}, {}, {}, queue.Queue()
    lock = threading.RLock()
    pool, pending = ThreadPoolExecutor(max_workers=2), []

    def message(pid, event, binary):
        with lock:
            if event.get("type") != "send":
                if len(report["errors"]) < 64:
                    report["errors"].append({"pid": pid, "error": event.get("description", event.get("type"))})
                return
            payload = event.get("payload", {})
            if not isinstance(payload, dict):
                return
            payload["pid"] = pid
            if payload.get("kind") == "core_memory_chunk":
                try:
                    if binary is None:
                        raise ValueError("Missing binary memory chunk.")
                    if pid not in writers:
                        writers[pid] = SnapshotWriter(dumps / f"pid-{pid}")
                    writers[pid].chunk(payload.get("offset"), payload.get("size"), binary)
                except (OSError, ValueError) as exc:
                    report["errors"].append({"pid": pid, "stage": "snapshot_chunk", "error": str(exc)})
                return
            if payload.get("kind") == "core_memory_complete":
                try:
                    if pid not in writers:
                        raise ValueError("Snapshot completed without memory chunks.")
                    report["snapshots"][str(pid)] = writers[pid].finish(payload["metadata"])
                except (OSError, ValueError, KeyError) as exc:
                    report["snapshots"][str(pid)] = {"ok": False, "error": str(exc)}
                finally:
                    states[pid]["snapshot_ready"].set()
                return
            if len(report["events"]) < 50000:
                report["events"].append(payload)
            else:
                report["events_dropped"] = report.get("events_dropped", 0) + 1
            if payload.get("kind") == "module_added":
                if len(report["modules"]) < 4096:
                    report["modules"].append(payload)
                if payload.get("name", "").casefold() == "360auto.dll":
                    state = states[pid]
                    if state["policy"].loaded_at is None:
                        state["policy"].loaded_at = time.monotonic()

    def attach(pid, parent=None):
        owned[pid] = psutil.Process(pid).create_time()
        record = {"pid": pid, "parent_pid": parent, "created_at": owned[pid], "observed": False}
        report["processes"].append(record)
        if len(states) >= 16:
            record["reason"] = "process budget exceeded"
            device.resume(pid)
            return
        session = device.attach(pid)
        state = {"session": session, "script": None, "dead": threading.Event(),
                 "policy": CapturePolicy(maximum_grace=grace), "dumped": False, "poll": 0,
                 "snapshot_ready": threading.Event()}
        states[pid] = state
        session.on("detached", lambda *args: state["dead"].set())
        session.enable_child_gating()
        script = session.create_script(source)
        state["script"] = script
        script.on("message", lambda event, binary: message(pid, event, binary))
        script.load()
        record.update(observed=True, child_gating=True)
        device.resume(pid)

    def dump(pid, state, reason, telemetry):
        directory = dumps / f"pid-{pid}"
        directory.mkdir(exist_ok=True)
        if psutil.Process(pid).create_time() != owned[pid]:
            return {"pid": pid, "ok": False, "reason": "PID reused"}
        try:
            requested = state["script"].exports_sync.dumpcore()
            if requested.get("ok"):
                state["snapshot_ready"].wait(15)
                with lock:
                    snapshot = report["snapshots"].get(str(pid), {
                        "ok": False, "error": "Snapshot IPC delivery did not complete within 15 seconds."})
            else:
                snapshot = requested
        except Exception as exc:
            snapshot = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        scan = {"ok": False, "optional": True, "status": "not_configured"}
        if scanner is not None and scanner.is_file():
            try:
                scan = run_pe_sieve([str(scanner), "/pid", str(pid), "/imp", "3", "/dmode", "3",
                                    "/ofilter", "0", "/json", "/quiet", "/report", "7",
                                    "/dir", str(directory)], 90, directory)
                scan["optional"] = True
            except Exception as exc:
                scan = {"ok": False, "optional": True, "error": f"{type(exc).__name__}: {exc}"}
        return {"pid": pid, "reason": reason, "telemetry": telemetry, "snapshot": snapshot,
                "directory": str(directory), "scan": scan, "ok": snapshot.get("ok", False)}

    def on_child(child):
        children.put(child)

    device.on("child-added", on_child)
    try:
        pid = device.spawn([str(target)], cwd=str(target.parent))
        report["pid"] = pid
        attach(pid)
        start = last_live = time.monotonic()
        while time.monotonic() - start < duration:
            while not children.empty():
                child = children.get_nowait()
                if child.parent_pid in states:
                    try:
                        attach(child.pid, child.parent_pid)
                    except Exception as exc:
                        report["errors"].append({"pid": child.pid, "stage": "child_attach", "error": type(exc).__name__})
                        try:
                            device.resume(child.pid)
                        except Exception:
                            pass
            live = False
            for current, state in list(states.items()):
                if state["dead"].is_set():
                    continue
                live = True
                if state["dumped"] or time.monotonic() - state["poll"] < .5:
                    continue
                state["poll"] = time.monotonic()
                try:
                    telemetry = state["script"].exports_sync.telemetry()
                    reason = state["policy"].reason(telemetry, time.monotonic(), time.time() * 1000)
                    if reason:
                        state["dumped"] = True
                        pending.append(pool.submit(dump, current, state, reason, telemetry))
                except Exception as exc:
                    state["telemetry_error"] = type(exc).__name__
            if live:
                last_live = time.monotonic()
            elif children.empty() and time.monotonic() - last_live > 1:
                break
            atomic_json(out / "capture_status.json", {"run": run.name, "phase": "observing",
                        "processes": len(states), "events": len(report["events"]), "dump_jobs": len(pending)})
            time.sleep(.2)
        for future in pending:
            try:
                report["dumps"].append(future.result(timeout=95))
            except Exception as exc:
                report["errors"].append({"stage": "dump", "error": type(exc).__name__})
        report["dump"] = next((d["snapshot"] for d in report["dumps"] if d.get("ok")), None)
        report["ok"] = report["dump"] is not None and not report["errors"]
    except Exception as exc:
        report["errors"].append({"stage": "capture", "error": f"{type(exc).__name__}: {exc}"})
    finally:
        pool.shutdown(wait=True)
        device.off("child-added", on_child)
        for state in states.values():
            try:
                state["session"].disable_child_gating()
                if state["script"] is not None:
                    state["script"].unload()
                state["session"].detach()
            except Exception:
                pass
        for current, created in reversed(list(owned.items())):
            try:
                process = psutil.Process(current)
                if process.create_time() == created:
                    process.terminate()
                    process.wait(5)
            except psutil.Error:
                pass
        for writer in writers.values():
            writer.close()
        report["extension_loader_candidates"] = [e for e in report["events"] if
            e.get("kind") == "api_enter" and e.get("symbol") in {"LdrLoadDll", "LoadLibraryW", "LoadLibraryExW"}
            and str(e.get("path", "")).casefold().endswith("360autoext.dll")]
        report["core_module_observed"] = any(m.get("name", "").casefold() == "360auto.dll" for m in report["modules"])
        report["extension_module_observed"] = any(m.get("name", "").casefold() == "360autoext.dll" for m in report["modules"])
        report["loader_attribution"] = "review_recorded_caller_and_stack" if report["extension_loader_candidates"] else "unknown"
        report.update(finished_at=time.time(), run_dir=str(run), dump_dir=str(dumps))
        atomic_json(run / "capture_report.json", report)
        atomic_json(out / "capture_report.json", report)
        trace = {"root_pid": report.get("pid"), "processes": report["processes"],
                 "events": report["events"], "errors": report["errors"]}
        atomic_json(run / "api_trace.json", trace)
        atomic_json(out / "api_trace.json", trace)
        atomic_json(out / "capture_status.json", {"run": run.name, "phase": "finished", "ok": report["ok"]})
    return 0 if report["ok"] else 1
