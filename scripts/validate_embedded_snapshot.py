"""Read a renamed copy of Microsoft's version.dll in a test-owned Python process."""
import json
from pathlib import Path
import shutil
import sys
import threading

import frida

from winarch_mcp.mapped_dump import SnapshotWriter

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/360Auto-full-src/validation/embedded-fixture"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    fixture = OUT / "360Auto.dll"
    source = Path(r"C:\Windows\SysWOW64\version.dll")
    shutil.copy2(source, fixture)
    writer = SnapshotWriter(OUT / "snapshot")
    device = frida.get_local_device()
    ready, finished = threading.Event(), threading.Event()
    errors, results = [], {}
    session = script = None
    pid = None

    def message(event, binary):
        try:
            if event.get("type") == "error":
                errors.append(event.get("description"))
                return
            payload = event.get("payload", {})
            if payload.get("kind") == "module_added" and payload.get("name", "").lower() == "360auto.dll":
                ready.set()
            elif payload.get("kind") == "core_memory_chunk":
                writer.chunk(payload["offset"], payload["size"], binary)
            elif payload.get("kind") == "core_memory_complete":
                results["snapshot"] = writer.finish(payload["metadata"])
                finished.set()
        except Exception as exc:
            errors.append(str(exc))
            finished.set()

    try:
        code = f"import ctypes,time; dll=ctypes.WinDLL({str(fixture)!r}); time.sleep(30)"
        pid = device.spawn([sys.executable, "-c", code])
        session = device.attach(pid)
        script = session.create_script((ROOT / "tools/frida_scripts/360auto_boundary.js").read_text(encoding="utf8"))
        script.on("message", message)
        script.load()
        device.resume(pid)
        if not ready.wait(15):
            raise RuntimeError("Owned fixture DLL was not observed.")
        results["rpc"] = script.exports_sync.dumpcore()
        if not finished.wait(15) or errors:
            raise RuntimeError(f"Snapshot delivery failed: {errors}")
        assert results["snapshot"]["ok"] and results["snapshot"]["captured_bytes"] > 0
        assert results["snapshot"]["sections"]
        results.update(ok=True, fixture_source=str(source), native_target_360Auto_executed=False)
    finally:
        writer.close()
        if script is not None:
            script.unload()
        if session is not None:
            session.detach()
        if pid is not None:
            try:
                device.kill(pid)
            except frida.ProcessNotFoundError:
                pass
        (OUT / "validation.json").write_text(json.dumps(results, indent=2), encoding="utf8")
    print(json.dumps({"ok": True, "captured_bytes": results["snapshot"]["captured_bytes"],
                      "complete_image": results["snapshot"]["complete_image"]}))


if __name__ == "__main__":
    main()
