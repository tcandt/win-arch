"""Synchronize only reviewed capture sources into the read-only tools mapping."""
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "tools/guest-python"
SOURCES = [
    "__init__.py", "__about__.py", "capture_tree.py", "mapped_dump.py",
    "config.py", "workspace.py", "adapters/__init__.py", "adapters/common.py",
    "adapters/mem_dump.py", "adapters/frida_bridge.py", "frida_scripts/observe.js",
]

for relative in SOURCES:
    destination = OUT / "winarch_mcp" / relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "src/winarch_mcp" / relative, destination)
shutil.copy2(ROOT / "scripts/sandbox_worker.py", OUT / "sandbox_worker.py")
print(json.dumps({"ok": True, "directory": str(OUT), "files": len(SOURCES) + 1}))
