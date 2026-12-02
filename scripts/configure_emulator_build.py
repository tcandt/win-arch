"""Apply JIT bootloader compatibility only to this project's own emulator worker."""
import json
import sys
from pathlib import Path
import pefile

from winarch_mcp.workspace import file_sha256


def main():
    root = Path(__file__).resolve().parents[1]
    worker = (root / (sys.argv[1] if len(sys.argv) > 1 else "tools/winarch-emulator.exe")).resolve(strict=True)
    allowed = {(root / "tools").resolve(), (root / "dist-staging/tools").resolve()}
    if worker.parent not in allowed or worker.name != "winarch-emulator.exe":
        raise ValueError("Only the locally built WinArch emulator may be configured.")
    before = file_sha256(worker)
    with pefile.PE(str(worker)) as pe:
        previous = pe.OPTIONAL_HEADER.DllCharacteristics
        # Unicorn 2.1.4 JIT crashes under PyInstaller's CFG bootloader (0xC0000409).
        # Keep this compatibility setting confined to the disposable CPU worker.
        pe.OPTIONAL_HEADER.DllCharacteristics &= ~0x4000
        image = pe.write()
    worker.write_bytes(image)
    (root / "build" / "emulator-jit-build.json").write_text(json.dumps({
        "worker": str(worker), "sha256_before": before, "sha256_after": file_sha256(worker),
        "dll_characteristics_before": hex(previous), "cfg_enabled": False,
        "reason": "Unicorn 2.1.4 JIT compatibility with the owned PyInstaller bootloader.",
        "main_server_cfg_unchanged": True,
    }, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
