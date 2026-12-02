"""JSON-only worker for bounded CPU emulation. No native target launch."""
import json
import sys
from pathlib import Path

from winarch_mcp.adapters.emulator import _emulate_in_process


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Expected request.json and result.json paths.")
    request, output = map(Path, sys.argv[1:])
    if request.stat().st_size > 10 * 1024 * 1024:
        raise SystemExit("Request exceeds 10MiB.")
    arguments = json.loads(request.read_text(encoding="utf-8"))
    if not isinstance(arguments, dict) or set(arguments) - {
            "target", "start_rva", "end_rva", "registers", "max_steps", "memory", "read_back",
            "windows_environment", "trace", "execution_scope"}:
        raise SystemExit("Unknown emulation request arguments.")
    result = _emulate_in_process(**arguments)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
