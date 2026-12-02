"""Standalone guest capture worker. No 360Auto launch is allowed on the host."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from winarch_mcp.adapters.frida_bridge import make_script


from winarch_mcp.capture_tree import capture


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--target", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--pe-sieve", type=Path)
    parser.add_argument("--grace", type=float, default=8)
    parser.add_argument("--duration", type=float, default=45)
    args = parser.parse_args()
    if args.self_test:
        import frida
        script = make_script("api_boundary")
        print(json.dumps({"ok": True, "frida": frida.__version__, "template_bytes": len(script)}))
        return 0
    if not args.capture or not args.target or not args.out:
        parser.error("--capture requires --target and --out; --pe-sieve is optional.")
    if not 5 <= args.grace <= 10 or not 10 <= args.duration <= 120:
        parser.error("Use grace 5..10s and duration 10..120s.")
    return capture(args.target, args.out, args.pe_sieve, args.grace, args.duration)


if __name__ == "__main__":
    raise SystemExit(main())
