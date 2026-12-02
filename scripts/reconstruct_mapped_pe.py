"""Convert a captured, metadata-verified x86 memory image for static analysis."""
import argparse
import json
from pathlib import Path

from winarch_mcp.pe_reconstruction import reconstruct


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", type=Path)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--rebuild-iat", action="store_true",
                        help="Build an analysis IAT from same-process runtime export evidence.")
    args = parser.parse_args()
    try:
        result = reconstruct(args.raw.resolve(), args.metadata.resolve(), args.output.resolve(), args.rebuild_iat)
    except (OSError, ValueError, KeyError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps({k: v for k, v in result.items() if k not in ("pointer_matches", "imports")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
