"""Read-only MSVC x86 RTTI/string scanner; no target execution or Ghidra startup."""
import argparse
import json
from pathlib import Path

from winarch_mcp.adapters.rtti_scanner import scan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-seeds", type=int, default=100)
    args = parser.parse_args()
    print(json.dumps(scan(args.target, args.output_dir, args.max_seeds), indent=2))


if __name__ == "__main__":
    main()
