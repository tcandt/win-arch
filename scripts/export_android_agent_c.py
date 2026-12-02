"""Run WinArch's existing read-only Ghidra adapter with an isolated workspace."""
import argparse
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from winarch_mcp.config import load_config
from winarch_mcp.adapters.ghidra import _headless_export_c


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--functions", nargs="+", required=True)
    parser.add_argument("--analysis-seconds", type=int, default=180)
    args = parser.parse_args()
    output = Path(args.output).resolve()
    boundary = ROOT / "workspace" / "Mobot-layer4-analysis"
    if not output.is_relative_to(boundary.resolve()):
        raise ValueError("Output must remain in Mobot-layer4-analysis")
    cfg = load_config(ROOT / "config.yaml")
    cfg.workspace_dir = boundary.resolve()
    cfg.headless_timeout = 600
    result = _headless_export_c(
        str(Path(args.target).resolve()), cfg, len(args.functions), 60,
        output_dir=str(output), functions=args.functions,
        extra_entries=args.functions, analysis_timeout_seconds=args.analysis_seconds,
    )
    output.mkdir(parents=True, exist_ok=True)
    (output / "adapter_receipt.json").write_text(
        json.dumps(result, ensure_ascii=True, indent=2), encoding="utf-8")
    print(json.dumps({k: result.get(k) for k in (
        "ok", "error", "output_dir", "report", "index",
        "auto_analysis_completed", "java_home")}, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
