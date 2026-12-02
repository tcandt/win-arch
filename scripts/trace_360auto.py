"""Collect a bounded multi-function Ghidra architecture dossier in one analysis pass."""

import argparse
import json
from pathlib import Path
import tempfile

from winarch_mcp.adapters.common import run_command
from winarch_mcp.adapters.ghidra import java_environment
from winarch_mcp.config import load_config

from inspect_360auto import REPORT, ROOT, analysis_input


def main(module, seeds=""):
    if module not in {"360Auto.exe", "360AutoExt.dll"}:
        raise ValueError("Protected 360Auto.dll is excluded.")
    config = load_config()
    target = analysis_input(module)
    output = Path(tempfile.mkdtemp(prefix=f"trace-{module}-", dir=REPORT))
    projects = output / "projects"
    projects.mkdir()
    report = output / "architecture.json"
    launcher = config.tool_path("ghidra_headless")
    command = [str(launcher), str(projects), "WinArchTrace", "-import", str(target), "-deleteProject",
               "-analysisTimeoutPerFile", "240", "-scriptPath", str(ROOT / "scripts"),
               "-postScript", "WinArch360Trace.java", str(report)]
    if seeds:
        command.append(seeds)
    result = run_command(command, timeout=600, cwd=output, logs_dir=output,
                         env=java_environment(config, launcher))
    result.update(target=str(target), report=str(report), report_exists=report.is_file())
    (output / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"ok": result.get("ok"), "report_exists": report.is_file(),
                      "report": str(report), "error": result.get("error")}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("module", choices=["360Auto.exe", "360AutoExt.dll"])
    parser.add_argument("--seeds", default="")
    args = parser.parse_args()
    main(args.module, args.seeds)
