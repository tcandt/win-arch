"""Capability and ATT&CK/MBC behavior identification via FLARE capa."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, missing_tool, run_command, target_file


def capa_analyze(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    rules_path: str | None = None,
    max_rules: int = 200,
) -> dict[str, Any]:
    """Identify binary capabilities, MITRE ATT&CK techniques, and MBC behaviors via capa."""
    if not 1 <= max_rules <= 2000:
        return failure("invalid_argument", "max_rules must be between 1 and 2000.")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    capa_bin = config.tool_path("capa")
    if not capa_bin.is_file():
        return missing_tool(capa_bin)

    run_dir = workspace.new_run(path, "capa")
    cmd = [str(capa_bin), "-j"]
    if rules_path:
        cmd.extend(["-r", str(Path(rules_path).expanduser().resolve())])
    cmd.append(str(path))

    proc = run_command(cmd, timeout=config.process_timeout, logs_dir=run_dir)
    stdout_file = run_dir / "stdout.log"
    stderr_file = run_dir / "stderr.log"
    if not proc.get("ok"):
        rc = proc.get("returncode")
        stderr_txt = stderr_file.read_text(encoding="utf-8", errors="replace") if stderr_file.is_file() else ""
        if rc in {11, 12, 13, 14, 18} or "does not appear to target a supported" in stderr_txt or "Unsupported" in stderr_txt:
            return {
                **proc,
                "ok": False,
                "available": True,
                "status": "UNSUPPORTED",
                "engine": "capa",
                "error": {
                    "code": "unsupported_format",
                    "message": f"capa does not support this target format/OS (exit {rc}).",
                },
                "target": str(path),
                "run_dir": str(run_dir),
            }
        return {**proc, "target": str(path), "run_dir": str(run_dir)}

    try:
        raw = json.loads(stdout_file.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError) as exc:
        return failure("parse_error", f"Failed to parse capa JSON output: {exc}", run_dir=str(run_dir))

    report_path = run_dir / "capa.json"
    report_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")

    rules_dict = raw.get("rules", {})
    capabilities: list[dict[str, Any]] = []
    attack_set: dict[str, dict[str, Any]] = {}
    mbc_set: dict[str, dict[str, Any]] = {}

    for rule_name, rule_data in rules_dict.items():
        meta = rule_data.get("meta", {})
        if meta.get("lib") or meta.get("is_subscope_rule"):
            continue
        namespace = meta.get("namespace", "")
        attacks = meta.get("attack", [])
        mbcs = meta.get("mbc", [])
        for a in attacks:
            key = f"{a.get('id', '')}:{a.get('tactic', '')}:{a.get('technique', '')}"
            attack_set[key] = a
        for m in mbcs:
            key = f"{m.get('id', '')}:{m.get('objective', '')}:{m.get('behavior', '')}"
            mbc_set[key] = m
        if len(capabilities) < max_rules:
            capabilities.append({
                "name": rule_name,
                "namespace": namespace,
                "scopes": meta.get("scopes", {}),
                "attack": attacks,
                "mbc": mbcs,
                "match_count": len(rule_data.get("matches", [])),
            })

    capabilities.sort(key=lambda item: (item["namespace"], item["name"]))
    return {
        "ok": True,
        "available": True,
        "engine": "capa",
        "target": str(path),
        "sha256": file_sha256(path),
        "run_dir": str(run_dir),
        "report_json": str(report_path),
        "meta": raw.get("meta", {}).get("analysis", {}),
        "capability_count": len(capabilities),
        "capabilities": capabilities,
        "attack": sorted(attack_set.values(), key=lambda x: str(x.get("id", ""))),
        "mbc": sorted(mbc_set.values(), key=lambda x: str(x.get("id", ""))),
    }
