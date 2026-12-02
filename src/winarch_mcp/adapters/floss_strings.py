"""Advanced string extraction via FLARE FLOSS with fast pure-Python fallback."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, run_command, target_file

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

INDICATORS = {
    "urls": re.compile(r"https?://[^\s'\"<>]{4,}|wss?://[^\s'\"<>]{4,}", re.I),
    "ips": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b"),
    "registry": re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR)\\[^\s'\"<>]+", re.I),
    "paths": re.compile(r"[A-Za-z]:\\[^\s'\"<>]{3,}"),
    "crypto_or_auth": re.compile(r"(?:BEGIN (?:RSA |EC )?PRIVATE KEY|Bearer |api[_-]?key|license|serial|token|password|secret)", re.I),
    "pdb": re.compile(r"[^\s'\"<>]+\.pdb\b", re.I),
}


def _categorize_strings(strings: list[str]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {k: [] for k in INDICATORS}
    seen: dict[str, set[str]] = {k: set() for k in INDICATORS}
    for text in strings:
        for cat, pattern in INDICATORS.items():
            if len(found[cat]) >= 100:
                continue
            for match in pattern.findall(text):
                if match not in seen[cat]:
                    seen[cat].add(match)
                    found[cat].append(match)
    return {k: v for k, v in found.items() if v}


def _python_extract_strings(path: Path, min_length: int, limit: int, query: str) -> dict[str, Any]:
    data = path.read_bytes()
    needle = query.lower()
    ascii_hits: list[dict[str, Any]] = []
    utf16_hits: list[dict[str, Any]] = []
    all_values: list[str] = []

    for m in ASCII_RE.finditer(data):
        val = m.group(0).decode("ascii", "replace")
        if len(val) < min_length:
            continue
        if needle and needle not in val.lower():
            continue
        all_values.append(val)
        if len(ascii_hits) < limit:
            ascii_hits.append({"offset": hex(m.start()), "encoding": "ascii", "string": val})

    for m in UTF16LE_RE.finditer(data):
        val = m.group(0).decode("utf-16le", "replace")
        if len(val) < min_length:
            continue
        if needle and needle not in val.lower():
            continue
        all_values.append(val)
        if len(utf16_hits) < limit:
            utf16_hits.append({"offset": hex(m.start()), "encoding": "utf-16le", "string": val})

    combined = (ascii_hits + utf16_hits)[:limit]
    return {
        "static_count": len(all_values),
        "static": combined,
        "stack": [],
        "tight": [],
        "decoded": [],
        "indicators": _categorize_strings(all_values),
    }


def extract_strings(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    mode: str = "auto",
    min_length: int = 4,
    limit: int = 500,
    query: str = "",
) -> dict[str, Any]:
    """Extract static, stack, tight, and decoded strings via FLOSS (or pure-Python fallback)."""
    if mode not in {"auto", "floss", "fast"}:
        return failure("invalid_argument", "mode must be 'auto', 'floss', or 'fast'.")
    if not 3 <= min_length <= 64:
        return failure("invalid_argument", "min_length must be between 3 and 64.")
    if not 1 <= limit <= 5000:
        return failure("invalid_argument", "limit must be between 1 and 5000.")

    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    floss_bin = config.tool_path("floss")
    use_floss = mode == "floss" or (mode == "auto" and floss_bin.is_file())

    if mode == "floss" and not floss_bin.is_file():
        return failure(
            "tool_missing",
            "FLOSS binary not found. Install via scripts/install_all_engines.ps1 or use mode='fast'.",
            missing=str(floss_bin),
        )

    if use_floss:
        run_dir = workspace.new_run(path, "floss")
        out_json = run_dir / "floss.json"
        cmd = [
            str(floss_bin),
            "-n", str(min_length),
            "-j",
            "-o", str(out_json),
            str(path),
        ]
        proc = run_command(cmd, timeout=config.process_timeout, logs_dir=run_dir)
        if proc.get("ok") and out_json.is_file():
            try:
                raw = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
                strings_block = raw.get("strings", {})
                needle = query.lower()

                def _filter_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
                    out = []
                    for item in items:
                        text = str(item.get("string", ""))
                        if needle and needle not in text.lower():
                            continue
                        out.append(item)
                        if len(out) >= limit:
                            break
                    return out

                static_all = strings_block.get("static_strings", [])
                stack_all = strings_block.get("stack_strings", [])
                tight_all = strings_block.get("tight_strings", [])
                decoded_all = strings_block.get("decoded_strings", [])
                all_texts = [
                    str(s.get("string", ""))
                    for group in (decoded_all, tight_all, stack_all, static_all[:4000])
                    for s in group
                ]
                return {
                    "ok": True,
                    "available": True,
                    "engine": "floss",
                    "target": str(path),
                    "sha256": file_sha256(path),
                    "run_dir": str(run_dir),
                    "report_json": str(out_json),
                    "counts": {
                        "static": len(static_all),
                        "stack": len(stack_all),
                        "tight": len(tight_all),
                        "decoded": len(decoded_all),
                    },
                    "decoded": _filter_items(decoded_all),
                    "tight": _filter_items(tight_all),
                    "stack": _filter_items(stack_all),
                    "static": _filter_items(static_all),
                    "indicators": _categorize_strings(all_texts),
                }
            except (OSError, ValueError, KeyError) as exc:
                if mode == "floss":
                    return failure("parse_error", f"Failed to parse FLOSS output: {exc}", run_dir=str(run_dir))
        elif mode == "floss":
            return {**proc, "target": str(path), "run_dir": str(run_dir)}

    fallback = _python_extract_strings(path, min_length, limit, query)
    return {
        "ok": True,
        "available": True,
        "engine": "python_static_fallback",
        "floss_installed": floss_bin.is_file(),
        "target": str(path),
        "sha256": file_sha256(path),
        "counts": {
            "static": fallback["static_count"],
            "stack": 0,
            "tight": 0,
            "decoded": 0,
        },
        "decoded": [],
        "tight": [],
        "stack": [],
        "static": fallback["static"],
        "indicators": fallback["indicators"],
    }
