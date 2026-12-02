"""Signature-based binary identification powered by YARA-X (with optional YARA CLI)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import AppConfig
from ..workspace import file_sha256
from .common import failure, target_file

try:
    import yara_x
except ImportError:  # pragma: no cover
    yara_x = None  # type: ignore[assignment]


def _collect_rule_sources(config: AppConfig, rules_path: str | None, rule_text: str | None) -> tuple[list[tuple[str, str]], list[str]]:
    sources: list[tuple[str, str]] = []
    warnings: list[str] = []

    if rule_text and rule_text.strip():
        sources.append(("inline_rule", rule_text))

    if rules_path:
        path = Path(rules_path).expanduser().resolve()
        if path.is_file():
            sources.append((str(path), path.read_text(encoding="utf-8", errors="replace")))
        elif path.is_dir():
            for ext in ("*.yar", "*.yara"):
                for file in sorted(path.rglob(ext)):
                    sources.append((str(file), file.read_text(encoding="utf-8", errors="replace")))
        else:
            raise ValueError(f"YARA rules path not found: {path}")
    elif not sources:
        default_dir = config.root / "rules"
        if default_dir.is_dir():
            for ext in ("*.yar", "*.yara"):
                for file in sorted(default_dir.rglob(ext)):
                    sources.append((str(file), file.read_text(encoding="utf-8", errors="replace")))
        else:
            warnings.append(f"Default rules directory not found: {default_dir}")

    return sources, warnings


def yara_scan(
    target: str | Path,
    config: AppConfig,
    rules_path: str | None = None,
    rule_text: str | None = None,
    max_matches: int = 200,
    max_strings_per_match: int = 20,
) -> dict[str, Any]:
    """Scan a binary with built-in or custom YARA rules using YARA-X."""
    if yara_x is None:
        return failure(
            "dependency_missing",
            "yara-x is not installed. Run: pip install yara-x",
            missing="yara-x",
        )
    if not 1 <= max_matches <= 2000:
        return failure("invalid_argument", "max_matches must be between 1 and 2000.")
    try:
        path = target_file(target)
        sources, warnings = _collect_rule_sources(config, rules_path, rule_text)
    except (OSError, ValueError) as exc:
        return failure("invalid_argument", str(exc), target=str(target))

    if not sources:
        return failure(
            "no_rules",
            "No YARA rules found. Provide rule_text, rules_path, or populate the rules/ directory.",
            warnings=warnings,
        )

    compiler = yara_x.Compiler()
    compile_errors: list[dict[str, str]] = []
    loaded_files: list[str] = []
    for label, text in sources:
        try:
            compiler.add_source(text)
            loaded_files.append(label)
        except Exception as exc:
            compile_errors.append({"source": label, "error": str(exc)})

    if not loaded_files:
        return failure("rule_compile_error", "All YARA rules failed to compile.", errors=compile_errors)

    rules = compiler.build()
    scanner = yara_x.Scanner(rules)
    data = path.read_bytes()
    results = scanner.scan(data)

    matches: list[dict[str, Any]] = []
    for rule in results.matching_rules[:max_matches]:
        meta = dict(rule.metadata) if hasattr(rule, "metadata") else {}
        tags = list(rule.tags) if hasattr(rule, "tags") else []
        patterns: list[dict[str, Any]] = []
        for pattern in getattr(rule, "patterns", []):
            for match in pattern.matches[:max_strings_per_match]:
                snippet = data[match.offset : match.offset + min(match.length, 64)]
                patterns.append({
                    "identifier": pattern.identifier,
                    "offset": hex(match.offset),
                    "length": match.length,
                    "preview": snippet.decode("latin-1", "replace"),
                })
        matches.append({
            "rule": rule.identifier,
            "namespace": getattr(rule, "namespace", "default"),
            "tags": tags,
            "metadata": meta,
            "patterns": patterns[:max_strings_per_match],
        })

    return {
        "ok": True,
        "available": True,
        "engine": "yara-x",
        "target": str(path),
        "sha256": file_sha256(path),
        "rules_loaded": len(loaded_files),
        "rule_sources": loaded_files,
        "compile_errors": compile_errors,
        "warnings": warnings,
        "match_count": len(results.matching_rules),
        "matches_truncated": len(results.matching_rules) > len(matches),
        "matches": matches,
    }
