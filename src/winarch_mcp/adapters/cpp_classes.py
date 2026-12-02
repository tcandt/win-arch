"""C++ Class & MSVC RTTI topology analyzer adapter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, target_file
from . import rtti_scanner


def analyze_cpp_classes(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    max_seeds: int = 100,
    max_classes: int = 200,
    query: str = "",
) -> dict[str, Any]:
    """Recover MSVC C++ RTTI class descriptors, hierarchy, vftables, and business seeds."""
    if not 1 <= max_seeds <= 1000:
        return failure("invalid_argument", "max_seeds must be between 1 and 1000.")
    if not 1 <= max_classes <= 2000:
        return failure("invalid_argument", "max_classes must be between 1 and 2000.")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    run_dir = workspace.new_run(path, "cpp_rtti")
    out_dir = run_dir / "rtti"
    try:
        summary = rtti_scanner.scan(path, out_dir, max_seeds=max_seeds)
    except Exception as exc:
        return failure("rtti_analysis_failed", str(exc), target=str(path), run_dir=str(run_dir))

    rtti_file = out_dir / "rtti_classes.json"
    seeds_file = out_dir / "business_seeds.json"
    rtti_data = json.loads(rtti_file.read_text(encoding="utf-8")) if rtti_file.is_file() else {}
    seeds_data = json.loads(seeds_file.read_text(encoding="utf-8")) if seeds_file.is_file() else {}

    classes = rtti_data.get("classes", [])
    needle = query.lower()
    if needle:
        classes = [
            c for c in classes
            if needle in str(c.get("name", "")).lower() or needle in str(c.get("raw_name", "")).lower()
        ]

    classification_counts: dict[str, int] = {}
    for item in rtti_data.get("classes", []):
        cat = str(item.get("classification", "unclassified"))
        classification_counts[cat] = classification_counts.get(cat, 0) + 1

    return {
        "ok": True,
        "available": True,
        "engine": "cpp_rtti_analyzer",
        "target": str(path),
        "sha256": file_sha256(path),
        "run_dir": str(run_dir),
        "output_dir": str(out_dir),
        "type_count": summary.get("type_count", 0),
        "vftable_count": summary.get("vftable_count", 0),
        "string_count": summary.get("string_count", 0),
        "xref_count": summary.get("xref_count", 0),
        "candidate_count": summary.get("candidate_count", 0),
        "classification_counts": classification_counts,
        "classes_truncated": len(classes) > max_classes,
        "classes": classes[:max_classes],
        "top_seeds": seeds_data.get("seeds", [])[: min(max_seeds, 50)],
        "artifacts": {
            "rtti_classes": str(rtti_file),
            "strings_catalog": str(out_dir / "strings_catalog.json"),
            "business_seeds": str(seeds_file),
        },
    }
