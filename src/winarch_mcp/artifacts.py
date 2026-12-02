"""Global artifact validation, provenance tracking, and manifest generation."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .workspace import file_sha256


def validate_artifact(
    path: str | Path,
    *,
    artifact_type: str,
    engine_producer: str,
    engine_version: str = "unknown",
    run_id: str = "",
    base_dir: Path | None = None,
    min_bytes: int = 1,
    require_json: bool = False,
    require_nonempty_text: bool = False,
) -> dict[str, Any]:
    """Validate an output file on disk and return a structured provenance record."""
    target = Path(path)
    created_at = datetime.now(timezone.utc).isoformat()
    try:
        resolved = target.resolve()
    except OSError as exc:
        return {
            "relative_path": str(target),
            "absolute_path": str(target),
            "size_bytes": 0,
            "sha256": None,
            "artifact_type": artifact_type,
            "engine_producer": engine_producer,
            "engine_version": engine_version,
            "run_id": run_id,
            "created_at": created_at,
            "validation_status": "INVALID_PATH",
            "valid": False,
            "error": str(exc),
        }

    rel_path = str(resolved)
    if base_dir is not None:
        try:
            rel_path = str(resolved.relative_to(base_dir.resolve())).replace("\\", "/")
        except ValueError:
            return {
                "relative_path": str(resolved),
                "absolute_path": str(resolved),
                "size_bytes": 0,
                "sha256": None,
                "artifact_type": artifact_type,
                "engine_producer": engine_producer,
                "engine_version": engine_version,
                "run_id": run_id,
                "created_at": created_at,
                "validation_status": "INVALID_PATH",
                "valid": False,
                "error": f"Artifact path escapes run directory: {resolved}",
            }

    if not resolved.is_file():
        return {
            "relative_path": rel_path,
            "absolute_path": str(resolved),
            "size_bytes": 0,
            "sha256": None,
            "artifact_type": artifact_type,
            "engine_producer": engine_producer,
            "engine_version": engine_version,
            "run_id": run_id,
            "created_at": created_at,
            "validation_status": "MISSING",
            "valid": False,
            "error": f"Expected artifact file does not exist: {resolved}",
        }

    size_bytes = resolved.stat().st_size
    if size_bytes < min_bytes:
        return {
            "relative_path": rel_path,
            "absolute_path": str(resolved),
            "size_bytes": size_bytes,
            "sha256": file_sha256(resolved),
            "artifact_type": artifact_type,
            "engine_producer": engine_producer,
            "engine_version": engine_version,
            "run_id": run_id,
            "created_at": created_at,
            "validation_status": "EMPTY",
            "valid": False,
            "error": f"Artifact size {size_bytes} is below required minimum {min_bytes} bytes.",
        }

    digest = file_sha256(resolved)
    if require_json:
        try:
            json.loads(resolved.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            return {
                "relative_path": rel_path,
                "absolute_path": str(resolved),
                "size_bytes": size_bytes,
                "sha256": digest,
                "artifact_type": artifact_type,
                "engine_producer": engine_producer,
                "engine_version": engine_version,
                "run_id": run_id,
                "created_at": created_at,
                "validation_status": "MALFORMED",
                "valid": False,
                "error": f"Artifact is not valid JSON: {exc}",
            }

    if require_nonempty_text:
        try:
            content = resolved.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return {
                "relative_path": rel_path,
                "absolute_path": str(resolved),
                "size_bytes": size_bytes,
                "sha256": digest,
                "artifact_type": artifact_type,
                "engine_producer": engine_producer,
                "engine_version": engine_version,
                "run_id": run_id,
                "created_at": created_at,
                "validation_status": "MALFORMED",
                "valid": False,
                "error": f"Artifact is not readable UTF-8 text: {exc}",
            }
        if not content.strip():
            return {
                "relative_path": rel_path,
                "absolute_path": str(resolved),
                "size_bytes": size_bytes,
                "sha256": digest,
                "artifact_type": artifact_type,
                "engine_producer": engine_producer,
                "engine_version": engine_version,
                "run_id": run_id,
                "created_at": created_at,
                "validation_status": "EMPTY",
                "valid": False,
                "error": "Artifact contains only whitespace.",
            }

    return {
        "relative_path": rel_path,
        "absolute_path": str(resolved),
        "size_bytes": size_bytes,
        "sha256": digest,
        "artifact_type": artifact_type,
        "engine_producer": engine_producer,
        "engine_version": engine_version,
        "run_id": run_id,
        "created_at": created_at,
        "validation_status": "VALID",
        "valid": True,
    }


def write_artifact_manifest(path: Path, artifacts: list[dict[str, Any]], *, run_id: str, target_sha256: str) -> Path:
    """Write a deterministic artifact_manifest.json with validation summary."""
    payload = {
        "schema_version": "1.0",
        "run_id": run_id,
        "target_sha256": target_sha256,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_artifacts": len(artifacts),
        "valid_artifacts": sum(1 for a in artifacts if a.get("valid")),
        "invalid_artifacts": sum(1 for a in artifacts if not a.get("valid")),
        "artifacts": artifacts,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
