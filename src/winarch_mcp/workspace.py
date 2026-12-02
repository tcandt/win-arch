"""Content-identified workspaces with isolated outputs for concurrent calls."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import AppConfig


def safe_name(value: str) -> str:
    """Make a short Windows-safe name, including reserved device-name handling."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")[:80] or "target"
    if cleaned.split(".")[0].upper() in {
        "CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }:
        cleaned = f"target_{cleaned}"
    return cleaned


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class WorkspaceManager:
    """Keep each operation separate and retain a target manifest for reproducibility."""

    def __init__(self, config: AppConfig):
        self.root = config.workspace_dir.resolve()

    def target_dir(self, target: str | Path) -> Path:
        path = Path(target).expanduser().resolve(strict=True)
        digest = file_sha256(path)
        result = self.root / f"{safe_name(path.stem)}-{digest[:16]}"
        result.mkdir(parents=True, exist_ok=True)
        return result

    def new_run(self, target: str | Path, operation: str) -> Path:
        path = Path(target).expanduser().resolve(strict=True)
        parent = self.target_dir(path)
        result = Path(tempfile.mkdtemp(prefix=f"{safe_name(operation)}-", dir=parent))
        self.write_json(result / "manifest.json", {
            "target": str(path), "sha256": file_sha256(path), "operation": operation,
            "created_at": datetime.now(timezone.utc).isoformat(),
        })
        return result

    def output_path(self, target: str | Path, *parts: str) -> Path:
        parent = self.target_dir(target)
        destination = parent.joinpath(*parts).resolve()
        if not destination.is_relative_to(parent.resolve()):
            raise ValueError("Output path must stay inside the target workspace.")
        destination.parent.mkdir(parents=True, exist_ok=True)
        return destination

    @staticmethod
    def write_json(path: Path, data: Any) -> None:
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
