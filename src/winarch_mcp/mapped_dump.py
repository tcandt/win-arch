"""Bounded raw-memory capture and offline, analysis-only PE reconstruction."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

MAX_IMAGE = 128 * 1024 * 1024


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class SnapshotWriter:
    """Retain partial files; publish a dump only after matching chunk metadata."""

    def __init__(self, directory: Path):
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / "360Auto_ram_dump.bin"
        self.partial = self.path.with_suffix(".bin.partial")
        self.chunks: dict[int, int] = {}
        self.written = 0
        self.stream = None

    def chunk(self, offset: int, size: int, binary: bytes):
        if (type(offset) is not int or type(size) is not int or offset < 0 or offset % 4096
                or not 0 < size <= 4096 or offset + size > MAX_IMAGE or len(binary) != size):
            raise ValueError("Invalid memory chunk offset/size.")
        if offset in self.chunks:
            raise ValueError("Duplicate memory chunk.")
        if self.stream is None:
            self.stream = self.partial.open("x+b")
        self.stream.seek(offset)
        self.stream.write(binary)
        self.chunks[offset] = size
        self.written += size

    def finish(self, metadata: dict) -> dict:
        image_size = metadata.get("image_size")
        if (type(image_size) is not int or not 0 < image_size <= MAX_IMAGE
                or metadata.get("kind") != "raw_mapped_memory"):
            raise ValueError("Invalid mapped-image metadata.")
        pages = metadata.get("pages", [])
        if len(pages) != (image_size + 4095) // 4096:
            raise ValueError("Page inventory does not cover the mapped image.")
        expected = {}
        for index, page in enumerate(pages):
            offset, size = index * 4096, min(4096, image_size - index * 4096)
            if page.get("offset") != offset or page.get("size") != size:
                raise ValueError("Invalid page inventory.")
            if page.get("status") == "captured":
                expected[offset] = size
            elif page.get("status") != "unreadable":
                raise ValueError("Unknown page coverage status.")
        if (not expected or expected != self.chunks or self.written != metadata.get("captured_bytes")
                or self.stream is None):
            raise ValueError("Delivered chunks differ from the declared snapshot.")
        self.stream.truncate(image_size)
        self.stream.flush()
        self.close()
        os.replace(self.partial, self.path)
        result = {**metadata, "ok": True, "path": str(self.path), "sha256": digest(self.path),
                  "complete_image": len(expected) == len(pages),
                  "iat_repaired": False, "unpack_complete": "unknown",
                  "snapshot_atomic": False}
        self.path.with_suffix(".json").write_text(json.dumps(result, indent=2), encoding="utf8")
        return result

    def close(self):
        if self.stream is not None and not self.stream.closed:
            self.stream.close()


def reconstruct_mapped_pe(raw_path: Path, metadata_path: Path, output: Path) -> dict:
    """Preserve memory RVAs as file offsets; do not invent IAT names or an OEP."""
    from .pe_reconstruction import reconstruct
    return reconstruct(raw_path, metadata_path, output)
