"""Unified SQLite Evidence Database with schema versioning, provenance, and paginated queries."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = 1

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS binaries (
    sha256 TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    name TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    detected_kind TEXT,
    format TEXT,
    architecture TEXT,
    bitness INTEGER,
    image_base TEXT,
    entry_point TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id TEXT PRIMARY KEY,
    binary_sha256 TEXT NOT NULL REFERENCES binaries(sha256) ON DELETE CASCADE,
    depth TEXT NOT NULL,
    status TEXT NOT NULL,
    ok INTEGER NOT NULL,
    analysis_completed INTEGER NOT NULL,
    required_engines INTEGER NOT NULL,
    engines_succeeded INTEGER NOT NULL,
    engines_failed INTEGER NOT NULL,
    run_dir TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS engine_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    phase_id TEXT NOT NULL,
    engine_id TEXT NOT NULL,
    required INTEGER NOT NULL,
    status TEXT NOT NULL,
    duration_seconds REAL NOT NULL,
    exit_code INTEGER,
    started_at TEXT NOT NULL,
    ended_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    source_engine TEXT NOT NULL,
    name TEXT NOT NULL,
    virtual_address TEXT,
    virtual_size INTEGER,
    raw_size INTEGER,
    entropy REAL,
    characteristics TEXT
);

CREATE TABLE IF NOT EXISTS imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    source_engine TEXT NOT NULL,
    dll TEXT NOT NULL,
    symbol_name TEXT,
    ordinal INTEGER,
    iat_address TEXT,
    delay_load INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS exports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    source_engine TEXT NOT NULL,
    symbol_name TEXT,
    ordinal INTEGER,
    rva TEXT
);

CREATE TABLE IF NOT EXISTS functions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    source_engine TEXT NOT NULL,
    address TEXT NOT NULL,
    rva TEXT,
    name TEXT NOT NULL,
    size INTEGER DEFAULT 0,
    evidence_level TEXT NOT NULL DEFAULT 'ORIGINAL'
);

CREATE TABLE IF NOT EXISTS classes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    source_engine TEXT NOT NULL,
    name TEXT NOT NULL,
    raw_name TEXT,
    type_descriptor_va TEXT,
    classification TEXT,
    vftable_count INTEGER DEFAULT 0,
    base_classes_json TEXT
);

CREATE TABLE IF NOT EXISTS vtables (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    class_name TEXT NOT NULL,
    vftable_va TEXT NOT NULL,
    method_count INTEGER DEFAULT 0,
    methods_json TEXT
);

CREATE TABLE IF NOT EXISTS resources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    source_engine TEXT NOT NULL,
    res_type TEXT NOT NULL,
    res_id TEXT NOT NULL,
    lang INTEGER,
    rva TEXT,
    size INTEGER,
    file_path TEXT
);

CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    absolute_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT,
    artifact_type TEXT NOT NULL,
    engine_producer TEXT NOT NULL,
    engine_version TEXT,
    validation_status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS discrepancies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    source_engine TEXT NOT NULL,
    evidence_level TEXT NOT NULL,
    subject TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    validation_status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_sha ON analysis_runs(binary_sha256);
CREATE INDEX IF NOT EXISTS idx_funcs_sha_run ON functions(binary_sha256, run_id);
CREATE INDEX IF NOT EXISTS idx_classes_sha_run ON classes(binary_sha256, run_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_sha_run ON artifacts(binary_sha256, run_id);
CREATE INDEX IF NOT EXISTS idx_discrepancies_sha_run ON discrepancies(binary_sha256, run_id);
CREATE INDEX IF NOT EXISTS idx_imports_sha_run ON imports(binary_sha256, run_id);
"""


class EvidenceDatabase:
    """Portable SQLite database storing normalized multi-engine analysis evidence."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            cur = conn.execute("SELECT MAX(version) FROM schema_migrations")
            current = cur.fetchone()[0]
            if current is None or current < SCHEMA_VERSION:
                conn.execute(
                    "INSERT OR REPLACE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (SCHEMA_VERSION, datetime.now(timezone.utc).isoformat()),
                )

    def ingest_pipeline_report(self, report: dict[str, Any], artifacts: list[dict[str, Any]]) -> None:
        """Atomically persist a completed pipeline run and all normalized findings."""
        now = datetime.now(timezone.utc).isoformat()
        sha = str(report["sha256"])
        run_id = str(report["run_id"])
        target = str(report["target"])
        verdict = report.get("verdict", {})
        phases = report.get("phases", {})
        pe = phases.get("pe_triage", {}).get("pe", {})
        lief_b = phases.get("lief", {}).get("binary", {})

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO binaries (sha256, path, name, size_bytes, detected_kind, format, architecture,
                                      bitness, image_base, entry_point, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    path=excluded.path, last_seen_at=excluded.last_seen_at,
                    detected_kind=COALESCE(excluded.detected_kind, binaries.detected_kind),
                    format=COALESCE(excluded.format, binaries.format)
                """,
                (
                    sha, target, Path(target).name, int(report.get("size", 0)),
                    report.get("detected_kind"),
                    lief_b.get("format") or ("PE" if pe else None),
                    pe.get("architecture") or lief_b.get("machine"),
                    pe.get("bitness") or lief_b.get("bitness"),
                    pe.get("image_base") or lief_b.get("image_base"),
                    pe.get("entry_point_rva") or lief_b.get("entry_point"),
                    now, now,
                ),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO analysis_runs
                (run_id, binary_sha256, depth, status, ok, analysis_completed, required_engines,
                 engines_succeeded, engines_failed, run_dir, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id, sha, str(report.get("depth", "standard")), str(verdict.get("status", "UNKNOWN")),
                    1 if verdict.get("ok") else 0,
                    1 if verdict.get("analysis_completed") else 0,
                    int(verdict.get("required_engines", 0)),
                    int(verdict.get("engines_succeeded", 0)),
                    int(verdict.get("engines_failed", 0)),
                    str(report.get("run_dir", "")),
                    now,
                ),
            )

            for t in report.get("telemetry", []):
                conn.execute(
                    """
                    INSERT INTO engine_executions
                    (run_id, binary_sha256, phase_id, engine_id, required, status,
                     duration_seconds, exit_code, started_at, ended_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id, sha, t["phase_id"], t["engine_id"], 1 if t["required"] else 0,
                        t["status"], float(t["duration_seconds"]), t.get("exit_code"),
                        t["started_at"], t["ended_at"],
                    ),
                )

            # Sections (pefile or LIEF)
            sec_source = "pefile" if pe else "lief"
            for sec in (pe.get("sections") or lief_b.get("sections") or []):
                conn.execute(
                    """
                    INSERT INTO sections (run_id, binary_sha256, source_engine, name, virtual_address,
                                          virtual_size, raw_size, entropy, characteristics)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id, sha, sec_source, sec.get("name", ""), sec.get("virtual_address"),
                        sec.get("virtual_size") or sec.get("size"), sec.get("raw_size"),
                        sec.get("entropy"), sec.get("characteristics"),
                    ),
                )

            # Imports & Exports
            for imp in (pe.get("imports") or [])[:1000]:
                conn.execute(
                    """
                    INSERT INTO imports (run_id, binary_sha256, source_engine, dll, symbol_name,
                                         ordinal, iat_address, delay_load)
                    VALUES (?, ?, 'pefile', ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id, sha, imp.get("dll", ""), imp.get("name"), imp.get("ordinal"),
                        imp.get("iat_address"), 1 if imp.get("delay_load") else 0,
                    ),
                )
            for exp in (pe.get("exports") or lief_b.get("exports") or [])[:1000]:
                conn.execute(
                    """
                    INSERT INTO exports (run_id, binary_sha256, source_engine, symbol_name, ordinal, rva)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (run_id, sha, sec_source, exp.get("name"), exp.get("ordinal"), exp.get("rva")),
                )

            # Functions from Ghidra (prefer full uncapped inventory) & Rizin (prefer full uncapped inventory)
            gh_phase = phases.get("ghidra_decompile", {})
            gh_funcs = gh_phase.get("functions") or []
            gh_inv_path = gh_phase.get("full_inventory_path")
            if gh_inv_path and Path(gh_inv_path).is_file():
                try:
                    gh_funcs = json.loads(Path(gh_inv_path).read_text(encoding="utf-8")).get("functions", gh_funcs)
                except (OSError, ValueError):
                    pass
            for fn in gh_funcs:
                conn.execute(
                    """
                    INSERT INTO functions (run_id, binary_sha256, source_engine, address, rva, name, size, evidence_level)
                    VALUES (?, ?, 'ghidra', ?, ?, ?, ?, 'DERIVED')
                    """,
                    (run_id, sha, str(fn.get("address", "")), fn.get("rva"), str(fn.get("name", "")), int(fn.get("size", 0) or 0)),
                )

            rz_phase = phases.get("rizin_functions", {})
            rz_funcs = rz_phase.get("data") or []
            rz_inv_path = rz_phase.get("full_inventory_path")
            if rz_inv_path and Path(rz_inv_path).is_file():
                try:
                    loaded_rz = json.loads(Path(rz_inv_path).read_text(encoding="utf-8"))
                    if isinstance(loaded_rz, list):
                        rz_funcs = loaded_rz
                except (OSError, ValueError):
                    pass
            for fn in rz_funcs:
                addr_hex = hex(int(fn["offset"])) if isinstance(fn.get("offset"), int) else str(fn.get("offset", ""))
                conn.execute(
                    """
                    INSERT INTO functions (run_id, binary_sha256, source_engine, address, rva, name, size, evidence_level)
                    VALUES (?, ?, 'rizin', ?, NULL, ?, ?, 'ORIGINAL')
                    """,
                    (run_id, sha, addr_hex, str(fn.get("name", "")), int(fn.get("size", 0) or 0)),
                )

            # C++ Classes & VTables
            for cls in (phases.get("cpp_classes", {}).get("classes") or [])[:2000]:
                conn.execute(
                    """
                    INSERT INTO classes (run_id, binary_sha256, source_engine, name, raw_name,
                                         type_descriptor_va, classification, vftable_count, base_classes_json)
                    VALUES (?, ?, 'cpp_rtti_analyzer', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id, sha, str(cls.get("name", "")), cls.get("raw_name"),
                        cls.get("type_descriptor_va"), cls.get("classification"),
                        len(cls.get("vftables", [])), json.dumps(cls.get("base_classes", [])),
                    ),
                )
                for vt in cls.get("vftables", []):
                    conn.execute(
                        """
                        INSERT INTO vtables (run_id, binary_sha256, class_name, vftable_va, method_count, methods_json)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            run_id, sha, str(cls.get("name", "")), str(vt.get("va", "")),
                            len(vt.get("methods", [])), json.dumps(vt.get("methods", [])),
                        ),
                    )

            # Resources
            for res in (phases.get("resources", {}).get("entries") or [])[:2000]:
                conn.execute(
                    """
                    INSERT INTO resources (run_id, binary_sha256, source_engine, res_type, res_id, lang, rva, size, file_path)
                    VALUES (?, ?, 'pe_resources', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id, sha, str(res.get("type", "")), str(res.get("id", "")),
                        res.get("lang"), res.get("rva"), res.get("size"), res.get("file"),
                    ),
                )

            # Artifacts
            for art in artifacts:
                conn.execute(
                    """
                    INSERT INTO artifacts (run_id, binary_sha256, relative_path, absolute_path, size_bytes,
                                           sha256, artifact_type, engine_producer, engine_version,
                                           validation_status, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id, sha, str(art.get("relative_path", "")), str(art.get("absolute_path", "")),
                        int(art.get("size_bytes", 0)), art.get("sha256"), str(art.get("artifact_type", "")),
                        str(art.get("engine_producer", "")), art.get("engine_version"),
                        str(art.get("validation_status", "UNKNOWN")), str(art.get("created_at", now)),
                    ),
                )

            # Discrepancies from Cross-Validation
            cv = report.get("cross_validation") or {}
            for d in cv.get("disagreements", []):
                conn.execute(
                    """
                    INSERT INTO discrepancies (run_id, binary_sha256, category, severity, detail_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id, sha, str(d.get("category", "unknown")), str(d.get("severity", "medium")),
                        json.dumps(d, ensure_ascii=False), now,
                    ),
                )

    def query(
        self,
        entity: str,
        *,
        binary_sha256: str | None = None,
        run_id: str | None = None,
        search: str = "",
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Paginated query across binaries, runs, functions, classes, vtables, imports, artifacts, discrepancies."""
        allowed = {
            "binaries": ("binaries", "name"),
            "runs": ("analysis_runs", "run_id"),
            "engines": ("engine_executions", "engine_id"),
            "sections": ("sections", "name"),
            "imports": ("imports", "symbol_name"),
            "exports": ("exports", "symbol_name"),
            "functions": ("functions", "name"),
            "classes": ("classes", "name"),
            "vtables": ("vtables", "class_name"),
            "resources": ("resources", "res_type"),
            "artifacts": ("artifacts", "relative_path"),
            "discrepancies": ("discrepancies", "category"),
        }
        if entity not in allowed:
            return {"ok": False, "error": {"code": "invalid_argument", "message": f"Unknown entity '{entity}'. Choose from: {', '.join(allowed)}."}}
        if offset < 0 or not 1 <= limit <= 1000:
            return {"ok": False, "error": {"code": "invalid_argument", "message": "offset >= 0 and limit 1..1000 required."}}

        table, search_col = allowed[entity]
        where: list[str] = []
        params: list[Any] = []
        sha_col = "sha256" if table == "binaries" else "binary_sha256"
        if binary_sha256:
            where.append(f"{sha_col} = ?")
            params.append(binary_sha256)
        if run_id and table != "binaries":
            where.append("run_id = ?")
            params.append(run_id)
        if search.strip():
            where.append(f"LOWER(COALESCE({search_col}, '')) LIKE ?")
            params.append(f"%{search.strip().lower()}%")

        clause = f" WHERE {' AND '.join(where)}" if where else ""
        with self._connect() as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM {table}{clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM {table}{clause} LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            items = [dict(r) for r in rows]

        return {
            "ok": True,
            "db_path": str(self.db_path),
            "schema_version": SCHEMA_VERSION,
            "entity": entity,
            "total": total,
            "offset": offset,
            "limit": limit,
            "truncated": (offset + len(items)) < total,
            "items": items,
        }

    def delete_run(self, run_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM analysis_runs WHERE run_id = ?", (run_id,))
            return cur.rowcount > 0
