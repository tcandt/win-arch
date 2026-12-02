"""Autonomous multi-engine reverse engineering orchestrator V2 for AI agents."""

from __future__ import annotations

import json
import os
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .adapters.android import decompile_apk_jadx, unpack_apk_resources
from .adapters.callbacks import discover_validated_function_seeds
from .adapters.capa_analyzer import capa_analyze
from .adapters.common import failure, target_file
from .adapters.cpp_classes import analyze_cpp_classes
from .adapters.disasm import disassemble
from .adapters.dotnet import extract_dotnet_source
from .adapters.floss_strings import extract_strings
from .adapters.ghidra import _headless_export_c
from .adapters.lief_analyzer import inspect_binary_lief
from .adapters.resources import extract_resources
from .adapters.retdec import retdec_decompile
from .adapters.rizin import rizin_analyze
from .adapters.script_apps import PYINSTALLER_COOKIE, extract_script_app
from .adapters.triage import inspect_pe
from .adapters.yara_scanner import yara_scan
from .artifacts import validate_artifact, write_artifact_manifest
from .config import AppConfig
from .pipeline_models import PhaseExecution, classify_engine_result, compute_pipeline_verdict
from .workspace import WorkspaceManager, file_sha256


def _read_head_and_tail(path: Path, head_size: int = 64, tail_size: int = 4096) -> tuple[bytes, bytes]:
    """Bounded file read for magic/cookie detection without loading entire binaries into RAM."""
    size = path.stat().st_size
    with path.open("rb") as fh:
        head = fh.read(head_size)
        if size <= tail_size:
            fh.seek(0)
            tail = fh.read(size)
        else:
            fh.seek(max(0, size - tail_size), os.SEEK_SET)
            tail = fh.read(tail_size)
    return head, tail


def detect_target_kind(path: Path) -> str:
    """Classify target artifact using bounded header/tail reads and container signatures."""
    suffix = path.suffix.lower()
    if suffix == ".asar":
        return "electron_asar"
    head, tail = _read_head_and_tail(path)
    if head[:2] == b"MZ":
        if PYINSTALLER_COOKIE in tail:
            return "pyinstaller_pe"
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] in {
        b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
    }:
        return "macho"
    if head[:4] == b"dex\n":
        return "android_dex"
    if head[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(path) as zf:
                names = set(zf.namelist()[:500])
                if "AndroidManifest.xml" in names or "classes.dex" in names:
                    return "android_apk"
                if any(n.endswith(".class") for n in names):
                    return "java_jar"
        except zipfile.BadZipFile:
            pass
        return "zip_archive"
    return "unknown"


def _build_recommendations(kind: str, phases: dict[str, Any], verdict: dict[str, Any]) -> list[str]:
    recs: list[str] = []
    pe_info = phases.get("pe_triage", {}).get("pe", {})
    sections = pe_info.get("sections", [])
    high_entropy = [s["name"] for s in sections if s.get("entropy", 0) >= 7.2]
    yara_rules = [m.get("rule", "") for m in phases.get("yara", {}).get("matches", [])]

    if verdict.get("status") != "SUCCESS":
        recs.append(
            f"Pipeline status is {verdict.get('status')}: inspect telemetry/errors for failed or unavailable engines before trusting completeness."
        )
    if high_entropy:
        recs.append(
            f"High-entropy sections detected ({', '.join(high_entropy[:5])}): check packing/virtualization "
            "with wa_vmp_unpack, wa_vmp_devirt, or wa_memory_dump on a running instance."
        )
    if any("VMProtect" in r or "Themida" in r or "UPX" in r for r in yara_rules):
        recs.append(
            f"Packer/protector signature matched ({', '.join(yara_rules[:5])}): unpack or dump memory before static decompilation."
        )
    if pe_info.get("is_dotnet"):
        recs.append("Target is a .NET assembly: inspect C# output from wa_extract_dotnet_source or debug interactively with wa_launch_dnspy.")
    if kind in {"pe", "elf", "macho"} and not pe_info.get("is_dotnet"):
        if phases.get("cpp_classes", {}).get("type_count", 0) > 0:
            recs.append(
                f"Recovered {phases['cpp_classes']['type_count']} C++ RTTI classes: inspect vftables and pass top business_seeds to wa_ghidra_export_c."
            )
        if not phases.get("ghidra_decompile", {}).get("ok"):
            recs.append("Run depth='deep' (or wa_ghidra_export_c) to run Ghidra Headless primary decompilation and cross-validate against Rizin/Capstone.")
        recs.append("For obfuscated logic or branch solving, use wa_pcode_z3_simplify, wa_symbolic_analyze (angr), wa_triton_analyze (Triton), or wa_emulate_slice (Unicorn).")
    if kind in {"android_apk", "android_dex"}:
        recs.append("Inspect decompiled Java sources from wa_decompile_apk and manifest/native .so libraries from wa_unpack_apk_resources.")
    if kind == "pyinstaller_pe":
        recs.append("Inspect extracted PyInstaller archive and bytecode from wa_extract_script_app.")
    return recs or ["Review analysis_report.json and invoke specialized engine tools for deeper inspection."]


def _render_markdown_report(report: dict[str, Any]) -> str:
    verdict = report["verdict"]
    lines = [
        f"# Win-Arch 3.1 Autonomous Analysis Report: `{Path(report['target']).name}`",
        "",
        f"- **Run ID**: `{report['run_id']}`",
        f"- **Target**: `{report['target']}`",
        f"- **SHA-256**: `{report['sha256']}`",
        f"- **Detected Kind**: `{report['detected_kind']}`",
        f"- **Depth Profile**: `{report['depth']}`",
        f"- **Pipeline Status**: `{verdict['status']}` (`ok={verdict['ok']}`, `analysis_completed={verdict['analysis_completed']}`, `report_generated=True`)",
        f"- **Engine Counts**: required=`{verdict['required_engines']}`, attempted=`{verdict['engines_attempted']}`, succeeded=`{verdict['engines_succeeded']}`, failed=`{verdict['engines_failed']}`, skipped=`{verdict['engines_skipped']}`, unavailable=`{verdict['engines_unavailable']}`",
        "",
        "## Phase Telemetry",
        "",
        "| Phase | Engine | Required | Status | Duration (s) |",
        "| --- | --- | --- | --- | --- |",
    ]
    for item in report.get("telemetry", []):
        lines.append(
            f"| `{item['phase_id']}` | `{item['engine_id']}` | `{item['required']}` | `{item['status']}` | {item['duration_seconds']} |"
        )
    lines.append("")

    pe = report["phases"].get("pe_triage", {}).get("pe")
    if pe:
        lines.extend([
            "## PE & Structural Summary",
            f"- Architecture: `{pe.get('architecture')}` ({pe.get('bitness')}-bit), DLL: `{pe.get('is_dll')}`, .NET: `{pe.get('is_dotnet')}`",
            f"- Entry Point RVA: `{pe.get('entry_point_rva')}`, ImageBase: `{pe.get('image_base')}`",
            f"- Imports: `{pe.get('import_count')}` across `{len(pe.get('import_dlls', []))}` DLLs; Exports: `{pe.get('export_count')}`",
            "",
        ])

    ghidra = report["phases"].get("ghidra_decompile", {})
    if ghidra:
        lines.extend([
            "## Primary Decompiler — Ghidra Headless (LEVEL B Pseudocode)",
            f"- Status: `{ghidra.get('status', 'UNKNOWN')}`, Ghidra: `{ghidra.get('engine_version', 'unknown')}`, Java: `{ghidra.get('java_version', 'unknown')}`",
            f"- Auto-analysis completed: `{ghidra.get('auto_analysis_completed')}`, Output dir: `{ghidra.get('output_dir')}`",
            "",
        ])

    cv = report.get("cross_validation")
    if isinstance(cv, dict):
        lines.extend([
            "## Cross-Validation Summary",
            f"- Overall status: `{cv.get('status')}`, Disagreements: `{cv.get('disagreement_count', 0)}`",
            "",
        ])

    if verdict.get("errors"):
        lines.append("## Errors (Required Phases)")
        for err in verdict["errors"]:
            lines.append(f"- `{err.get('phase_id')}` ({err.get('engine_id')}): `{err.get('status')}` — {err.get('message') or err.get('errors')}")
        lines.append("")

    if verdict.get("warnings"):
        lines.append("## Warnings (Optional / Missing Engines)")
        for warn in verdict["warnings"]:
            lines.append(f"- {warn}")
        lines.append("")

    lines.append("## Recommended Next Steps for AI Agent")
    for idx, rec in enumerate(report.get("recommendations", []), start=1):
        lines.append(f"{idx}. {rec}")
    lines.append("")
    return "\n".join(lines)


def auto_analyze(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    depth: str = "standard",
    enable_decompile: bool = False,
    yara_rules_path: str | None = None,
    max_ghidra_functions: int = 0,
    ghidra_decompile_timeout: int = 10,
    max_concurrency: int = 4,
    enable_cross_validation: bool = True,
    enable_evidence_db: bool = True,
) -> dict[str, Any]:
    """Run Autonomous Multi-Engine Pipeline V2 with strict status contracts & Ghidra Headless.

    Profiles:
      - "fast": Triage (pefile/DIE + LIEF) + YARA-X + static strings + entry disassembly + PE resources.
      - "standard": fast + FLOSS + capa + Rizin functions + C++ RTTI + format unpack (.NET/APK/script).
      - "deep": standard + Ghidra Headless primary decompilation (REQUIRED for native binaries)
                + RetDec secondary decompiler (optional) + Cross-Validation + Evidence SQLite DB.
    """
    if depth not in {"fast", "standard", "deep"}:
        return failure("invalid_argument", "depth must be 'fast', 'standard', or 'deep'.", status="FAILED")
    if not 1 <= max_concurrency <= 8:
        return failure("invalid_argument", "max_concurrency must be between 1 and 8.", status="FAILED")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target), status="FAILED")

    target_sha = file_sha256(path)
    kind = detect_target_kind(path)
    run_dir = workspace.new_run(path, f"auto_analyze_{depth}")
    run_id = run_dir.name
    phases: dict[str, Any] = {}
    telemetry: list[PhaseExecution] = []
    all_artifacts: list[dict[str, Any]] = []

    def _execute_phase(
        phase_id: str,
        engine_id: str,
        required: bool,
        fn: Callable[[], dict[str, Any]],
    ) -> dict[str, Any]:
        started_at = datetime.now(timezone.utc).isoformat()
        t0 = time.perf_counter()
        try:
            res = fn()
        except Exception as exc:
            res = failure("engine_exception", str(exc), status="FAILED")
        duration = time.perf_counter() - t0
        ended_at = datetime.now(timezone.utc).isoformat()
        status = classify_engine_result(res)
        res["status"] = status
        res.setdefault("duration_seconds", round(duration, 4))
        errs = [res["error"]] if res.get("error") else []
        warns = list(res.get("warnings", [])) if isinstance(res.get("warnings"), list) else []
        arts = list(res.get("artifacts", [])) if isinstance(res.get("artifacts"), list) else []
        all_artifacts.extend(arts)
        pe_exec = PhaseExecution(
            phase_id=phase_id,
            engine_id=engine_id,
            required=required,
            started_at=started_at,
            ended_at=ended_at,
            duration_seconds=duration,
            status=status,
            exit_code=res.get("returncode"),
            timed_out=bool(res.get("timed_out", False)),
            input_sha256=target_sha,
            artifacts=arts,
            warnings=warns,
            errors=errs,
        )
        phases[phase_id] = res
        telemetry.append(pe_exec)
        return res

    def _record_unavailable(phase_id: str, engine_id: str, required: bool, reason: str, missing: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        res = {
            "ok": False,
            "available": False,
            "status": "UNAVAILABLE",
            "engine": engine_id,
            "error": {"code": "tool_missing", "message": reason},
            "missing": missing,
        }
        phases[phase_id] = res
        telemetry.append(PhaseExecution(
            phase_id=phase_id,
            engine_id=engine_id,
            required=required,
            started_at=now,
            ended_at=now,
            duration_seconds=0.0,
            status="UNAVAILABLE",
            input_sha256=target_sha,
            errors=[res["error"]],
        ))

    # --- Stage 1: Format Triage (must run first so .NET detection refines target kind) ---
    if kind in {"pe", "pyinstaller_pe"}:
        pe_res = _execute_phase("pe_triage", "pefile_die", True, lambda: inspect_pe(path, config, max_imports=300, max_exports=200))
        if pe_res.get("ok") and pe_res.get("pe", {}).get("is_dotnet"):
            kind = "dotnet_pe"

    # --- Stage 2: Parallel Independent Structural / Signature / String / Resource Triage ---
    stage2_tasks: list[tuple[str, str, bool, Callable[[], dict[str, Any]]]] = []
    if kind in {"pe", "dotnet_pe", "pyinstaller_pe", "elf", "macho"}:
        stage2_tasks.append(("lief", "lief", True, lambda: inspect_binary_lief(path, max_imports=300, max_exports=200)))
    stage2_tasks.append(("yara", "yara_x", True, lambda: yara_scan(path, config, rules_path=yara_rules_path)))
    string_mode = "fast" if depth == "fast" else "auto"
    stage2_tasks.append(("strings", "floss" if string_mode != "fast" else "static_strings", True,
                         lambda: extract_strings(path, config, workspace, mode=string_mode, limit=250)))
    if kind in {"pe", "dotnet_pe", "pyinstaller_pe"}:
        stage2_tasks.append(("resources", "pe_resources", False,
                             lambda: extract_resources(path, config, workspace, dump_files=(depth != "fast"))))
    if kind in {"pe", "elf", "macho"}:
        stage2_tasks.append(("entry_disasm", "capstone", True,
                             lambda: disassemble(target=path, size=128, max_instructions=40)))

    if max_concurrency > 1 and len(stage2_tasks) > 1:
        def _worker(spec: tuple[str, str, bool, Callable[[], dict[str, Any]]]) -> tuple[str, str, bool, str, str, float, dict[str, Any]]:
            pid, eid, req, fn = spec
            st = datetime.now(timezone.utc).isoformat()
            t0 = time.perf_counter()
            try:
                out = fn()
            except Exception as exc:
                out = failure("engine_exception", str(exc), status="FAILED")
            dur = time.perf_counter() - t0
            en = datetime.now(timezone.utc).isoformat()
            return pid, eid, req, st, en, dur, out

        with ThreadPoolExecutor(max_workers=min(max_concurrency, len(stage2_tasks))) as pool:
            for pid, eid, req, st, en, dur, res in pool.map(_worker, stage2_tasks):
                status = classify_engine_result(res)
                res["status"] = status
                res.setdefault("duration_seconds", round(dur, 4))
                arts = list(res.get("artifacts", [])) if isinstance(res.get("artifacts"), list) else []
                all_artifacts.extend(arts)
                phases[pid] = res
                telemetry.append(PhaseExecution(
                    phase_id=pid, engine_id=eid, required=req,
                    started_at=st, ended_at=en, duration_seconds=dur, status=status,
                    exit_code=res.get("returncode"), timed_out=bool(res.get("timed_out", False)),
                    input_sha256=target_sha, artifacts=arts,
                    warnings=list(res.get("warnings", [])) if isinstance(res.get("warnings"), list) else [],
                    errors=[res["error"]] if res.get("error") else [],
                ))
    else:
        for pid, eid, req, fn in stage2_tasks:
            _execute_phase(pid, eid, req, fn)

    # --- Stage 3: Standard Format-Specific Independent Engines ---
    if depth in {"standard", "deep"}:
        if kind in {"pe", "dotnet_pe", "elf"}:
            if config.tool_path("capa").is_file():
                _execute_phase("capa", "capa", False, lambda: capa_analyze(path, config, workspace))
            else:
                _record_unavailable("capa", "capa", False, "capa executable not installed", str(config.tool_path("capa")))

        if kind == "pe":
            _execute_phase(
                "cpp_classes", "cpp_rtti_analyzer", False,
                lambda: analyze_cpp_classes(path, config, workspace, max_seeds=50, max_classes=100),
            )
            _execute_phase(
                "callbacks", "callback_initializer_scanner", False,
                lambda: discover_validated_function_seeds(path),
            )

        if kind in {"pe", "elf", "macho"}:
            if config.tool_path("rizin").is_file():
                _execute_phase(
                    "rizin_functions", "rizin", False,
                    lambda: rizin_analyze(path, config, workspace, operation="functions", limit=0),
                )
                ep_va = phases.get("entry_disasm", {}).get("base_address")
                if ep_va:
                    _execute_phase(
                        "rizin_entry_disasm", "rizin", False,
                        lambda: rizin_analyze(path, config, workspace, operation="disasm_n", address=ep_va, limit=0),
                    )
            else:
                _record_unavailable("rizin_functions", "rizin", False, "rizin executable not installed", str(config.tool_path("rizin")))

        if kind == "dotnet_pe":
            if config.tool_path("ilspycmd").is_file():
                _execute_phase("dotnet_decompile", "ilspycmd", True, lambda: extract_dotnet_source(path, config, workspace))
            else:
                _record_unavailable("dotnet_decompile", "ilspycmd", True, "ilspycmd not installed", str(config.tool_path("ilspycmd")))

        if kind in {"electron_asar", "pyinstaller_pe"}:
            extract_kind = "asar" if kind == "electron_asar" else "pyinstaller"
            _execute_phase("script_extract", extract_kind, True, lambda: extract_script_app(path, config, workspace, kind=extract_kind))

        if kind in {"android_apk", "android_dex"}:
            if config.tool_path("jadx").is_file():
                _execute_phase("jadx_decompile", "jadx", True, lambda: decompile_apk_jadx(path, config, workspace))
            else:
                _record_unavailable("jadx_decompile", "jadx", True, "jadx not installed", str(config.tool_path("jadx")))
            if kind == "android_apk":
                if config.tool_path("apktool").is_file():
                    _execute_phase("apktool_unpack", "apktool", False, lambda: unpack_apk_resources(path, config, workspace))
                else:
                    _record_unavailable("apktool_unpack", "apktool", False, "apktool not installed", str(config.tool_path("apktool")))

    # --- Stage 4: Deep Native Decompilation — Ghidra Headless (Primary, REQUIRED) + RetDec (Secondary, Optional) ---
    if (depth == "deep" or enable_decompile) and kind in {"pe", "elf", "macho"}:
        ghidra_bin = config.tool_path("ghidra_headless")
        if ghidra_bin.is_file():
            ghidra_rel_out = str((run_dir / "decompiled" / "ghidra").relative_to(config.workspace_dir.resolve()))
            cb_phase = phases.get("callbacks", {})
            validated_extra: list[str] = []
            if cb_phase.get("ok"):
                seen_va: set[str] = set()
                for item in cb_phase.get("callbacks", []) + cb_phase.get("initializers", []):
                    va_s = item.get("va")
                    if va_s and va_s not in seen_va:
                        seen_va.add(va_s)
                        validated_extra.append(va_s)
                    if len(validated_extra) >= 200:
                        break
            _execute_phase(
                "ghidra_decompile", "ghidra", True,
                lambda: _headless_export_c(
                    str(path), config,
                    max_functions=max_ghidra_functions,
                    timeout_seconds=ghidra_decompile_timeout,
                    output_dir=ghidra_rel_out,
                    extra_entries=validated_extra or None,
                ),
            )
        else:
            _record_unavailable(
                "ghidra_decompile", "ghidra", True,
                "Ghidra Headless is required for deep native decompilation but is not installed.",
                str(ghidra_bin),
            )

        retdec_bin = config.tool_path("retdec")
        if retdec_bin.is_file():
            _execute_phase(
                "retdec_decompile", "retdec", False,
                lambda: retdec_decompile(path, config, workspace, max_preview_chars=8000),
            )
        else:
            _record_unavailable("retdec_decompile", "retdec", False, "RetDec not installed", str(retdec_bin))

    # --- Stage 5: Optional Cross-Validation Engine (hooked dynamically once cross_validation module exists) ---
    cross_validation_result: dict[str, Any] | None = None
    cross_validation_completed = False
    if enable_cross_validation and kind in {"pe", "dotnet_pe", "elf", "macho"}:
        try:
            from .cross_validation import run_cross_validation
            cross_validation_result = run_cross_validation(path, phases, run_dir / "cross_validation")
            cross_validation_completed = bool(cross_validation_result.get("ok"))
        except ImportError:
            cross_validation_result = None

    verdict = compute_pipeline_verdict(telemetry, cross_validation_completed=cross_validation_completed)
    recommendations = _build_recommendations(kind, phases, verdict)

    report: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": run_id,
        "ok": verdict["ok"],
        "available": True,
        "status": verdict["status"],
        "report_generated": True,
        "analysis_completed": verdict["analysis_completed"],
        "required_engines_completed": verdict["required_engines_completed"],
        "cross_validation_completed": cross_validation_completed,
        "framework": "WinArch-MCP Autonomous Multi-Engine Pipeline V2",
        "target": str(path),
        "sha256": target_sha,
        "size": path.stat().st_size,
        "detected_kind": kind,
        "depth": depth,
        "run_dir": str(run_dir),
        "engines_run": [t.phase_id for t in telemetry],
        "engine_status": {
            t.phase_id: {
                "engine": t.engine_id,
                "required": t.required,
                "status": t.status,
                "ok": t.status == "SUCCESS",
                "skipped": t.status in {"SKIPPED", "NOT_APPLICABLE"},
                "duration_seconds": round(t.duration_seconds, 4),
            }
            for t in telemetry
        },
        "verdict": verdict,
        "telemetry": [t.to_dict() for t in telemetry],
        "cross_validation": cross_validation_result,
        "recommendations": recommendations,
        "phases": phases,
    }

    report_json = run_dir / "analysis_report.json"
    report_md = run_dir / "analysis_report.md"
    report_json.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    report_md.write_text(_render_markdown_report(report), encoding="utf-8")

    # Validate report artifacts & write artifact manifest
    all_artifacts.append(validate_artifact(
        report_json, artifact_type="analysis_report_json", engine_producer="winarch_orchestrator",
        run_id=run_id, base_dir=run_dir, require_json=True,
    ))
    all_artifacts.append(validate_artifact(
        report_md, artifact_type="analysis_report_md", engine_producer="winarch_orchestrator",
        run_id=run_id, base_dir=run_dir, require_nonempty_text=True,
    ))
    manifest_path = write_artifact_manifest(
        run_dir / "evidence" / "artifact_manifest.json",
        all_artifacts, run_id=run_id, target_sha256=target_sha,
    )

    # --- Stage 6: Persist to Unified Evidence SQLite Database (when available) ---
    evidence_db_path: str | None = None
    if enable_evidence_db:
        try:
            from .evidence_db import EvidenceDatabase
            db = EvidenceDatabase(config.workspace_dir / "evidence.sqlite")
            db.ingest_pipeline_report(report, all_artifacts)
            evidence_db_path = str(db.db_path)
        except ImportError:
            evidence_db_path = None

    return {
        "schema_version": "1.0",
        "run_id": run_id,
        "status": verdict["status"],
        "ok": verdict["ok"],
        "available": True,
        "report_generated": True,
        "analysis_completed": verdict["analysis_completed"],
        "required_engines_completed": verdict["required_engines_completed"],
        "cross_validation_completed": cross_validation_completed,
        "required_engines": verdict["required_engines"],
        "engines_attempted": verdict["engines_attempted"],
        "engines_succeeded": verdict["engines_succeeded"],
        "engines_failed": verdict["engines_failed"],
        "engines_skipped": verdict["engines_skipped"],
        "engines_unavailable": verdict["engines_unavailable"],
        "errors": verdict["errors"],
        "warnings": verdict["warnings"],
        "target": str(path),
        "sha256": target_sha,
        "detected_kind": kind,
        "depth": depth,
        "run_dir": str(run_dir),
        "report_json": str(report_json),
        "report_markdown": str(report_md),
        "artifact_manifest": str(manifest_path),
        "evidence_db": evidence_db_path,
        "engines_run": [t.phase_id for t in telemetry],
        "engine_status": report["engine_status"],
        "recommendations": recommendations,
        "summary": {
            "pe": phases.get("pe_triage", {}).get("pe", {}).get("architecture") if "pe_triage" in phases else None,
            "lief_format": phases.get("lief", {}).get("binary", {}).get("format") if "lief" in phases else None,
            "yara_matches": [m["rule"] for m in phases.get("yara", {}).get("matches", [])],
            "capability_count": phases.get("capa", {}).get("capability_count", 0) if "capa" in phases else 0,
            "string_counts": phases.get("strings", {}).get("counts", {}),
            "string_indicators": list(phases.get("strings", {}).get("indicators", {}).keys()),
            "resource_count": phases.get("resources", {}).get("resource_count", 0) if "resources" in phases else 0,
            "cpp_rtti_classes": phases.get("cpp_classes", {}).get("type_count", 0) if "cpp_classes" in phases else 0,
            "rizin_functions": phases.get("rizin_functions", {}).get("total", 0) if "rizin_functions" in phases else 0,
            "ghidra_functions": len(phases.get("ghidra_decompile", {}).get("functions", [])) if "ghidra_decompile" in phases else 0,
            "ghidra_total_discovered": phases.get("ghidra_decompile", {}).get("total_discovered_functions", 0) if "ghidra_decompile" in phases else 0,
            "ghidra_coverage": phases.get("ghidra_decompile", {}).get("coverage", {}) if "ghidra_decompile" in phases else {},
            "cross_validation_status": cross_validation_result.get("status") if isinstance(cross_validation_result, dict) else None,
        },
    }
