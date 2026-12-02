"""Autonomous multi-engine reverse engineering orchestrator for AI agents."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

from .adapters.android import decompile_apk_jadx, unpack_apk_resources
from .adapters.capa_analyzer import capa_analyze
from .adapters.common import failure, target_file
from .adapters.cpp_classes import analyze_cpp_classes
from .adapters.disasm import disassemble
from .adapters.dotnet import extract_dotnet_source
from .adapters.floss_strings import extract_strings
from .adapters.ghidra import ghidra_export_c
from .adapters.lief_analyzer import inspect_binary_lief
from .adapters.resources import extract_resources
from .adapters.retdec import retdec_decompile
from .adapters.rizin import rizin_analyze
from .adapters.script_apps import PYINSTALLER_COOKIE, extract_script_app
from .adapters.triage import inspect_pe
from .adapters.yara_scanner import yara_scan
from .config import AppConfig
from .workspace import WorkspaceManager, file_sha256


def detect_target_kind(path: Path) -> str:
    """Classify target artifact from magic bytes and container structure."""
    suffix = path.suffix.lower()
    if suffix == ".asar":
        return "electron_asar"
    head = path.read_bytes()[:64]
    if head[:2] == b"MZ":
        tail = path.read_bytes()[-4096:]
        if PYINSTALLER_COOKIE in tail:
            return "pyinstaller_pe"
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}:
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


def _build_recommendations(kind: str, phases: dict[str, Any]) -> list[str]:
    recs: list[str] = []
    pe_info = phases.get("pe_triage", {}).get("pe", {})
    sections = pe_info.get("sections", [])
    high_entropy = [s["name"] for s in sections if s.get("entropy", 0) >= 7.2]
    yara_rules = [m.get("rule", "") for m in phases.get("yara", {}).get("matches", [])]

    if high_entropy:
        recs.append(
            f"High-entropy sections detected ({', '.join(high_entropy[:5])}): check packing/virtualization "
            "with wa_vmp_unpack, wa_vmp_devirt, or wa_memory_dump on a running instance."
        )
    if any("VMProtect" in r or "Themida" in r or "UPX" in r for r in yara_rules):
        recs.append(
            f"Packer/protector signature matched ({', '.join(yara_rules[:5])}): run unpacking or runtime memory dump before static decompilation."
        )
    if pe_info.get("is_dotnet"):
        recs.append("Target is a .NET assembly: inspect C# output from wa_extract_dotnet_source or debug interactively with wa_launch_dnspy.")
    if kind in {"pe", "elf", "macho"} and not pe_info.get("is_dotnet"):
        if phases.get("cpp_classes", {}).get("type_count", 0) > 0:
            recs.append(
                f"Recovered {phases['cpp_classes']['type_count']} C++ RTTI classes: pass top business_seeds to wa_ghidra_export_c for targeted decompilation."
            )
        if "ghidra_export" not in phases:
            recs.append("Run wa_ghidra_query / wa_ghidra_export_c and cross-check critical routines with wa_retdec_decompile or wa_rizin_analyze.")
        recs.append("For obfuscated logic or key/license checks, use wa_pcode_z3_simplify, wa_symbolic_analyze (angr), wa_triton_analyze (Triton), or wa_emulate_slice (Unicorn).")
    if kind in {"android_apk", "android_dex"}:
        recs.append("Inspect decompiled Java sources from wa_decompile_apk and manifest/native .so libraries from wa_unpack_apk_resources.")
    if kind == "pyinstaller_pe":
        recs.append("Inspect extracted PyInstaller archive and bytecode from wa_extract_script_app.")
    if not recs:
        recs.append("Review analysis_report.json and invoke specialized engine tools for deeper inspection.")
    return recs


def _render_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        f"# Win-Arch Autonomous Analysis Report: `{Path(report['target']).name}`",
        "",
        f"- **Target**: `{report['target']}`",
        f"- **SHA-256**: `{report['sha256']}`",
        f"- **Detected Kind**: `{report['detected_kind']}`",
        f"- **Depth**: `{report['depth']}`",
        f"- **Engines Executed**: {', '.join(report['engines_run'])}",
        "",
    ]

    pe = report["phases"].get("pe_triage", {}).get("pe")
    if pe:
        lines.extend([
            "## PE & Structural Summary",
            f"- Architecture: `{pe.get('architecture')}` ({pe.get('bitness')}-bit), DLL: `{pe.get('is_dll')}`, .NET: `{pe.get('is_dotnet')}`",
            f"- Entry Point RVA: `{pe.get('entry_point_rva')}`, ImageBase: `{pe.get('image_base')}`",
            f"- Imports: `{pe.get('import_count')}` across `{len(pe.get('import_dlls', []))}` DLLs; Exports: `{pe.get('export_count')}`",
            "",
        ])

    lief_bin = report["phases"].get("lief", {}).get("binary")
    if lief_bin:
        lines.extend([
            "## LIEF Security Mitigations & Metadata",
            f"- Format: `{lief_bin.get('format')}`, Machine: `{lief_bin.get('machine')}`",
            f"- Mitigations: `{json.dumps(lief_bin.get('mitigations', {}))}`",
            "",
        ])

    yara = report["phases"].get("yara", {})
    if yara.get("ok"):
        matched = [m["rule"] for m in yara.get("matches", [])]
        lines.extend([
            "## YARA Signatures",
            f"- Matches ({yara.get('match_count', 0)}): {', '.join(matched) if matched else 'None'}",
            "",
        ])

    capa = report["phases"].get("capa", {})
    if capa.get("ok"):
        caps = [c["name"] for c in capa.get("capabilities", [])[:25]]
        lines.extend([
            "## capa Behavioral Capabilities",
            f"- Capabilities detected: `{capa.get('capability_count', 0)}`",
            f"- Highlights: {', '.join(caps) if caps else 'None'}",
            "",
        ])

    strings = report["phases"].get("strings", {})
    if strings.get("ok"):
        lines.extend([
            "## String Analysis (FLOSS / Static)",
            f"- Engine: `{strings.get('engine')}` — counts: `{json.dumps(strings.get('counts', {}))}`",
            f"- Indicators found: `{list(strings.get('indicators', {}).keys())}`",
            "",
        ])

    cpp = report["phases"].get("cpp_classes", {})
    if cpp.get("ok"):
        lines.extend([
            "## C++ RTTI Class Topology",
            f"- Classes: `{cpp.get('type_count', 0)}`, Vftables: `{cpp.get('vftable_count', 0)}`, Seeds: `{cpp.get('candidate_count', 0)}`",
            f"- Classification breakdown: `{json.dumps(cpp.get('classification_counts', {}))}`",
            "",
        ])

    rizin = report["phases"].get("rizin_functions", {})
    if rizin.get("ok"):
        lines.extend([
            "## Rizin Independent Analysis",
            f"- Functions discovered: `{rizin.get('total', 0)}`",
            "",
        ])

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
) -> dict[str, Any]:
    """Run an autonomous multi-engine reverse engineering pipeline and synthesize a unified report.

    depth:
      - "fast": Triage (pefile/DIE + LIEF) + YARA + fast strings + PE resources + entry disassembly.
      - "standard": fast + FLOSS + capa + Rizin functions + C++ RTTI + format unpack (.NET/APK/script).
      - "deep": standard + Ghidra C export + RetDec cross-check decompilation (when enable_decompile or deep).
    """
    if depth not in {"fast", "standard", "deep"}:
        return failure("invalid_argument", "depth must be 'fast', 'standard', or 'deep'.")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    kind = detect_target_kind(path)
    run_dir = workspace.new_run(path, f"auto_analyze_{depth}")
    phases: dict[str, Any] = {}
    engines_run: list[str] = []

    def _run_phase(name: str, fn: Any) -> dict[str, Any]:
        engines_run.append(name)
        try:
            res = fn()
        except Exception as exc:
            res = failure("engine_exception", str(exc))
        phases[name] = res
        return res

    # Phase 1: Universal Structural & Signature Triage
    if kind in {"pe", "pyinstaller_pe"}:
        pe_res = _run_phase("pe_triage", lambda: inspect_pe(path, config, max_imports=300, max_exports=200))
        if pe_res.get("ok") and pe_res.get("pe", {}).get("is_dotnet"):
            kind = "dotnet_pe"
    if kind in {"pe", "dotnet_pe", "pyinstaller_pe", "elf", "macho"}:
        _run_phase("lief", lambda: inspect_binary_lief(path, max_imports=300, max_exports=200))

    _run_phase("yara", lambda: yara_scan(path, config, rules_path=yara_rules_path))

    # Phase 2: Strings, Capabilities, Resources
    string_mode = "fast" if depth == "fast" else "auto"
    _run_phase("strings", lambda: extract_strings(path, config, workspace, mode=string_mode, limit=250))

    if kind in {"pe", "dotnet_pe", "pyinstaller_pe"}:
        _run_phase("resources", lambda: extract_resources(path, config, workspace, dump_files=(depth != "fast")))

    if depth in {"standard", "deep"} and kind in {"pe", "dotnet_pe", "elf"}:
        if config.tool_path("capa").is_file():
            _run_phase("capa", lambda: capa_analyze(path, config, workspace))
        else:
            phases["capa"] = {"ok": False, "skipped": True, "reason": "capa not installed"}

    # Phase 3: Format-Specific Independent Engines
    if kind in {"pe", "elf", "macho"}:
        _run_phase("entry_disasm", lambda: disassemble(target=path, size=128, max_instructions=40))

    if depth in {"standard", "deep"} and kind == "pe":
        pe_bits = phases.get("pe_triage", {}).get("pe", {}).get("bitness")
        if pe_bits == 32:
            _run_phase("cpp_classes", lambda: analyze_cpp_classes(path, config, workspace, max_seeds=50, max_classes=100))

    if depth in {"standard", "deep"} and kind in {"pe", "elf", "macho"}:
        if config.tool_path("rizin").is_file():
            _run_phase("rizin_functions", lambda: rizin_analyze(path, config, workspace, operation="functions", limit=150))
        else:
            phases["rizin_functions"] = {"ok": False, "skipped": True, "reason": "rizin not installed"}

    if depth in {"standard", "deep"} and kind == "dotnet_pe":
        if config.tool_path("ilspycmd").is_file():
            _run_phase("dotnet_decompile", lambda: extract_dotnet_source(path, config, workspace))
        else:
            phases["dotnet_decompile"] = {"ok": False, "skipped": True, "reason": "ilspycmd not installed"}

    if depth in {"standard", "deep"} and kind in {"electron_asar", "pyinstaller_pe"}:
        extract_kind = "asar" if kind == "electron_asar" else "pyinstaller"
        _run_phase("script_extract", lambda: extract_script_app(path, config, workspace, kind=extract_kind))

    if depth in {"standard", "deep"} and kind in {"android_apk", "android_dex"}:
        if config.tool_path("jadx").is_file():
            _run_phase("jadx_decompile", lambda: decompile_apk_jadx(path, config, workspace))
        if kind == "android_apk" and config.tool_path("apktool").is_file():
            _run_phase("apktool_unpack", lambda: unpack_apk_resources(path, config, workspace))

    # Phase 4: Deep Cross-Check Decompilation (Ghidra + RetDec)
    if (depth == "deep" or enable_decompile) and kind in {"pe", "elf", "macho"}:
        if config.tool_path("retdec").is_file():
            _run_phase("retdec_decompile", lambda: retdec_decompile(path, config, workspace, max_preview_chars=8000))
        else:
            phases["retdec_decompile"] = {"ok": False, "skipped": True, "reason": "retdec not installed"}

    recommendations = _build_recommendations(kind, phases)
    report: dict[str, Any] = {
        "ok": True,
        "available": True,
        "framework": "WinArch-MCP Autonomous Multi-Engine Pipeline",
        "target": str(path),
        "sha256": file_sha256(path),
        "size": path.stat().st_size,
        "detected_kind": kind,
        "depth": depth,
        "run_dir": str(run_dir),
        "engines_run": engines_run,
        "engine_status": {
            name: {"ok": bool(val.get("ok")), "skipped": bool(val.get("skipped", False))}
            for name, val in phases.items()
        },
        "recommendations": recommendations,
        "phases": phases,
    }

    report_json = run_dir / "analysis_report.json"
    report_md = run_dir / "analysis_report.md"
    report_json.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    report_md.write_text(_render_markdown_report(report), encoding="utf-8")

    return {
        "ok": True,
        "available": True,
        "target": str(path),
        "sha256": report["sha256"],
        "detected_kind": kind,
        "depth": depth,
        "run_dir": str(run_dir),
        "report_json": str(report_json),
        "report_markdown": str(report_md),
        "engines_run": engines_run,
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
        },
    }
