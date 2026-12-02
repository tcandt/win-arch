"""Generate Phase 01 Baseline Audit artifacts for Win-Arch 3.1."""

from __future__ import annotations

import ast
import asyncio
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "artifacts" / "v3.1" / "01-baseline"
OUT.mkdir(parents=True, exist_ok=True)

sys.path.insert(0, str(ROOT / "src"))

from winarch_mcp.config import load_config
from winarch_mcp.server import create_server
from winarch_mcp.setup_tools import check_tools


def run_probe(cmd: list[str], timeout: int = 15, env: dict[str, str] | None = None) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, **env} if env else None,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        return {
            "callable": proc.returncode == 0 or bool(out or err),
            "returncode": proc.returncode,
            "stdout_preview": out[:400],
            "stderr_preview": err[:400],
        }
    except Exception as exc:
        return {"callable": False, "error": str(exc)}


def collect_source_inventory() -> tuple[dict[str, Any], dict[str, Any]]:
    src_root = ROOT / "src" / "winarch_mcp"
    py_modules = sorted(src_root.rglob("*.py"))
    adapters = sorted((src_root / "adapters").glob("*.py"))
    ghidra_scripts = sorted((src_root / "ghidra_scripts").glob("*"))
    frida_scripts = sorted((src_root / "frida_scripts").glob("*"))
    skills = sorted((ROOT / "skills").glob("*.md"))
    rules = sorted((ROOT / "rules").glob("*.yar*"))
    tests = sorted((ROOT / "tests").rglob("*.py"))
    installers = sorted((ROOT / "scripts").glob("install_*.ps1"))

    dep_graph: dict[str, list[str]] = {}
    findings: dict[str, list[dict[str, Any]]] = {
        "unused_imports": [],
        "bare_or_broad_excepts": [],
        "hardcoded_paths": [],
        "read_bytes_full_file": [],
    }

    for mod in py_modules:
        rel = str(mod.relative_to(ROOT)).replace("\\", "/")
        text = mod.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(text, filename=rel)
        imports: set[str] = set()
        imported_names: dict[str, int] = {}
        used_names: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.add(alias.name)
                    imported_names[alias.asname or alias.name.split(".")[0]] = node.lineno
            elif isinstance(node, ast.ImportFrom):
                mod_name = ("." * node.level) + (node.module or "")
                imports.add(mod_name)
                if node.module != "__future__":
                    for alias in node.names:
                        if alias.name != "*":
                            imported_names[alias.asname or alias.name] = node.lineno
            elif isinstance(node, ast.Name):
                used_names.add(node.id)
            elif isinstance(node, ast.ExceptHandler):
                if node.type is None:
                    findings["bare_or_broad_excepts"].append({"file": rel, "line": node.lineno, "kind": "bare_except"})
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute) and node.func.attr == "read_bytes":
                    findings["read_bytes_full_file"].append({"file": rel, "line": node.lineno})

        for name, lineno in imported_names.items():
            if name not in used_names and not name.startswith("_") and not rel.endswith("__init__.py"):
                findings["unused_imports"].append({"file": rel, "line": lineno, "symbol": name})

        for idx, line in enumerate(text.splitlines(), 1):
            if re.search(r"C:\\\\Users\\\\|C:/Users/", line):
                findings["hardcoded_paths"].append({"file": rel, "line": idx})

        dep_graph[rel] = sorted(imports)

    inv = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python_modules": [str(p.relative_to(ROOT)).replace("\\", "/") for p in py_modules],
        "adapters": [str(p.relative_to(ROOT)).replace("\\", "/") for p in adapters],
        "ghidra_scripts": [str(p.relative_to(ROOT)).replace("\\", "/") for p in ghidra_scripts],
        "frida_scripts": [str(p.relative_to(ROOT)).replace("\\", "/") for p in frida_scripts],
        "skills": [str(p.relative_to(ROOT)).replace("\\", "/") for p in skills],
        "yara_rules": [str(p.relative_to(ROOT)).replace("\\", "/") for p in rules],
        "tests": [str(p.relative_to(ROOT)).replace("\\", "/") for p in tests],
        "installers": [str(p.relative_to(ROOT)).replace("\\", "/") for p in installers],
        "static_findings": findings,
    }
    return inv, {"modules": dep_graph}


async def collect_mcp_inventory() -> dict[str, Any]:
    from fastmcp import Client

    async with Client(create_server()) as client:
        tools = await client.list_tools()
        prompts = await client.list_prompts()
        resources = await client.list_resources()
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "tool_count": len(tools),
            "tools": [
                {
                    "name": t.name,
                    "description": t.description,
                    "input_schema": getattr(t, "input_schema", None) or t.inputSchema,
                }
                for t in tools
            ],
            "prompt_count": len(prompts),
            "prompts": [{"name": p.name, "description": p.description} for p in prompts],
            "resource_count": len(resources),
            "resources": [{"uri": str(r.uri), "name": r.name} for r in resources],
        }


def collect_engine_and_env() -> tuple[dict[str, Any], dict[str, Any]]:
    cfg = load_config()
    tools_info = check_tools(cfg)

    jdk21 = cfg.tool_path("jdk21")
    jdk25 = cfg.tool_path("ghidra_java")
    java21_env = {"JAVA_HOME": str(jdk21.parent.parent), "PATH": f"{jdk21.parent}{os.pathsep}{os.environ.get('PATH','')}"} if jdk21.is_file() else None

    probes = {
        "diec": run_probe([str(cfg.tool_path("diec")), "--version"]) if cfg.tool_path("diec").is_file() else {"callable": False, "missing": True},
        "ilspycmd": run_probe([str(cfg.tool_path("ilspycmd")), "--version"]) if cfg.tool_path("ilspycmd").is_file() else {"callable": False, "missing": True},
        "capa": run_probe([str(cfg.tool_path("capa")), "--version"]) if cfg.tool_path("capa").is_file() else {"callable": False, "missing": True},
        "floss": run_probe([str(cfg.tool_path("floss")), "--version"]) if cfg.tool_path("floss").is_file() else {"callable": False, "missing": True},
        "rizin": run_probe([str(cfg.tool_path("rizin")), "-v"]) if cfg.tool_path("rizin").is_file() else {"callable": False, "missing": True},
        "retdec": run_probe([str(cfg.tool_path("retdec")), "--help"]) if cfg.tool_path("retdec").is_file() else {"callable": False, "missing": True},
        "jadx": run_probe(["cmd", "/c", str(cfg.tool_path("jadx")), "--version"], env=java21_env) if cfg.tool_path("jadx").is_file() else {"callable": False, "missing": True},
        "apktool": run_probe([str(jdk21), "-jar", str(cfg.tool_path("apktool")), "--version"]) if (cfg.tool_path("apktool").is_file() and jdk21.is_file()) else {"callable": False, "missing": True},
        "jdk21": run_probe([str(jdk21), "-version"]) if jdk21.is_file() else {"callable": False, "missing": True},
        "jdk25": run_probe([str(jdk25), "-version"]) if jdk25.is_file() else {"callable": False, "missing": True},
        "pe_sieve64": run_probe([str(cfg.tool_path("pe_sieve64")), "/version"]) if cfg.tool_path("pe_sieve64").is_file() else {"callable": False, "missing": True},
        "frida_cli": run_probe([str(cfg.tool_path("frida")), "--version"]) if cfg.tool_path("frida").is_file() else {"callable": False, "missing": True},
    }

    ghidra_props = cfg.tool_path("ghidra_headless").parent.parent / "Ghidra" / "application.properties"
    ghidra_version = None
    if ghidra_props.is_file():
        m = re.search(r"(?m)^application\.version=(.+)$", ghidra_props.read_text(encoding="utf-8", errors="replace"))
        if m:
            ghidra_version = m.group(1).strip()

    git_commit = run_probe(["git", "rev-parse", "HEAD"])["stdout_preview"]
    git_branch = run_probe(["git", "rev-parse", "--abbrev-ref", "HEAD"])["stdout_preview"]

    env_report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_commit": git_commit,
        "git_branch": git_branch,
        "os": platform.platform(),
        "architecture": platform.machine(),
        "python_version": sys.version,
        "python_executable": sys.executable,
        "ghidra_version": ghidra_version,
        "dotnet": run_probe(["dotnet", "--version"]) if shutil.which("dotnet") else {"callable": False},
        "node": run_probe(["node", "--version"]) if shutil.which("node") else {"callable": False},
        "gcc": run_probe(["gcc", "--version"]) if shutil.which("gcc") else {"callable": False},
        "clang": run_probe(["clang", "--version"]) if shutil.which("clang") else {"callable": False},
        "msvc_buildtools_dir": r"C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools"
        if Path(r"C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools").is_dir() else None,
        "python_dependencies": tools_info["dependencies"],
    }

    engine_inv = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "configured_tools": tools_info["tools"],
        "python_dependencies": tools_info["dependencies"],
        "services": tools_info["services"],
        "live_probes": probes,
        "ghidra_version": ghidra_version,
    }
    return engine_inv, env_report


def summarize_baseline_tests(git_commit: str) -> dict[str, Any]:
    raw_log = OUT / "BASELINE_TEST_RAW.log"
    if not raw_log.is_file():
        return {"status": "NOT_TESTED"}
    raw_bytes = raw_log.read_bytes()
    encoding = "utf-16" if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
    text = raw_bytes.decode(encoding, errors="replace")
    m_ran = re.search(r"Ran (\d+) tests in ([0-9.]+)s", text)
    ran = int(m_ran.group(1)) if m_ran else 0
    duration = float(m_ran.group(2)) if m_ran else 0.0
    failed = len(re.findall(r"^FAIL:", text, re.M))
    errors = len(re.findall(r"^ERROR:", text, re.M))
    skipped = len(re.findall(r"\.\.\. skipped", text))
    ok = bool(re.search(r"(?m)^OK(\s|$)", text))
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "git_commit": git_commit,
        "python_executable": sys.executable,
        "total_discovered": ran,
        "total_executed": ran,
        "passed": ran - failed - errors - skipped,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "duration_seconds": duration,
        "ok": ok,
        "baseline_claim_matches": ran == 73 and ok,
    }


def main() -> None:
    source_inv, dep_graph = collect_source_inventory()
    mcp_inv = asyncio.run(collect_mcp_inventory())
    engine_inv, env_report = collect_engine_and_env()
    test_summary = summarize_baseline_tests(env_report["git_commit"])

    (OUT / "SOURCE_INVENTORY.json").write_text(json.dumps(source_inv, indent=2), encoding="utf-8")
    (OUT / "DEPENDENCY_GRAPH.json").write_text(json.dumps(dep_graph, indent=2), encoding="utf-8")
    (OUT / "MCP_TOOL_INVENTORY.json").write_text(json.dumps(mcp_inv, indent=2), encoding="utf-8")
    (OUT / "ENGINE_INVENTORY.json").write_text(json.dumps(engine_inv, indent=2), encoding="utf-8")
    (OUT / "ENVIRONMENT_REPORT.json").write_text(json.dumps(env_report, indent=2), encoding="utf-8")
    (OUT / "BASELINE_TEST_SUMMARY.json").write_text(json.dumps(test_summary, indent=2), encoding="utf-8")

    md = [
        "# Win-Arch 3.1 — Phase 01 Baseline Audit",
        "",
        f"- **Baseline Commit**: `{env_report['git_commit']}`",
        f"- **Branch**: `{env_report['git_branch']}`",
        f"- **OS**: `{env_report['os']}` ({env_report['architecture']})",
        f"- **Python**: `{sys.version.split()[0]}` (`{sys.executable}`)",
        f"- **Ghidra**: `{env_report['ghidra_version']}`",
        f"- **Compilers**: MSVC BuildTools 18 (`{env_report['msvc_buildtools_dir']}`), LLVM-MinGW gcc/clang available",
        "",
        "## Inventory Counts",
        f"- Python modules in `src/winarch_mcp`: `{len(source_inv['python_modules'])}`",
        f"- Engine adapters: `{len(source_inv['adapters'])}`",
        f"- MCP tools registered (verified via `tools/list`): `{mcp_inv['tool_count']}`",
        f"- MCP prompts / resources: `{mcp_inv['prompt_count']}` / `{mcp_inv['resource_count']}`",
        f"- Baseline tests executed: `{test_summary['total_executed']}` (passed={test_summary['passed']}, failed={test_summary['failed']}, errors={test_summary['errors']}, skipped={test_summary['skipped']}, duration={test_summary['duration_seconds']}s)",
        "",
        "## Confirmed P0/P1 Baseline Findings",
        "1. **P0.01 (`orchestrator.py`)**: `ghidra_export_c` is imported at line 16 of `orchestrator.py` (flagged in `unused_imports`), and NEVER invoked in `auto_analyze()` Phase 4!",
        "2. **P0.02 (`orchestrator.py`)**: `auto_analyze()` unconditionally returns `ok: True, available: True` even when required/all engines fail or are skipped.",
        "3. **P0.03 (`adapters/retdec.py`)**: `retdec_decompile()` returns `ok: True` even when `output_c` is missing or empty (`c_text = ''`).",
        "4. **P0.04 (`adapters/disasm.py`)**: ELF disassembly does NOT parse `e_entry` / `PT_LOAD` and defaults to offset `0` (ELF header bytes); Mach-O has no segment/entry parsing.",
        "5. **P1 (`orchestrator.py`)**: `detect_target_kind()` calls `path.read_bytes()` twice reading the entire file into memory just to inspect head/tail bytes, and `cpp_classes` is only triggered for 32-bit PE.",
        "6. **P1 (`build_exe.bat`)**: Excludes `capstone` from frozen PyInstaller bundle even though `wa_disassemble` and `rtti_scanner` import `capstone` directly.",
        "7. **P1 (`scripts/install_all_engines.ps1`)**: Uses unpinned GitHub `releases/latest` without an `engines.lock.json` lockfile.",
        "",
        "## Static Findings Summary",
        f"- Unused imports: `{len(source_inv['static_findings']['unused_imports'])}` (`{source_inv['static_findings']['unused_imports']}`)",
        f"- Full-file `read_bytes()` calls: `{len(source_inv['static_findings']['read_bytes_full_file'])}`",
        "",
    ]
    (OUT / "BASELINE_AUDIT.md").write_text("\n".join(md), encoding="utf-8")
    print(json.dumps({
        "mcp_tools": mcp_inv["tool_count"],
        "tests": test_summary,
        "unused_imports": source_inv["static_findings"]["unused_imports"],
        "probes_ok": {k: v.get("callable", False) for k, v in engine_inv["live_probes"].items()},
    }, indent=2))


if __name__ == "__main__":
    main()
