"""Unified Engine Registry, capability matrix, and 6-level health verification."""

from __future__ import annotations

import importlib.metadata
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .config import AppConfig

STATUS_DLL_NOT_FOUND_CODES = {-1073741515, 3221225781}

HEALTH_LEVELS = (
    "NOT_DETECTED",
    "L1_DETECTED",
    "L2_VERSION_VERIFIED",
    "L3_CALLABLE",
    "L4_OPERATIONAL",
    "L5_OUTPUT_VERIFIED",
    "L6_CROSS_VALIDATED",
)


@dataclass
class EngineDescriptor:
    engine_id: str
    display_name: str
    provider: str
    is_third_party: bool
    upstream_repository: str
    expected_version: str
    supported_formats: list[str]
    supported_architectures: list[str]
    supported_operations: list[str]
    dependencies: list[str]
    execution_mode: str  # "python_lib" | "portable_cli" | "jvm_cli" | "mcp_bridge" | "gui" | "internal_analyzer"
    license: str
    timeout_seconds: int = 300
    config_tool_key: str | None = None
    python_package: str | None = None
    version_probe_args: list[str] = field(default_factory=list)
    artifact_contract: dict[str, Any] = field(default_factory=dict)
    installed_version: str | None = None
    executable_path: str | None = None
    health_status: str = "NOT_DETECTED"
    verification_status: str = "NOT_TESTED"
    health_details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _catalog_templates() -> list[EngineDescriptor]:
    return [
        EngineDescriptor(
            engine_id="ghidra", display_name="Ghidra Headless", provider="NSA", is_third_party=True,
            upstream_repository="https://github.com/NationalSecurityAgency/ghidra", expected_version=">=11.0",
            supported_formats=["PE", "ELF", "Mach-O", "DEX", "RAW"], supported_architectures=["x86", "x64", "ARM", "ARM64", "MIPS"],
            supported_operations=["functions", "strings", "pseudocode", "references", "export_c", "pcode"],
            dependencies=["jdk25"], execution_mode="jvm_cli", license="Apache-2.0", timeout_seconds=600,
            config_tool_key="ghidra_headless",
            artifact_contract={"required": ["export.json"], "output_level": "LEVEL_B_DECOMPILER_PSEUDOCODE"},
        ),
        EngineDescriptor(
            engine_id="ghidra_mcp", display_name="GhidraMCP Bridge", provider="LaurieWired", is_third_party=True,
            upstream_repository="https://github.com/LaurieWired/GhidraMCP", expected_version=">=1.0",
            supported_formats=["PE", "ELF", "Mach-O"], supported_architectures=["x86", "x64", "ARM", "ARM64"],
            supported_operations=["functions", "strings", "pseudocode"], dependencies=["ghidra"],
            execution_mode="mcp_bridge", license="Apache-2.0", timeout_seconds=30,
        ),
        EngineDescriptor(
            engine_id="lief", display_name="LIEF", provider="Quarkslab", is_third_party=True,
            upstream_repository="https://github.com/lief-project/LIEF", expected_version=">=0.14",
            supported_formats=["PE", "ELF", "Mach-O"], supported_architectures=["x86", "x64", "ARM", "ARM64", "MIPS"],
            supported_operations=["headers", "sections", "imports", "exports", "mitigations", "signatures", "rich_header"],
            dependencies=[], execution_mode="python_lib", license="Apache-2.0", python_package="lief",
            artifact_contract={"output_level": "LEVEL_A_ORIGINAL_EVIDENCE"},
        ),
        EngineDescriptor(
            engine_id="pefile", display_name="pefile", provider="erocarrera", is_third_party=True,
            upstream_repository="https://github.com/erocarrera/pefile", expected_version=">=2023.2.7",
            supported_formats=["PE"], supported_architectures=["x86", "x64", "ARM", "ARM64"],
            supported_operations=["pe_headers", "imports", "exports", "resources", "version_info", "manifest"],
            dependencies=[], execution_mode="python_lib", license="MIT", python_package="pefile",
            artifact_contract={"output_level": "LEVEL_A_ORIGINAL_EVIDENCE"},
        ),
        EngineDescriptor(
            engine_id="diec", display_name="Detect It Easy (DIE)", provider="horsicq", is_third_party=True,
            upstream_repository="https://github.com/horsicq/DIE-engine", expected_version=">=3.0",
            supported_formats=["PE", "ELF", "Mach-O", "APK", "DEX"], supported_architectures=["x86", "x64", "ARM", "ARM64"],
            supported_operations=["compiler_id", "packer_id", "linker_id"], dependencies=[],
            execution_mode="portable_cli", license="MIT", config_tool_key="diec", version_probe_args=["--version"],
        ),
        EngineDescriptor(
            engine_id="capstone", display_name="Capstone Disassembler", provider="capstone-engine", is_third_party=True,
            upstream_repository="https://github.com/capstone-engine/capstone", expected_version=">=5.0",
            supported_formats=["PE", "ELF", "Mach-O", "RAW"], supported_architectures=["x86", "x64", "ARM", "ARM64", "MIPS"],
            supported_operations=["disassemble", "instruction_verification"], dependencies=[],
            execution_mode="python_lib", license="BSD-3-Clause", python_package="capstone",
            artifact_contract={"output_level": "LEVEL_A_ORIGINAL_EVIDENCE"},
        ),
        EngineDescriptor(
            engine_id="rizin", display_name="Rizin", provider="rizinorg", is_third_party=True,
            upstream_repository="https://github.com/rizinorg/rizin", expected_version=">=0.7",
            supported_formats=["PE", "ELF", "Mach-O", "RAW"], supported_architectures=["x86", "x64", "ARM", "ARM64", "MIPS"],
            supported_operations=["info", "sections", "imports", "exports", "strings", "functions", "disasm", "xrefs", "cfg"],
            dependencies=[], execution_mode="portable_cli", license="LGPL-3.0", config_tool_key="rizin",
            version_probe_args=["-v"], artifact_contract={"output_level": "LEVEL_A_ORIGINAL_EVIDENCE"},
        ),
        EngineDescriptor(
            engine_id="retdec", display_name="Avast RetDec", provider="Avast", is_third_party=True,
            upstream_repository="https://github.com/avast/retdec", expected_version=">=5.0",
            supported_formats=["PE", "ELF", "Mach-O"], supported_architectures=["x86", "x64", "ARM", "MIPS"],
            supported_operations=["decompile_c"], dependencies=["openssl-1.1-runtime"],
            execution_mode="portable_cli", license="MIT", timeout_seconds=600, config_tool_key="retdec",
            version_probe_args=["--help"],
            artifact_contract={"required": ["*.c"], "output_level": "LEVEL_B_DECOMPILER_PSEUDOCODE"},
        ),
        EngineDescriptor(
            engine_id="capa", display_name="FLARE capa", provider="Mandiant", is_third_party=True,
            upstream_repository="https://github.com/mandiant/capa", expected_version=">=7.0",
            supported_formats=["PE", "ELF", ".NET"], supported_architectures=["x86", "x64"],
            supported_operations=["capabilities", "mitre_attack", "mbc"], dependencies=[],
            execution_mode="portable_cli", license="Apache-2.0", config_tool_key="capa", version_probe_args=["--version"],
        ),
        EngineDescriptor(
            engine_id="floss", display_name="FLARE FLOSS", provider="Mandiant", is_third_party=True,
            upstream_repository="https://github.com/mandiant/flare-floss", expected_version=">=3.0",
            supported_formats=["PE", "ELF"], supported_architectures=["x86", "x64"],
            supported_operations=["static_strings", "stack_strings", "tight_strings", "decoded_strings"],
            dependencies=[], execution_mode="portable_cli", license="Apache-2.0", config_tool_key="floss",
            version_probe_args=["--version"],
        ),
        EngineDescriptor(
            engine_id="yara_x", display_name="YARA-X", provider="VirusTotal", is_third_party=True,
            upstream_repository="https://github.com/VirusTotal/yara-x", expected_version=">=1.0",
            supported_formats=["PE", "ELF", "Mach-O", "APK", "RAW"], supported_architectures=["any"],
            supported_operations=["signature_scan"], dependencies=[],
            execution_mode="python_lib", license="BSD-3-Clause", python_package="yara-x",
        ),
        EngineDescriptor(
            engine_id="cpp_rtti_analyzer", display_name="Win-Arch C++ RTTI Analyzer", provider="Win-Arch (Internal)",
            is_third_party=False, upstream_repository="https://github.com/tcandt/win-arch", expected_version="3.1.0",
            supported_formats=["PE"], supported_architectures=["x86", "x64"],
            supported_operations=["msvc_rtti", "class_hierarchy", "vtables", "business_seeds"],
            dependencies=["pefile", "capstone"], execution_mode="internal_analyzer", license="MIT",
        ),
        EngineDescriptor(
            engine_id="ilspycmd", display_name="ILSpy CLI", provider="icsharpcode", is_third_party=True,
            upstream_repository="https://github.com/icsharpcode/ILSpy", expected_version=">=8.0",
            supported_formats=[".NET"], supported_architectures=["MSIL", "x86", "x64"],
            supported_operations=["decompile_csharp"], dependencies=["dotnet"],
            execution_mode="portable_cli", license="MIT", config_tool_key="ilspycmd", version_probe_args=["--version"],
        ),
        EngineDescriptor(
            engine_id="dnspy", display_name="dnSpyEx", provider="dnSpyEx", is_third_party=True,
            upstream_repository="https://github.com/dnSpyEx/dnSpy", expected_version=">=6.0",
            supported_formats=[".NET"], supported_architectures=["MSIL", "x86", "x64"],
            supported_operations=["interactive_debug"], dependencies=[],
            execution_mode="gui", license="GPL-3.0", config_tool_key="dnspy",
        ),
        EngineDescriptor(
            engine_id="jadx", display_name="JADX", provider="skylot", is_third_party=True,
            upstream_repository="https://github.com/skylot/jadx", expected_version=">=1.5",
            supported_formats=["APK", "DEX", "AAR", "JAR"], supported_architectures=["Dalvik", "JVM"],
            supported_operations=["decompile_java", "manifest"], dependencies=["jdk21"],
            execution_mode="jvm_cli", license="Apache-2.0", config_tool_key="jadx", version_probe_args=["--version"],
        ),
        EngineDescriptor(
            engine_id="apktool", display_name="Apktool", provider="iBotPeaches", is_third_party=True,
            upstream_repository="https://github.com/iBotPeaches/Apktool", expected_version=">=2.9",
            supported_formats=["APK"], supported_architectures=["Dalvik", "ARM", "ARM64", "x86", "x64"],
            supported_operations=["unpack_resources", "manifest", "smali"], dependencies=["jdk21"],
            execution_mode="jvm_cli", license="Apache-2.0", config_tool_key="apktool", version_probe_args=["--version"],
        ),
        EngineDescriptor(
            engine_id="pe_resources", display_name="Win-Arch PE Resource Extractor", provider="Win-Arch (Internal)",
            is_third_party=False, upstream_repository="https://github.com/tcandt/win-arch", expected_version="3.1.0",
            supported_formats=["PE"], supported_architectures=["x86", "x64", "ARM64"],
            supported_operations=["manifest", "version_info", "dialogs", "icons", "strings", "rcdata"],
            dependencies=["pefile"], execution_mode="internal_analyzer", license="MIT",
        ),
        EngineDescriptor(
            engine_id="resource_hacker", display_name="Resource Hacker", provider="Angus Johnson", is_third_party=True,
            upstream_repository="https://www.angusj.com/resourcehacker/", expected_version=">=5.0",
            supported_formats=["PE"], supported_architectures=["x86", "x64"],
            supported_operations=["extract_rc"], dependencies=[],
            execution_mode="portable_cli", license="Proprietary Freeware", config_tool_key="resource_hacker",
        ),
        EngineDescriptor(
            engine_id="unicorn", display_name="Unicorn Engine", provider="unicorn-engine", is_third_party=True,
            upstream_repository="https://github.com/unicorn-engine/unicorn", expected_version=">=2.1",
            supported_formats=["PE", "RAW"], supported_architectures=["x86", "x64", "ARM", "ARM64"],
            supported_operations=["emulate_slice"], dependencies=["capstone"],
            execution_mode="python_lib", license="GPL-2.0", python_package="unicorn",
        ),
        EngineDescriptor(
            engine_id="angr", display_name="angr", provider="angr", is_third_party=True,
            upstream_repository="https://github.com/angr/angr", expected_version=">=9.2",
            supported_formats=["PE", "ELF", "Mach-O"], supported_architectures=["x86", "x64", "ARM", "ARM64", "MIPS"],
            supported_operations=["loader_info", "cfg_fast", "symbolic_explore"], dependencies=["z3-solver"],
            execution_mode="python_lib", license="BSD-2-Clause", python_package="angr",
        ),
        EngineDescriptor(
            engine_id="triton", display_name="Triton DBA", provider="JonathanSalwan", is_third_party=True,
            upstream_repository="https://github.com/JonathanSalwan/Triton", expected_version=">=1.0.0rc2",
            supported_formats=["PE", "RAW"], supported_architectures=["x86", "x64", "ARM", "ARM64"],
            supported_operations=["symbolic_ast", "taint_analysis", "ast_simplification"], dependencies=[],
            execution_mode="python_lib", license="Apache-2.0", python_package="triton-library",
        ),
        EngineDescriptor(
            engine_id="frida", display_name="Frida", provider="Ole André Vadla Ravnås", is_third_party=True,
            upstream_repository="https://github.com/frida/frida", expected_version=">=17.0",
            supported_formats=["PE", "ELF", "APK"], supported_architectures=["x86", "x64", "ARM", "ARM64"],
            supported_operations=["runtime_trace", "api_hooks"], dependencies=[],
            execution_mode="python_lib", license="wxWindows-3.1", python_package="frida",
        ),
        EngineDescriptor(
            engine_id="x64dbg", display_name="x64dbg / x32dbg MCP", provider="x64dbg", is_third_party=True,
            upstream_repository="https://github.com/x64dbg/x64dbg", expected_version="snapshot",
            supported_formats=["PE"], supported_architectures=["x86", "x64"],
            supported_operations=["debug_status", "registers", "memory_read"], dependencies=["x64dbg_mcp"],
            execution_mode="mcp_bridge", license="GPL-3.0", config_tool_key="x64dbg",
        ),
        EngineDescriptor(
            engine_id="pe_sieve", display_name="pe-sieve", provider="hasherezade", is_third_party=True,
            upstream_repository="https://github.com/hasherezade/pe-sieve", expected_version=">=0.4",
            supported_formats=["PE"], supported_architectures=["x86", "x64"],
            supported_operations=["memory_dump", "iat_recovery"], dependencies=[],
            execution_mode="portable_cli", license="BSD-2-Clause", config_tool_key="pe_sieve64",
            version_probe_args=["/version"],
        ),
        EngineDescriptor(
            engine_id="z3", display_name="Z3 Theorem Prover", provider="Microsoft Research", is_third_party=True,
            upstream_repository="https://github.com/Z3Prover/z3", expected_version=">=4.13",
            supported_formats=["P-Code", "AST"], supported_architectures=["any"],
            supported_operations=["pcode_z3_simplify", "constraint_solving"], dependencies=[],
            execution_mode="python_lib", license="MIT", python_package="z3-solver",
        ),
    ]


def _java_env_for_probe(config: AppConfig, prefer_key: str = "jdk21") -> tuple[Path | None, dict[str, str]]:
    for key in (prefer_key, "jdk21", "ghidra_java"):
        java_exe = config.tool_path(key)
        if java_exe.is_file():
            return java_exe, {
                "JAVA_HOME": str(java_exe.parent.parent),
                "PATH": f"{java_exe.parent}{os.pathsep}{os.environ.get('PATH', '')}",
            }
    return None, {}


def _run_version_probe(cmd: list[str], env: dict[str, str] | None = None, timeout: int = 12) -> dict[str, Any]:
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
        combined = (out + "\n" + err).strip()
        if proc.returncode in STATUS_DLL_NOT_FOUND_CODES:
            return {
                "callable": False,
                "returncode": proc.returncode,
                "error_code": "missing_runtime_dll",
                "output": combined[:300],
            }
        return {
            "callable": proc.returncode == 0 or bool(combined),
            "returncode": proc.returncode,
            "output": combined[:300],
        }
    except Exception as exc:
        return {"callable": False, "error": str(exc)}


def _extract_version_string(text: str) -> str | None:
    m = re.search(r"(\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?)", text)
    return m.group(1) if m else None


def evaluate_engine(desc: EngineDescriptor, config: AppConfig, *, live_probe: bool = False) -> EngineDescriptor:
    """Populate actual installation, version, and health level for a single engine."""
    if desc.execution_mode == "python_lib" and desc.python_package:
        try:
            ver = importlib.metadata.version(desc.python_package)
            desc.installed_version = ver
            desc.health_status = "L3_CALLABLE" if live_probe else "L2_VERSION_VERIFIED"
            desc.health_details = {"package": desc.python_package, "version": ver}
            if live_probe:
                import_map = {
                    "yara-x": "yara_x",
                    "triton-library": "triton",
                    "z3-solver": "z3",
                }
                mod_name = import_map.get(desc.python_package, desc.python_package)
                try:
                    __import__(mod_name)
                    desc.health_status = "L3_CALLABLE"
                except Exception as exc:
                    desc.health_status = "L1_DETECTED"
                    desc.health_details["import_error"] = str(exc)
        except importlib.metadata.PackageNotFoundError:
            desc.health_status = "NOT_DETECTED"
        return desc

    if desc.execution_mode == "internal_analyzer":
        missing = []
        for dep in desc.dependencies:
            try:
                importlib.metadata.version(dep)
            except importlib.metadata.PackageNotFoundError:
                missing.append(dep)
        if missing:
            desc.health_status = "NOT_DETECTED"
            desc.health_details = {"missing_dependencies": missing}
        else:
            desc.installed_version = desc.expected_version
            desc.health_status = "L3_CALLABLE" if live_probe else "L2_VERSION_VERIFIED"
        return desc

    if desc.execution_mode == "mcp_bridge":
        svc_key = "ghidra" if desc.engine_id == "ghidra_mcp" else "x64dbg"
        svc = config.service(svc_key)
        desc.health_details = {"url": svc.url, "backend": svc.backend, "transport": svc.transport}
        if desc.config_tool_key:
            p = config.tool_path(desc.config_tool_key)
            desc.executable_path = str(p)
            desc.health_status = "L1_DETECTED" if p.is_file() else "NOT_DETECTED"
        else:
            desc.health_status = "L1_DETECTED" if svc.url else "NOT_DETECTED"
        return desc

    if desc.config_tool_key:
        exe = config.tool_path(desc.config_tool_key)
        desc.executable_path = str(exe)
        if not exe.is_file():
            desc.health_status = "NOT_DETECTED"
            return desc
        desc.health_status = "L1_DETECTED"

        if desc.engine_id == "ghidra":
            props = exe.parent.parent / "Ghidra" / "application.properties"
            if props.is_file():
                m = re.search(r"(?m)^application\.version=(.+)$", props.read_text(encoding="utf-8", errors="replace"))
                if m:
                    desc.installed_version = m.group(1).strip()
                    desc.health_status = "L2_VERSION_VERIFIED"
            java_exe, _ = _java_env_for_probe(config, "ghidra_java")
            if live_probe and java_exe is not None:
                jprobe = _run_version_probe([str(java_exe), "-version"])
                desc.health_details["java_probe"] = jprobe
                if jprobe.get("callable"):
                    desc.health_status = "L3_CALLABLE"
            return desc

        if not live_probe or not desc.version_probe_args:
            return desc

        if desc.engine_id == "apktool":
            java_exe, env = _java_env_for_probe(config, "jdk21")
            if java_exe is None:
                desc.health_details = {"error": "JDK not found for apktool"}
                return desc
            probe = _run_version_probe([str(java_exe), "-jar", str(exe), *desc.version_probe_args], env=env)
        elif desc.engine_id == "jadx":
            _, env = _java_env_for_probe(config, "jdk21")
            cmd = ["cmd", "/c", str(exe), *desc.version_probe_args] if os.name == "nt" else [str(exe), *desc.version_probe_args]
            probe = _run_version_probe(cmd, env=env)
        else:
            probe = _run_version_probe([str(exe), *desc.version_probe_args])

        desc.health_details["probe"] = probe
        if probe.get("callable"):
            ver = _extract_version_string(probe.get("output", ""))
            if ver:
                desc.installed_version = ver
            desc.health_status = "L3_CALLABLE"
        else:
            desc.health_status = "L1_DETECTED"
    return desc


class EngineRegistry:
    """Centralized catalog and live health monitor for all Win-Arch analysis engines."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config

    def list_engines(self, *, live_probe: bool = False) -> list[dict[str, Any]]:
        return [evaluate_engine(d, self.config, live_probe=live_probe).to_dict() for d in _catalog_templates()]

    def get_engine(self, engine_id: str, *, live_probe: bool = True) -> dict[str, Any] | None:
        for d in _catalog_templates():
            if d.engine_id == engine_id:
                return evaluate_engine(d, self.config, live_probe=live_probe).to_dict()
        return None

    def capability_matrix(self, *, live_probe: bool = False) -> dict[str, Any]:
        engines = self.list_engines(live_probe=live_probe)
        by_format: dict[str, list[str]] = {}
        third_party_count = sum(1 for e in engines if e["is_third_party"])
        internal_count = sum(1 for e in engines if not e["is_third_party"])
        for e in engines:
            for fmt in e["supported_formats"]:
                by_format.setdefault(fmt, []).append(e["engine_id"])
        return {
            "total_entries": len(engines),
            "third_party_engines": third_party_count,
            "internal_analyzers": internal_count,
            "by_format": by_format,
            "engines": [
                {
                    "engine_id": e["engine_id"],
                    "display_name": e["display_name"],
                    "is_third_party": e["is_third_party"],
                    "installed_version": e["installed_version"],
                    "health_status": e["health_status"],
                    "supported_formats": e["supported_formats"],
                    "supported_architectures": e["supported_architectures"],
                    "supported_operations": e["supported_operations"],
                }
                for e in engines
            ],
        }

    def health_summary(self, *, live_probe: bool = True) -> dict[str, Any]:
        engines = self.list_engines(live_probe=live_probe)
        counts: dict[str, int] = {}
        for e in engines:
            counts[e["health_status"]] = counts.get(e["health_status"], 0) + 1
        return {
            "total_entries": len(engines),
            "third_party_engines": sum(1 for e in engines if e["is_third_party"]),
            "internal_analyzers": sum(1 for e in engines if not e["is_third_party"]),
            "health_counts": counts,
            "engines": engines,
        }
