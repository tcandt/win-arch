"""FastMCP unified tool catalog and stdio/SSE entry points for Win-Arch 3.0."""

from __future__ import annotations

import logging
from functools import partial
from typing import Any, Literal

import anyio

from .__about__ import __author__, __description__, __email__, __license__, __title__, __version__
from .adapters.android import decompile_apk_jadx, unpack_apk_resources
from .adapters.capa_analyzer import capa_analyze
from .adapters.cpp_classes import analyze_cpp_classes
from .adapters.disasm import disassemble
from .adapters.dotnet import extract_dotnet_source, launch_dnspy
from .adapters.emulator import emulate_slice
from .adapters.floss_strings import extract_strings
from .adapters.frida_bridge import frida_trace
from .adapters.ghidra import ghidra_export_c, ghidra_query
from .adapters.lief_analyzer import inspect_binary_lief
from .adapters.mem_dump import memory_dump
from .adapters.pcode_z3 import pcode_z3_simplify
from .adapters.resources import extract_resources
from .adapters.retdec import retdec_decompile
from .adapters.rizin import rizin_analyze
from .adapters.script_apps import extract_script_app
from .adapters.symbolic import symbolic_analyze
from .adapters.triage import inspect_pe
from .adapters.triton_dba import triton_analyze
from .adapters.vmp_devirt import vmp_devirt
from .adapters.vmp_unpack import vmp_unpack
from .adapters.x64dbg import x64dbg_bridge
from .adapters.yara_scanner import yara_scan
from .config import AppConfig, load_config
from .engine_registry import EngineRegistry
from .evidence_db import EvidenceDatabase
from .orchestrator import auto_analyze
from .setup_tools import check_tools
from .skill_loader import register_skills
from .workspace import WorkspaceManager

logger = logging.getLogger(__name__)


def create_server(config: AppConfig | None = None) -> Any:
    """Build a configured unified multi-engine MCP server without starting transports."""
    from fastmcp import FastMCP

    app_config = config or load_config()
    workspace = WorkspaceManager(app_config)
    mcp = FastMCP(
        __title__, version=__version__,
        instructions=(
            f"{__description__}. Version {__version__}; author {__author__} "
            f"<{__email__}>; license {__license__}. Tools operate on local authorized targets. "
            "Start autonomous multi-engine triage with wa_auto_analyze or read skill:// workflows "
            "before deep analysis. GUI/debugger bridges observe the upstream active program; "
            "confirm it matches the requested file. Extraction writes fresh outputs."
        ))

    @mcp.tool(name="wa_get_server_info", annotations={"readOnlyHint": True})
    def wa_get_server_info() -> dict[str, Any]:
        """Return version, author, license, config paths and full multi-engine readiness."""
        reg = EngineRegistry(app_config)
        return {
            "ok": True, "name": __title__, "description": __description__,
            "version": __version__, "author": __author__, "email": __email__,
            "license": __license__, "server_ready": True, "tools": check_tools(app_config),
            "engine_registry_summary": reg.capability_matrix(live_probe=False),
            "root": str(app_config.root), "workspace": str(workspace.root),
        }

    @mcp.tool(name="wa_engine_registry", annotations={"readOnlyHint": True})
    async def wa_engine_registry(
        action: Literal["list", "health", "capabilities", "get"] = "capabilities",
        engine_id: str | None = None,
        live_probe: bool = False,
    ) -> dict[str, Any]:
        """Inspect Win-Arch Unified Engine Registry, capabilities, and 6-level live health probes."""
        reg = EngineRegistry(app_config)
        if action == "get":
            if not engine_id:
                return {"ok": False, "error": {"code": "invalid_argument", "message": "engine_id is required for action='get'."}}
            entry = await anyio.to_thread.run_sync(partial(reg.get_engine, engine_id, live_probe=live_probe))
            if entry is None:
                return {"ok": False, "error": {"code": "not_found", "message": f"Unknown engine_id '{engine_id}'."}}
            return {"ok": True, "engine": entry}
        if action == "health":
            return {"ok": True, **(await anyio.to_thread.run_sync(partial(reg.health_summary, live_probe=True)))}
        if action == "list":
            engines = await anyio.to_thread.run_sync(partial(reg.list_engines, live_probe=live_probe))
            return {"ok": True, "total": len(engines), "engines": engines}
        return {"ok": True, **(await anyio.to_thread.run_sync(partial(reg.capability_matrix, live_probe=live_probe)))}

    @mcp.tool(name="wa_query_evidence", annotations={"readOnlyHint": True})
    async def wa_query_evidence(
        entity: Literal["binaries", "runs", "engines", "sections", "imports", "exports",
                        "functions", "classes", "vtables", "resources", "artifacts", "discrepancies"] = "runs",
        binary_sha256: str | None = None,
        run_id: str | None = None,
        search: str = "",
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Query the unified SQLite Evidence Database (functions, classes, vtables, artifacts, discrepancies)."""
        db = EvidenceDatabase(app_config.workspace_dir / "evidence.sqlite")
        return await anyio.to_thread.run_sync(partial(
            db.query, entity, binary_sha256=binary_sha256, run_id=run_id,
            search=search, offset=offset, limit=limit))

    # --- Autonomous Multi-Engine Orchestrator ---

    @mcp.tool(name="wa_auto_analyze",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_auto_analyze(
        target: str,
        depth: Literal["fast", "standard", "deep"] = "standard",
        enable_decompile: bool = False,
        yara_rules_path: str | None = None,
    ) -> dict[str, Any]:
        """Autonomously orchestrate multiple independent RE engines into a unified report.

        Automatically detects PE, .NET, ELF, Mach-O, Electron ASAR, PyInstaller, and Android
        APK/DEX targets, runs applicable engines (pefile/DIE, LIEF, YARA, FLOSS, capa, PE
        resources, Capstone, C++ RTTI, Rizin, ILSpy, JADX, Apktool, optional RetDec), writes
        analysis_report.json and analysis_report.md, and returns AI follow-up recommendations.
        """
        return await anyio.to_thread.run_sync(partial(
            auto_analyze, target, app_config, workspace,
            depth=depth, enable_decompile=enable_decompile, yara_rules_path=yara_rules_path))

    # --- Triage, Structural, Signature, String, Capability & Resource Engines ---

    @mcp.tool(name="wa_inspect_pe", annotations={"readOnlyHint": True})
    async def wa_inspect_pe(
        target: str, max_imports: int = 500, max_exports: int = 500,
    ) -> dict[str, Any]:
        """Read PE architecture, headers, runtime clues, imports and optional DIE output."""
        return await anyio.to_thread.run_sync(inspect_pe, target, app_config, max_imports, max_exports)

    @mcp.tool(name="wa_inspect_binary", annotations={"readOnlyHint": True})
    async def wa_inspect_binary(
        target: str, max_imports: int = 500, max_exports: int = 500,
    ) -> dict[str, Any]:
        """Parse PE, ELF, or Mach-O structure, imports, exports, Rich header, TLS, and mitigations via LIEF."""
        return await anyio.to_thread.run_sync(inspect_binary_lief, target, max_imports, max_exports)

    @mcp.tool(name="wa_yara_scan", annotations={"readOnlyHint": True})
    async def wa_yara_scan(
        target: str,
        rules_path: str | None = None,
        rule_text: str | None = None,
        max_matches: int = 200,
    ) -> dict[str, Any]:
        """Scan a binary with built-in or custom YARA rules powered by YARA-X."""
        return await anyio.to_thread.run_sync(partial(
            yara_scan, target, app_config,
            rules_path=rules_path, rule_text=rule_text, max_matches=max_matches))

    @mcp.tool(name="wa_extract_strings",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_extract_strings(
        target: str,
        mode: Literal["auto", "floss", "fast"] = "auto",
        min_length: int = 4,
        limit: int = 500,
        query: str = "",
    ) -> dict[str, Any]:
        """Extract static, stack, tight, and decoded strings via FLOSS (with fast Python fallback)."""
        return await anyio.to_thread.run_sync(partial(
            extract_strings, target, app_config, workspace,
            mode=mode, min_length=min_length, limit=limit, query=query))

    @mcp.tool(name="wa_capa_analyze",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_capa_analyze(
        target: str, rules_path: str | None = None, max_rules: int = 200,
    ) -> dict[str, Any]:
        """Identify binary capabilities, MITRE ATT&CK techniques, and MBC behaviors via FLARE capa."""
        return await anyio.to_thread.run_sync(partial(
            capa_analyze, target, app_config, workspace,
            rules_path=rules_path, max_rules=max_rules))

    @mcp.tool(name="wa_extract_resources",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_extract_resources(
        target: str,
        backend: Literal["auto", "pefile", "resource_hacker"] = "auto",
        dump_files: bool = True,
        max_entries: int = 500,
    ) -> dict[str, Any]:
        """Extract Windows PE resources (VersionInfo, Manifest XML, Dialogs, Icons, RCDATA) via pefile or Resource Hacker."""
        return await anyio.to_thread.run_sync(partial(
            extract_resources, target, app_config, workspace,
            backend=backend, dump_files=dump_files, max_entries=max_entries))

    # --- Disassembly, C++ RTTI, Rizin, Ghidra & RetDec Cross-Check Decompilers ---

    @mcp.tool(name="wa_disassemble", annotations={"readOnlyHint": True})
    async def wa_disassemble(
        target: str | None = None,
        hex_bytes: str | None = None,
        arch: Literal["auto", "x86", "x64", "x86_16", "arm", "thumb", "arm64", "mips", "mips64"] = "auto",
        rva: str | None = None,
        file_offset: int | None = None,
        base_address: str | None = None,
        size: int = 256,
        max_instructions: int = 200,
        syntax: Literal["intel", "att"] = "intel",
    ) -> dict[str, Any]:
        """Disassemble a multi-architecture binary region or raw hex bytes via Capstone."""
        return await anyio.to_thread.run_sync(partial(
            disassemble, target=target, hex_bytes=hex_bytes, arch=arch, rva=rva,
            file_offset=file_offset, base_address=base_address, size=size,
            max_instructions=max_instructions, syntax=syntax))

    @mcp.tool(name="wa_analyze_cpp_classes",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_analyze_cpp_classes(
        target: str, max_seeds: int = 100, max_classes: int = 200, query: str = "",
    ) -> dict[str, Any]:
        """Recover MSVC C++ RTTI class hierarchy, vftables, demangled names, and business seeds."""
        return await anyio.to_thread.run_sync(partial(
            analyze_cpp_classes, target, app_config, workspace,
            max_seeds=max_seeds, max_classes=max_classes, query=query))

    @mcp.tool(name="wa_rizin_analyze",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_rizin_analyze(
        target: str,
        operation: Literal["info", "sections", "imports", "exports", "strings",
                           "functions", "disasm", "disasm_n", "xrefs", "cfg"] = "functions",
        address: str | None = None,
        query: str = "",
        offset: int = 0,
        limit: int = 200,
    ) -> dict[str, Any]:
        """Run independent static analysis queries (functions, xrefs, CFG, disasm) via Rizin."""
        return await anyio.to_thread.run_sync(partial(
            rizin_analyze, target, app_config, workspace,
            operation=operation, address=address, query=query, offset=offset, limit=limit))

    @mcp.tool(name="wa_ghidra_query",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_ghidra_query(
        target: str, operation: Literal["functions", "strings", "pseudocode", "references"] = "functions",
        query: str = "", offset: int = 0, limit: int = 100,
    ) -> dict[str, Any]:
        """Query Ghidra's active MCP program, or import a file into a fresh Headless project."""
        return await ghidra_query(target, app_config, operation, query, offset, limit)

    @mcp.tool(name="wa_ghidra_export_c",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_ghidra_export_c(
        target: str, max_functions: int = 0, timeout_seconds: int = 10,
        output_dir: str = "reconstructed_src", functions: list[str] | None = None,
        extra_entries: list[str] | None = None,
        analysis_timeout_seconds: int | None = None, import_apis: list[str] | None = None,
        allowed_sections: list[str] | None = None, skip_high_entropy_sections: bool = False,
        seed_addresses: list[dict[str, Any] | str] | None = None,
        resume_dir: str | None = None,
    ) -> dict[str, Any]:
        """Export full (max_functions=0) or bounded Ghidra pseudocode and uncapped function inventory."""
        return await ghidra_export_c(
            target, app_config, max_functions, timeout_seconds, output_dir, functions, extra_entries,
            analysis_timeout_seconds, import_apis, allowed_sections, skip_high_entropy_sections, seed_addresses,
            resume_dir)

    @mcp.tool(name="wa_retdec_decompile",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_retdec_decompile(
        target: str,
        select_ranges: str | None = None,
        select_functions: str | None = None,
        max_preview_chars: int = 32000,
    ) -> dict[str, Any]:
        """Cross-check native decompilation into C pseudocode using Avast RetDec."""
        return await anyio.to_thread.run_sync(partial(
            retdec_decompile, target, app_config, workspace,
            select_ranges=select_ranges, select_functions=select_functions,
            max_preview_chars=max_preview_chars))

    # --- .NET, Script/Desktop & Android Mobile Engines ---

    @mcp.tool(name="wa_extract_dotnet_source",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_extract_dotnet_source(target: str) -> dict[str, Any]:
        """Decompile a .NET assembly with ilspycmd into a new workspace project."""
        return await anyio.to_thread.run_sync(extract_dotnet_source, target, app_config, workspace)

    @mcp.tool(name="wa_launch_dnspy",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_launch_dnspy(target: str) -> dict[str, Any]:
        """Open the selected assembly in a visible dnSpyEx GUI for user-controlled debugging."""
        return await anyio.to_thread.run_sync(launch_dnspy, target, app_config)

    @mcp.tool(name="wa_extract_script_app",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_extract_script_app(
        target: str, kind: Literal["auto", "asar", "pyinstaller"] = "auto",
    ) -> dict[str, Any]:
        """Extract Electron ASAR or PyInstaller resources to a fresh workspace."""
        return await anyio.to_thread.run_sync(extract_script_app, target, app_config, workspace, kind)

    @mcp.tool(name="wa_decompile_apk",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_decompile_apk(
        target: str, deobfuscate: bool = False, max_files: int = 200,
    ) -> dict[str, Any]:
        """Decompile an Android APK/DEX/AAR/JAR into readable Java source via JADX."""
        return await anyio.to_thread.run_sync(partial(
            decompile_apk_jadx, target, app_config, workspace,
            deobfuscate=deobfuscate, max_files=max_files))

    @mcp.tool(name="wa_unpack_apk_resources",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_unpack_apk_resources(
        target: str, no_src: bool = False, max_files: int = 200,
    ) -> dict[str, Any]:
        """Decode Android APK AndroidManifest.xml, resources, native libs, and smali via Apktool."""
        return await anyio.to_thread.run_sync(partial(
            unpack_apk_resources, target, app_config, workspace,
            no_src=no_src, max_files=max_files))

    # --- Dynamic Debugging, Emulation, Symbolic Execution, DBA & Devirtualization ---

    @mcp.tool(name="wa_x64dbg_bridge", annotations={"readOnlyHint": True})
    async def wa_x64dbg_bridge(
        operation: Literal["status", "registers", "memory"] = "status",
        address: str | None = None, size: int = 256,
        debugger: Literal["x32dbg", "x64dbg"] = "x64dbg",
    ) -> dict[str, Any]:
        """Read x64dbg active-process status, registers or bounded memory over local MCP."""
        return await x64dbg_bridge(app_config, operation, address, size, debugger)

    @mcp.tool(name="wa_memory_dump",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_memory_dump(
        pid: int | None = None, process_name: str | None = None,
        architecture: Literal["auto", "x86", "x64"] = "auto",
        import_mode: int = 3, dump_mode: int = 3, execute: bool = True,
    ) -> dict[str, Any]:
        """Dump an already-running authorized process with pe-sieve."""
        return await anyio.to_thread.run_sync(partial(
            memory_dump, app_config, workspace, pid=pid, process_name=process_name,
            architecture=architecture, import_mode=import_mode, dump_mode=dump_mode, execute=execute))

    @mcp.tool(name="wa_frida_trace",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_frida_trace(
        pid: int | None = None, process_name: str | None = None,
        preset: Literal["loader_trust", "graphics_capture", "ui_automation", "network_io",
                        "api_boundary", "dll_loader", "graphics_net"] = "loader_trust",
        duration: float = 5.0, execute: bool = False, max_events: int = 5000,
    ) -> dict[str, Any]:
        """Generate observational Frida hooks, optionally attach for a bounded window."""
        return await anyio.to_thread.run_sync(partial(
            frida_trace, app_config, workspace, pid=pid, process_name=process_name,
            preset=preset, duration=duration, execute=execute, max_events=max_events))

    @mcp.tool(name="wa_emulate_slice",
              annotations={"readOnlyHint": True, "destructiveHint": False})
    async def wa_emulate_slice(
        target: str, start_rva: str, end_rva: str | None = None,
        registers: dict[str, int] | None = None, max_steps: int = 10000,
        memory: list[dict[str, Any]] | None = None, read_back: list[dict[str, Any]] | None = None,
        windows_environment: bool = True, trace: bool = False,
        execution_scope: Literal["slice", "module"] = "slice",
    ) -> dict[str, Any]:
        """Emulate a bounded x86/x64 PE byte range with Unicorn and Capstone."""
        return await anyio.to_thread.run_sync(partial(
            emulate_slice, target, start_rva, end_rva,
            registers=registers, max_steps=max_steps, memory=memory, read_back=read_back, config=app_config,
            windows_environment=windows_environment, trace=trace, execution_scope=execution_scope))

    @mcp.tool(name="wa_symbolic_analyze", annotations={"readOnlyHint": True})
    async def wa_symbolic_analyze(
        target: str,
        mode: Literal["info", "cfg", "explore"] = "info",
        start_addr: str | None = None,
        find_addrs: list[str] | None = None,
        avoid_addrs: list[str] | None = None,
        stdin_bytes: int = 32,
        max_steps: int = 500,
        max_functions: int = 200,
    ) -> dict[str, Any]:
        """Perform symbolic execution, path solving, and CFGFast recovery via angr."""
        return await anyio.to_thread.run_sync(partial(
            symbolic_analyze, target, mode=mode, start_addr=start_addr,
            find_addrs=find_addrs, avoid_addrs=avoid_addrs, stdin_bytes=stdin_bytes,
            max_steps=max_steps, max_functions=max_functions))

    @mcp.tool(name="wa_triton_analyze", annotations={"readOnlyHint": True})
    async def wa_triton_analyze(
        target: str | None = None,
        hex_bytes: str | None = None,
        arch: Literal["auto", "x86", "x64", "arm", "arm64"] = "auto",
        rva: str | None = None,
        size: int = 128,
        max_instructions: int = 64,
        concrete_registers: dict[str, int] | None = None,
        symbolize_registers: list[str] | None = None,
        taint_registers: list[str] | None = None,
        simplify_registers: list[str] | None = None,
    ) -> dict[str, Any]:
        """Run Triton dynamic binary analysis: symbolic AST slicing, taint propagation, and simplification."""
        return await anyio.to_thread.run_sync(partial(
            triton_analyze, target=target, hex_bytes=hex_bytes, arch=arch, rva=rva,
            size=size, max_instructions=max_instructions, concrete_registers=concrete_registers,
            symbolize_registers=symbolize_registers, taint_registers=taint_registers,
            simplify_registers=simplify_registers))

    @mcp.tool(name="wa_pcode_z3_simplify",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_pcode_z3_simplify(
        target: str, start_rva: str, max_ops: int = 2048, timeout_seconds: int = 30,
        claims: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Export selected x86/x64 high P-code without auto-analysis; simplify pure dependency slices."""
        return await anyio.to_thread.run_sync(partial(
            pcode_z3_simplify, target, start_rva, app_config, max_ops, timeout_seconds, claims))

    @mcp.tool(name="wa_vmp_unpack",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_vmp_unpack(
        target: str | None = None, pid: int | None = None, process_name: str | None = None,
        execute: bool = False,
        backend: Literal["auto", "static_vmpstatic", "static_lzma", "emu_sogen",
                         "emu_vmp310", "runtime_pesieve"] = "auto",
    ) -> dict[str, Any]:
        """Select reviewed static decompression, x64 sogen, or an existing-process dump."""
        return await anyio.to_thread.run_sync(partial(
            vmp_unpack, app_config, workspace, target=target, pid=pid,
            process_name=process_name, execute=execute, backend=backend))

    @mcp.tool(name="wa_vmp_devirt",
              annotations={"readOnlyHint": False, "destructiveHint": False})
    async def wa_vmp_devirt(
        target: str, start_rva: str | None = None,
        backend: Literal["auto", "de4vmp", "vmplift", "mergen", "vmp_devirt", "thresh"] = "auto",
        execute: bool = False,
        registers: dict[str, int] | None = None, memory: list[dict[str, Any]] | None = None,
        max_steps: int = 50000,
    ) -> dict[str, Any]:
        """Route .NET/x64 to reviewed external CLIs; native x86 to bounded P-code/API workflow."""
        return await anyio.to_thread.run_sync(
            vmp_devirt, target, app_config, workspace, start_rva, backend, execute, registers, memory, max_steps)

    register_skills(mcp, app_config.root / "skills")
    return mcp


def run_server(
    transport: str = "stdio", host: str = "127.0.0.1", port: int = 8765,
    config: AppConfig | None = None,
) -> None:
    """Start a foreground stdio/SSE transport; diagnostics go to stderr."""
    server = create_server(config)
    kwargs: dict[str, Any] = {"transport": transport, "show_banner": False}
    if transport == "sse":
        kwargs.update(host=host, port=port)
    server.run(**kwargs)
