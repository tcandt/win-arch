"""Check local readiness and give explicit portable installation instructions."""

from __future__ import annotations

import importlib.metadata
from typing import Any

from .config import AppConfig

GUIDANCE = {
    "diec": {
        "label": "Detect It Easy CLI",
        "source": "https://github.com/horsicq/DIE-engine/releases",
        "instructions": "Extract the Windows portable release to tools/diec; retain its signature database.",
    },
    "ilspycmd": {
        "label": "ILSpy command line",
        "source": "https://github.com/icsharpcode/ILSpy",
        "instructions": "Install the .NET SDK, then: dotnet tool install ilspycmd --tool-path tools/ilspycmd",
    },
    "dnspy": {
        "label": "dnSpyEx GUI",
        "source": "https://github.com/dnSpyEx/dnSpy/releases",
        "instructions": "Extract dnSpyEx to tools/dnSpyEx and point config.yaml at its dnSpy.exe.",
    },
    "asar": {
        "label": "Electron ASAR",
        "source": "https://github.com/electron/asar",
        "instructions": "Install Node.js, then: npm install --prefix tools/asar @electron/asar",
    },
    "pyinstxtractor": {
        "label": "PyInstaller extractor",
        "source": "https://github.com/extremecoders-re/pyinstxtractor",
        "instructions": "Save pyinstxtractor.py under tools/pyinstxtractor. Configure python_executable "
                        "to match the target Python version for bytecode extraction.",
    },
    "ghidra_headless": {
        "label": "Ghidra Headless",
        "source": "https://github.com/NationalSecurityAgency/ghidra/releases",
        "instructions": "Extract Ghidra under tools/ghidra (or change config); install the JDK required "
                        "by that release. Select services.ghidra.backend: headless to use it.",
    },
    "jdk21": {
        "label": "Temurin JDK 21",
        "source": "https://github.com/adoptium/temurin21-binaries/releases",
        "instructions": "Extract the Windows x64 JDK into tools/jdk.",
    },
    "ghidra_java": {
        "label": "Ghidra-compatible portable Java",
        "source": "https://github.com/adoptium/temurin25-binaries/releases",
        "instructions": "Ghidra 12.2 requires JDK 25; extract it into tools/jdk25.",
    },
    "x32dbg": {
        "label": "x32dbg debugger",
        "source": "https://github.com/x64dbg/x64dbg/releases",
        "instructions": "Extract the debugger snapshot into tools/x64dbg.",
    },
    "x64dbg": {
        "label": "x64dbg debugger",
        "source": "https://github.com/x64dbg/x64dbg/releases",
        "instructions": "Use release/x64/x64dbg.exe for 64-bit targets.",
    },
    "x32dbg_mcp": {
        "label": "x32dbg MCP plugin",
        "source": "https://github.com/duty1g/x64dbg-mcp-server/releases",
        "instructions": "Copy the .dp32 plugin into release/x32/plugins. Default port: 9095.",
    },
    "x64dbg_mcp": {
        "label": "x64dbg MCP plugin",
        "source": "https://github.com/duty1g/x64dbg-mcp-server/releases",
        "instructions": "Copy the .dp64 plugin into release/x64/plugins. Default port: 9094.",
    },
    "pe_sieve32": {
        "label": "pe-sieve 32-bit",
        "source": "https://github.com/hasherezade/pe-sieve/releases",
        "instructions": "Place pe-sieve32.exe under tools/pe-sieve. Use only on an authorized running process.",
    },
    "pe_sieve64": {
        "label": "pe-sieve 64-bit",
        "source": "https://github.com/hasherezade/pe-sieve/releases",
        "instructions": "Place pe-sieve64.exe under tools/pe-sieve. Use only on an authorized running process.",
    },
    "tiny_tracer": {
        "label": "TinyTracer source",
        "source": "https://github.com/hasherezade/tiny_tracer",
        "instructions": "Clone the source under tools/tiny-tracer; building requires Intel PIN and its supported toolchain.",
    },
    "novmp": {
        "label": "NoVmp reference binary",
        "source": "https://github.com/can1357/NoVmp/releases",
        "instructions": "Keep the reference binary under tools/novmp. Do not apply it to protected software without authorization.",
    },
    "frida": {
        "label": "Frida CLI",
        "source": "https://pypi.org/project/frida-tools/",
        "instructions": "frida-tools uses its own tools/frida-cli environment; the adapter uses frida in the server environment.",
    },
    "emulator_worker": {
        "label": "Isolated Unicorn CPU worker",
        "source": "local build_exe.bat",
        "instructions": "Build tools/winarch-emulator.exe. Its JIT-compatible bootloader is separate from the CFG-enabled server.",
    },
    "capa": {
        "label": "FLARE capa capability detector",
        "source": "https://github.com/mandiant/capa/releases",
        "instructions": "Run scripts/install_all_engines.ps1 -Suite Static or extract capa-*-windows.zip to tools/capa.",
    },
    "floss": {
        "label": "FLARE FLOSS string extractor",
        "source": "https://github.com/mandiant/flare-floss/releases",
        "instructions": "Run scripts/install_all_engines.ps1 -Suite Static or extract floss-*-windows.zip to tools/floss.",
    },
    "rizin": {
        "label": "Rizin independent analysis engine",
        "source": "https://github.com/rizinorg/rizin/releases",
        "instructions": "Run scripts/install_all_engines.ps1 -Suite Static or extract rizin-windows-static-*.zip to tools/rizin.",
    },
    "retdec": {
        "label": "Avast RetDec cross-check decompiler",
        "source": "https://github.com/avast/retdec/releases",
        "instructions": "Run scripts/install_all_engines.ps1 -Suite Decompilers or extract RetDec-*-Windows-Release.7z to tools/retdec.",
    },
    "jadx": {
        "label": "JADX Android DEX/APK decompiler",
        "source": "https://github.com/skylot/jadx/releases",
        "instructions": "Run scripts/install_all_engines.ps1 -Suite Android or extract jadx-*.zip to tools/jadx.",
    },
    "apktool": {
        "label": "Apktool Android resource & smali decoder",
        "source": "https://github.com/iBotPeaches/Apktool/releases",
        "instructions": "Run scripts/install_all_engines.ps1 -Suite Android or place apktool.jar under tools/apktool.",
    },
    "resource_hacker": {
        "label": "Resource Hacker CLI (optional proprietary fallback)",
        "source": "https://www.angusj.com/resourcehacker/",
        "instructions": "Optional: built-in pefile resource extractor works without it. For ResourceHacker CLI, place ResourceHacker.exe under tools/resource_hacker.",
    },
}


def check_tools(config: AppConfig) -> dict[str, Any]:
    """Report file readiness without launching targets or contacting debugger services."""
    tools = {
        name: {"label": GUIDANCE.get(name, {}).get("label", name),
               "path": str(path), "exists": path.is_file() or path.is_dir()}
        for name, path in config.tools.items()
    }
    dependencies: dict[str, str | None] = {}
    for name in [
        "fastmcp", "pefile", "pyyaml", "httpx", "click", "rich",
        "frida", "capstone", "unicorn", "qiling", "psutil", "z3-solver",
        "lief", "yara-x", "angr", "triton-library",
    ]:
        try:
            dependencies[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            dependencies[name] = None
    return {
        "all_tools_present": all(tool["exists"] for tool in tools.values()),
        "tools": tools, "dependencies": dependencies,
        "python_for_scripts": config.python_executable(),
        "services": {name: {"url": item.url, "transport": item.transport, "backend": item.backend,
                            "status": "not_probed"} for name, item in config.services.items()},
        "message": "Optional missing tools disable only their adapter. A file's presence does not "
                   "verify its runtime prerequisites (.NET, Node.js, JDK, or tool databases).",
    }


def setup_guidance(config: AppConfig, tool: str | None = None) -> dict[str, Any]:
    """Prepare folders and give guidance, without silently downloading executables."""
    if tool and tool not in GUIDANCE:
        raise ValueError(f"Unknown tool '{tool}'; choose from: {', '.join(GUIDANCE)}.")
    (config.root / "tools").mkdir(parents=True, exist_ok=True)
    config.workspace_dir.mkdir(parents=True, exist_ok=True)
    return {
        "config_file": str(config.config_path), "tools_dir": str(config.root / "tools"),
        "install": {name: {**item, "configured_path": str(config.tool_path(name))}
                    for name, item in GUIDANCE.items() if not tool or name == tool},
        "checks": check_tools(config),
    }
