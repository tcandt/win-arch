"""Validated configuration and external portable application paths."""

from __future__ import annotations

import math
import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

DEFAULT_TOOLS = {
    "diec": "tools/diec/diec.exe",
    "ilspycmd": "tools/ilspycmd/ilspycmd.exe",
    "dnspy": "tools/dnSpyEx/dnSpy.exe",
    "asar": "tools/asar/node_modules/.bin/asar.cmd",
    "pyinstxtractor": "tools/pyinstxtractor/pyinstxtractor.py",
    "ghidra_headless": "tools/ghidra/support/analyzeHeadless.bat",
    "pe_sieve32": "tools/pe-sieve/pe-sieve32.exe",
    "pe_sieve64": "tools/pe-sieve/pe-sieve64.exe",
    "tiny_tracer": "tools/tiny-tracer",
    "novmp": "tools/novmp/NoVmp.exe",
    "frida": "tools/frida-cli/Scripts/frida.exe",
    "emulator_worker": "tools/winarch-emulator.exe",
    "de4vmp": "tools/de4vmp/de4vmp/bin/Release/net7.0/de4vmp.exe",
    "vmpunpack": "tools/vmpunpack/vmpunpack/vmpunpack.py",
    "sogen": "tools/vmpunpack/sogen/analyzer.exe",
    "sogen_root": "tools/vmpunpack/emu_root/root",
    "vmpstatic": "tools/vmpstatic/vmpstatic.exe",
    "static_lzma": "tools/vmp-unpacker-cpp/static-lzma.exe",
    "vmp310_reference": "tools/vmp310-dumper/vmp_emulator.py",
    "vmplift_path": "tools/VMPLift/vmp-lift.exe",
    "mergen_path": "tools/Mergen/lifter.exe",
    "vmp_devirt_path": "tools/vmp-devirt/target/release/devirt.exe",
    "thresh_path": "tools/thresh/build/Release/thresh.exe",
    "capa": "tools/capa/capa.exe",
    "floss": "tools/floss/floss.exe",
    "rizin": "tools/rizin/bin/rizin.exe",
    "retdec": "tools/retdec/bin/retdec-decompiler.exe",
    "jadx": "tools/jadx/bin/jadx.bat",
    "apktool": "tools/apktool/apktool.jar",
    "resource_hacker": "tools/resource_hacker/ResourceHacker.exe",
}
DEFAULT_MAPPINGS = {
    "ghidra": {
        "functions": {"name": "list_functions", "arguments": {
            "offset": "$offset", "limit": "$limit", "filter": "$query"}},
        "strings": {"name": "list_strings", "arguments": {
            "offset": "$offset", "limit": "$limit", "filter": "$query"}},
        "pseudocode": {"name": "decompile_function_by_address", "arguments": {"address": "$query"}},
    },
    "x64dbg": {
        "status": {"name": "GetDebugState", "arguments": {}},
        "registers": {"name": "GetAllRegisters", "arguments": {}},
        "memory": {"name": "ReadMemory", "arguments": {"address": "$address", "size": "$size"}},
    },
}
DEFAULT_MAPPINGS["x32dbg"] = DEFAULT_MAPPINGS["x64dbg"]


class ConfigError(ValueError):
    """A configuration file contains invalid values."""


def get_app_root() -> Path:
    """Find external config/tools beside the exe, in a source checkout, or in cwd."""
    if os.getenv("WINARCH_ROOT"):
        return Path(os.environ["WINARCH_ROOT"]).expanduser().resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    for candidate in Path(__file__).resolve().parents:
        if (candidate / "pyproject.toml").is_file():
            return candidate
    return Path.cwd().resolve()


def bundled_path(*parts: str) -> Path:
    """Resolve small support resources; never resolve tools inside _MEIPASS."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS).joinpath("winarch_mcp", *parts)
    return Path(__file__).resolve().parent.joinpath(*parts)


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(k, str) for k in value):
        raise ConfigError(f"{label} must be a mapping with string keys.")
    return value


def _positive_number(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (float, int)):
        raise ConfigError(f"{label} must be a positive number.")
    if not math.isfinite(value) or value <= 0:
        raise ConfigError(f"{label} must be finite and positive.")
    return float(value)


def _path(value: Any, root: Path, label: str) -> Path:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ConfigError(f"{label} must be a non-empty path.")
    expanded = Path(os.path.expandvars(value)).expanduser()
    return (expanded if expanded.is_absolute() else root / expanded).resolve()


@dataclass(slots=True)
class ServiceConfig:
    url: str = ""
    timeout: float = 30
    backend: str = "mcp"
    transport: str = "http"
    token_env: str = ""
    tools: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass(slots=True)
class AppConfig:
    root: Path
    workspace_dir: Path
    tools: dict[str, Path] = field(default_factory=dict)
    services: dict[str, ServiceConfig] = field(default_factory=dict)
    config_path: Path | None = None
    python_command: str = ""
    process_timeout: float = 300
    headless_timeout: float = 600

    def tool_path(self, name: str) -> Path:
        return self.tools.get(name, self.root / DEFAULT_TOOLS.get(name, f"tools/{name}"))

    def service(self, name: str) -> ServiceConfig:
        return self.services.get(name, ServiceConfig(tools=DEFAULT_MAPPINGS.get(name, {})))

    def python_executable(self) -> str | None:
        if self.python_command:
            candidate = Path(os.path.expandvars(self.python_command)).expanduser()
            if candidate.is_absolute() or candidate.parent != Path("."):
                path = candidate if candidate.is_absolute() else self.root / candidate
                return str(path.resolve()) if path.is_file() else None
            return shutil.which(self.python_command)
        if not getattr(sys, "frozen", False):
            return sys.executable
        return shutil.which("python")


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load YAML, validate types, and anchor paths to the selected config directory."""
    selected = path or os.getenv("WINARCH_CONFIG")
    config_path = Path(selected).expanduser().resolve() if selected else get_app_root() / "config.yaml"
    if not config_path.is_file():
        raise ConfigError(f"Configuration file not found: {config_path}. Use --config or WINARCH_ROOT.")
    root = config_path.parent
    try:
        raw = _mapping(yaml.safe_load(config_path.read_text(encoding="utf-8-sig")), "config")
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"Cannot read {config_path}: {exc}") from exc
    tool_values = {**DEFAULT_TOOLS, **_mapping(raw.get("tools", {}), "tools")}
    tools = {name: _path(value, root, f"tools.{name}") for name, value in tool_values.items()}
    services: dict[str, ServiceConfig] = {}
    for name, value in _mapping(raw.get("services", {}), "services").items():
        item = _mapping(value, f"services.{name}")
        backend = item.get("backend", "mcp")
        transport = item.get("transport", "http")
        if not isinstance(backend, str) or backend not in {"mcp", "headless"} or (
                backend == "headless" and name != "ghidra"):
            raise ConfigError(f"services.{name}.backend must be mcp (or headless for Ghidra).")
        if not isinstance(transport, str) or transport not in {"http", "sse"}:
            raise ConfigError(f"services.{name}.transport must be http or sse.")
        url = item.get("url", "")
        if not isinstance(url, str):
            raise ConfigError(f"services.{name}.url must be a string.")
        if backend == "mcp":
            try:
                parsed = urlsplit(url)
                if (parsed.scheme not in {"http", "https"} or parsed.hostname not in
                        {"127.0.0.1", "localhost", "::1"} or parsed.username or parsed.password
                        or parsed.query or parsed.fragment):
                    raise ValueError("Use a loopback HTTP(S) URL without credentials, query, or fragment.")
                _ = parsed.port
            except ValueError as exc:
                raise ConfigError(f"Invalid services.{name}.url: {exc}") from exc
        token_env = item.get("token_env", "")
        if not isinstance(token_env, str):
            raise ConfigError(f"services.{name}.token_env must be an environment variable name.")
        mappings = {**DEFAULT_MAPPINGS.get(name, {}), **_mapping(
            item.get("tools", {}), f"services.{name}.tools")}
        for operation, binding in mappings.items():
            binding = _mapping(binding, f"{name}.{operation}")
            if not isinstance(binding.get("name"), str) or not binding["name"].strip():
                raise ConfigError(f"{name}.{operation}.name must name an upstream MCP tool.")
            _mapping(binding.get("arguments", {}), f"{name}.{operation}.arguments")
        services[name] = ServiceConfig(
            url=url, backend=backend, transport=transport, token_env=token_env,
            tools=mappings, timeout=_positive_number(item.get("timeout", 30), f"{name}.timeout"))
    python_command = raw.get("python_executable", "")
    if not isinstance(python_command, str):
        raise ConfigError("python_executable must be a command or path.")
    return AppConfig(
        root=root, config_path=config_path,
        workspace_dir=_path(raw.get("workspace_dir", "workspace"), root, "workspace_dir"),
        tools=tools, services=services, python_command=python_command,
        process_timeout=_positive_number(raw.get("process_timeout", 300), "process_timeout"),
        headless_timeout=_positive_number(raw.get("headless_timeout", 600), "headless_timeout"))
