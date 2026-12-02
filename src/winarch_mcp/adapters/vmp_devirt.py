"""Reviewed external CLI contracts and graceful architecture/build routing."""
from __future__ import annotations

import gzip
import json
import shutil
from pathlib import Path
from typing import Any

import pefile

from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, run_command, target_file
from .vmp_unpack import pe_kind

BUILD_GUIDANCE = {
    "de4vmp": ("tools/de4vmp: install a .NET SDK (none currently detected); "
               "dotnet build -c Release. Upstream targets net7.0 and waits on Console.ReadKey; "
               "a noninteractive console frontend is recommended for reliable unattended execution."),
    "vmplift": ("tools/_repos_ref/VMPLift: C++ sources require Unicorn, Capstone and nlohmann/json. "
                "This checkout has no CMakeLists.txt/project/build recipe. Supply a reviewed local "
                "build as tools/VMPLift/vmp-lift.exe; CLI contract is in main.cpp."),
    "mergen": ("tools/_repos_ref/Mergen/docs/BUILDING.md: MSVC, Ninja, clang-cl, LLVM18 "
               "(LLVM_DIR), Cargo; run scripts/dev/configure_iced.cmd then "
               "scripts/dev/build_iced.cmd; set tools.mergen_path to build_iced/lifter.exe."),
    "vmp_devirt": ("tools/_repos_ref/vmp-devirt: cargo build --release; optional LLVM22/Remill "
                   "for later stages. CLI exposes scan/mine/handlers/brighten and requires trace "
                   "artifacts; no one-shot PE-to-C command exists in this checkout."),
    "thresh": ("tools/_repos_ref/thresh: CMake>=3.24, MSVC C++23 and VTIL dependencies; "
               "cmake -S . -B build; cmake --build build --config Release. Upstream main.cpp "
               "uses hardcoded paths and no CLI arguments; add/review a CLI before automation."),
}


def collect_outputs(run: Path) -> list[dict]:
    """Keep original IR/C bytes, gzip losslessly, and return bounded previews."""
    outputs = []
    for path in sorted(run.rglob("*")):
        if path.is_symlink() or not path.is_file() or path.suffix.lower() not in {".c", ".ll"}:
            continue
        if not path.resolve().is_relative_to(run.resolve()):
            continue
        if len(outputs) >= 32:
            break
        archive = path.with_suffix(path.suffix + ".gz")
        with path.open("rb") as source, archive.open("wb") as dest:
            with gzip.GzipFile(filename="", fileobj=dest, mode="wb", mtime=0) as compressor:
                shutil.copyfileobj(source, compressor, 1024 * 1024)
        with path.open("rb") as source:
            preview = source.read(4097)
        outputs.append({"path": str(path), "sha256": file_sha256(path),
                        "bytes": path.stat().st_size, "gzip": str(archive),
                        "gzip_sha256": file_sha256(archive),
                        "preview": preview[:4096].decode("utf8", "replace"),
                        "preview_truncated": len(preview) > 4096})
    return outputs


def vmp_devirt(target: str, config: AppConfig, workspace: WorkspaceManager,
               start_rva: str | None = None, backend: str = "auto",
               execute: bool = False, registers: dict[str, int] | None = None,
               memory: list[dict] | None = None, max_steps: int = 50000) -> dict[str, Any]:
    try:
        if backend not in {"auto", *BUILD_GUIDANCE}:
            raise ValueError("Unknown backend")
        path = target_file(target)
        kind = pe_kind(path)
        if kind["architecture"] == "unsupported":
            return failure("unsupported_architecture", "Only x86/x64 PE supported", **kind)
        if kind["architecture"] == "x86" and not kind["managed"]:
            result = {"ok": True, "available": True, "executed": False, **kind,
                    "route": "pcode_z3_frida_boundary", "target": str(path),
                    "steps": [
                        {"tool": "wa_pcode_z3_simplify", "start_rva": start_rva,
                         "condition": "selected unprotected function only"},
                        {"tool": "wa_emulate_slice", "start_rva": start_rva,
                         "condition": "bounded CPU slice; original core never Ghidra"},
                        {"tool": "wa_frida_trace", "preset": "api_boundary",
                         "condition": "existing authorized PID in guest"}],
                    "note": "Execute collects bounded native trace and lifts reached blocks; full VM recovery is not assumed."}
            if not execute:
                return result
            if start_rva is None or not 1 <= max_steps <= 50000:
                raise ValueError("x86 execution requires start_rva and max_steps 1..50000")
            from .emulator import emulate_slice
            from .pcode_z3 import lift_executed_blocks
            run = workspace.new_run(path, "x86-hybrid")
            trace = emulate_slice(str(path), start_rva, max_steps=max_steps, registers=registers,
                                  memory=memory, trace=True, execution_scope="module", config=config)
            result.update(executed=True, run_dir=str(run), trace=trace,
                          vmexit="not_established", equivalence="not_established")
            if trace.get("trace_report"):
                full_trace = json.loads(Path(trace["trace_report"]).read_text(encoding="utf8"))
                result["lift"] = lift_executed_blocks(full_trace, config, run)
                result["status"] = ("partial_native_trace_and_raw_IR"
                                    if result["lift"]["blocks_lifted"]
                                    else "partial_native_trace; lift_unavailable")
            else:
                result.update(ok=False, error=trace.get("error"))
            workspace.write_json(run / "result.json", result)
            return result
        selected = "de4vmp" if kind["managed"] else backend
        if selected == "auto":
            selected = next((name for name in ("vmplift", "mergen")
                             if config.tool_path(name + "_path").is_file()), "vmplift")
        if kind["managed"] is False and selected == "de4vmp":
            return failure("unsupported_backend", "de4vmp requires CLR metadata")
        key = "de4vmp" if selected == "de4vmp" else selected + "_path"
        tool = config.tool_path(key)
        readiness = {name: {"path": str(config.tool_path("de4vmp" if name == "de4vmp" else name + "_path")),
                            "guidance": guide}
                     for name, guide in BUILD_GUIDANCE.items()}
        if not tool.is_file():
            return failure("build_required", "No compatible built backend is available.",
                           selected=selected, **kind, backends=readiness, executed=False)
        if selected in {"vmp_devirt", "thresh"}:
            # Do not guess a command or hang on upstream's interactive/hardcoded entry point.
            return failure("cli_contract_requires_wrapper", BUILD_GUIDANCE[selected],
                           selected=selected, **kind, executed=False)
        if selected != "de4vmp" and start_rva is None:
            raise ValueError("start_rva is required for a selected native function")
        rva = int(start_rva, 16) if start_rva else 0
        if selected != "de4vmp":
            with pefile.PE(str(path), fast_load=True) as pe:
                section = pe.get_section_by_rva(rva)
                if rva < 0 or section is None or not section.Characteristics & 0x20000000:
                    raise ValueError("start_rva must lie in an executable PE section")
        run = workspace.new_run(path, "devirt")
        copy = run / path.name
        shutil.copy2(path, copy)
        va = hex(kind["image_base"] + rva)
        command = ([str(tool), "lift", str(copy), "--vmenter", va, "--max-handlers", "256",
                    "--out-dir", str(run / "lifted")] if selected == "vmplift"
                   else [str(tool), str(copy)] if selected == "de4vmp"
                   else [str(tool), str(copy), va])
        result = {"ok": True, "available": True, "executed": False, "selected": selected,
                  **kind, "command": command, "run_dir": str(run), "target": str(path),
                  "sha256": file_sha256(path), "outputs": [],
                  "equivalence": "not_established"}
        if execute:
            result.update(run_command(command, timeout=config.process_timeout, cwd=run, logs_dir=run))
            result["executed"] = True
            result["outputs"] = collect_outputs(run)
            if selected == "de4vmp":
                recovered = copy.with_name(copy.stem + "_devirtualized" + copy.suffix)
                if recovered.is_file():
                    result["outputs"].append({"path": str(recovered), "sha256": file_sha256(recovered),
                                               "kind": pe_kind(recovered)})
                result["upstream_note"] = (
                    "Upstream ends with Console.ReadKey; redirected console may fail after emitting output. "
                    "Process errors and recovered artifact identity are reported independently.")
            if result["ok"] and not result["outputs"]:
                result.update(ok=False, error={"code": "output_missing", "message": "No C/LLVM IR emitted."})
        workspace.write_json(run / "result.json", result)
        return result
    except (OSError, ValueError, pefile.PEFormatError) as exc:
        return failure("devirt_error", str(exc))
