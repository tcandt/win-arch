"""Architecture-aware memory/static unpack orchestration; no target auto-launch."""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pefile

from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, run_command, target_file
from .mem_dump import memory_dump


def pe_kind(path: Path) -> dict:
    with pefile.PE(str(path), fast_load=True) as pe:
        machine = pe.FILE_HEADER.Machine
        arch = {0x14C: "x86", 0x8664: "x64"}.get(machine, "unsupported")
        managed = len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14 and bool(
            pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress)
        return {"architecture": arch, "managed": managed,
                "image_base": pe.OPTIONAL_HEADER.ImageBase}


def vmp_unpack(config: AppConfig, workspace: WorkspaceManager, *,
               target: str | None = None, pid: int | None = None,
               process_name: str | None = None, execute: bool = False,
               backend: str = "auto") -> dict[str, Any]:
    try:
        if backend not in {"auto", "static_vmpstatic", "static_lzma", "emu_sogen",
                           "emu_vmp310", "runtime_pesieve"}:
            raise ValueError("Unknown unpack backend.")
        if sum([bool(target), pid is not None, bool(process_name)]) != 1:
            raise ValueError("Provide exactly one target, pid or process_name")
        if not target:
            if backend not in {"auto", "runtime_pesieve"}:
                raise ValueError("Static/emulator backends require a target file.")
            return memory_dump(config, workspace, pid=pid, process_name=process_name,
                               import_mode=3, dump_mode=3, execute=execute)
        path = target_file(target)
        kind = pe_kind(path)
        if backend == "runtime_pesieve":
            raise ValueError("runtime_pesieve requires an existing PID or process_name; target is never launched.")
        if backend in {"static_vmpstatic", "static_lzma"}:
            return static_unpack(config, workspace, path, kind, backend, execute)
        if backend == "emu_vmp310":
            return failure("unsupported_static_target" if kind["architecture"] != "x64" else "backend_not_enabled",
                           "Upstream is x64/Qiling only and includes environment-check overrides; "
                           "it is retained for reference, not executed by this adapter.",
                           target=str(path), backend=backend, **kind, executed=False)
        if kind["architecture"] != "x64" or kind["managed"]:
            return failure("unsupported_static_target",
                           "Static vmpunpack supports native x64 only. Use an existing-process pe-sieve dump.",
                           target=str(path), **kind,
                           next_tool="wa_memory_dump", executed=False)
        script = config.tool_path("vmpunpack")
        engine = config.tool_path("sogen")
        root = config.tool_path("sogen_root")
        python = config.python_executable()
        missing = [str(p) for p in [script, engine] if not p.is_file()]
        missing += [str(root / sub) for sub in ["registry", "filesys"] if not (root / sub).is_dir()]
        if not python:
            missing.append("Python 3.8+ interpreter (python_executable)")
        if missing:
            return failure("prerequisites_missing", "vmpunpack engine/root/interpreter incomplete",
                           missing=missing, guidance="Run tools/vmpunpack/setup.cmd then setup.cmd --check.",
                           executed=False)
        run = workspace.new_run(path, "vmpunpack")
        # Upstream may clear output and mutate its emulation root; give it fresh owned paths.
        copied = run / path.name
        shutil.copy2(path, copied)
        emuroot = run / "emuroot"
        command = [python, str(script), str(copied), "-o", str(run / "unpacked"),
                   "--sogen", str(engine.parent), "--emuroot", str(emuroot),
                   "--timeout", str(int(config.process_timeout))]
        result = {"ok": True, "available": True, "executed": False, "backend": "emu_sogen",
                  "target": str(path), "sha256": file_sha256(path), **kind,
                  "command": command, "run_dir": str(run),
                  "limitations": ["OEP is a heuristic; VM bytecode remains virtualized.",
                                  "Reconstructed imports may contain emulator addresses.",
                                  "Upstream uses shared C:\\dumps with its own serialization lock."]}
        if execute:
            # The upstream engine expects emuroot/root; configured root names that inner directory.
            shutil.copytree(root, emuroot / "root")
            result.update(run_command(command, timeout=config.process_timeout + 30,
                                      cwd=run, logs_dir=run))
            result["executed"] = True
            images = list((run / "unpacked").glob("*.unpacked.exe"))
            result["images"] = [{"path": str(p), "sha256": file_sha256(p)} for p in images]
            if result["ok"] and not images:
                result.update(ok=False, error={"code": "output_missing",
                                               "message": "No reconstructed PE was published."})
        workspace.write_json(run / "result.json", result)
        return result
    except (OSError, ValueError, pefile.PEFormatError) as exc:
        return failure("unpack_error", str(exc))


def static_unpack(config, workspace, path, kind, backend, execute):
    """Only run reviewed byte-parsing tools on fresh copies; never load target code."""
    if kind["managed"] or kind["architecture"] not in {"x86", "x64"}:
        return failure("unsupported_static_target", "Require a native x86/x64 PE.",
                       backend=backend, executed=False, **kind)
    run = workspace.new_run(path, backend)
    copied, output = run / path.name, run / (path.stem + ".static.dll")
    shutil.copy2(path, copied)
    tool = config.tool_path("vmpstatic" if backend == "static_vmpstatic" else "static_lzma")
    result = {"ok": True, "available": tool.is_file(), "executed": False, "backend": backend,
              "target": str(path), "sha256": file_sha256(path), "input_copy": str(copied),
              "run_dir": str(run), "output": str(output), **kind,
              "command": [str(tool), str(copied), str(output)],
              "limitations": ["Static decompression does not devirtualize protected functions.",
                              "IAT reconstruction is not performed; OEP may remain heuristic.",
                              "A produced PE does not establish complete unpacking or runnable equivalence."]}
    result["unpack_status"] = "not_established"
    if not tool.is_file():
        result.update(ok=False, error={"code": "prerequisites_missing",
                                       "message": "Build the reviewed static backend first."})
    elif execute:
        result.update(run_command(result["command"], timeout=min(config.process_timeout, 120),
                                  cwd=run, logs_dir=run))
        result["executed"] = True
        if output.is_file():
            try:
                with pefile.PE(str(output), fast_load=True) as pe:
                    result["image"] = {"path": str(output), "sha256": file_sha256(output),
                                       "machine": hex(pe.FILE_HEADER.Machine),
                                       "sections": pe.FILE_HEADER.NumberOfSections}
                    if pe_kind(output)["architecture"] != kind["architecture"]:
                        raise ValueError("Output architecture differs from input.")
                    if pe.OPTIONAL_HEADER.SizeOfImage > 128 * 1024 * 1024:
                        raise ValueError("Output image exceeds 128 MiB inspection budget.")
                    with pefile.PE(str(path), fast_load=True) as original:
                        if original.OPTIONAL_HEADER.SizeOfImage > 128 * 1024 * 1024:
                            raise ValueError("Input image exceeds 128 MiB inspection budget.")
                        before, after = original.get_memory_mapped_image(), pe.get_memory_mapped_image()
                        changed = []
                        for section in original.sections:
                            start = section.VirtualAddress
                            size = section.Misc_VirtualSize or section.SizeOfRawData
                            if before[start:start + size].ljust(size, b"\0") != after[start:start + size].ljust(size, b"\0"):
                                changed.append(section.Name.rstrip(b"\0").decode("ascii", "replace"))
                        result["changed_sections"] = changed
                        result["transformation"] = "section_content_changed" if changed else "layout_or_headers_only"
            except (ValueError, pefile.PEFormatError) as exc:
                result.update(ok=False, error={"code": "invalid_output", "message": str(exc)})
        elif result["ok"]:
            result.update(ok=False, error={"code": "output_missing", "message": "No PE was produced."})
        if file_sha256(path) != result["sha256"]:
            result.update(ok=False, error={"code": "original_changed", "message": "Original hash changed."})
    workspace.write_json(run / "result.json", result)
    return result
