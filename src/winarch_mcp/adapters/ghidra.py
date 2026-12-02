"""Configurable Ghidra MCP client and standalone Ghidra Headless adapter."""

from __future__ import annotations

import base64
import json
import os
import re
import tempfile
import time
import math
from collections import Counter
from pathlib import Path
from typing import Any

import anyio

from ..artifacts import validate_artifact
from ..config import AppConfig, bundled_path
from ..workspace import WorkspaceManager, file_sha256, safe_name
from .common import failure, missing_tool, run_command, target_file
from .mcp_client import call_upstream

PROTECTED_CORE_SHA256 = "129ea204671a887cd651f192631b29d7b4736ecaa09b77a6169b28bd70670726"

def headless_analysis_completed(result, stdout_log=None, stderr_log=None):
    """Read full logs: a successful export can follow an analysis timeout."""
    if not result.get("ok"):
        return None
    success = False
    complete_logs = True
    for key, path in (("stdout", stdout_log), ("stderr", stderr_log)):
        try:
            if path is None:
                raise OSError("No full log")
            with Path(path).open(encoding="utf8", errors="replace") as stream:
                for line in stream:
                    if "analysis timed out" in line.lower():
                        return False
                    success |= "report: analysis succeeded for file:" in line.lower()
        except OSError:
            complete_logs = False
            text = result.get(key, "")
            if "analysis timed out" in text.lower():
                return False
            success |= "report: analysis succeeded for file:" in text.lower()
    if not complete_logs and result.get("output_truncated"):
        return None
    return True if success else None


def prepare_section_scope(path, allowed_sections=None, skip_high_entropy_sections=False, seed_addresses=None):
    """Normalize seeds to RVAs and bind the section policy to the selected PE."""
    if allowed_sections is None and not skip_high_entropy_sections and seed_addresses is None:
        return [], []
    import pefile
    if allowed_sections is not None and (not allowed_sections or len(allowed_sections) > 32
            or any(not isinstance(s, str) or not s or len(s) > 64 for s in allowed_sections)):
        raise ValueError("allowed_sections requires 1..32 exact PE section names.")
    with pefile.PE(str(path), fast_load=True) as pe:
        if pe.OPTIONAL_HEADER.Magic != 0x10b or pe.FILE_HEADER.Machine != 0x14c:
            raise ValueError("Scoped seed export currently supports x86 PE32.")
        base = pe.OPTIONAL_HEADER.ImageBase
        policy = []
        for section in pe.sections:
            name = section.Name.rstrip(b"\0").decode("ascii", "replace")
            blob = section.get_data()[:section.Misc_VirtualSize or section.SizeOfRawData]
            ent = -sum((n/len(blob))*math.log2(n/len(blob)) for n in Counter(blob).values()) if blob else 0.0
            allowed = allowed_sections is None or name in allowed_sections
            reason = "allowed" if allowed else "not_in_allowed_sections"
            if skip_high_entropy_sections and (ent > 7.2 or name.lower().startswith((".fucker", ".vmp"))):
                allowed, reason = False, "entropy_or_protector_section_name"
            policy.append({"name": name, "rva": section.VirtualAddress,
                           "size": max(section.Misc_VirtualSize, section.SizeOfRawData),
                           "mapped_size": ((max(section.Misc_VirtualSize, section.SizeOfRawData) +
                                            pe.OPTIONAL_HEADER.SectionAlignment-1) //
                                           pe.OPTIONAL_HEADER.SectionAlignment) * pe.OPTIONAL_HEADER.SectionAlignment,
                           "entropy": ent, "allowed": allowed, "reason": reason,
                           "executable": bool(section.Characteristics & 0x20000000)})
        if seed_addresses is not None and len(seed_addresses) > 1000:
            raise ValueError("At most 1000 explicit seed addresses are allowed.")
        normalized = []
        seen = set()
        for item in seed_addresses or []:
            row = {"address": item} if isinstance(item, str) else dict(item)
            address = row.get("address")
            kind = row.get("address_kind", "va")
            if type(address) not in (str, int) or not isinstance(kind, str):
                raise ValueError("Each seed requires an integer/hex address and va/rva address_kind.")
            if isinstance(address, str) and address.lower().startswith(("rva:", "va:")):
                kind, address = address.split(":", 1)
            value = int(address, 0) if isinstance(address, str) else int(address)
            rva = value if kind.lower() == "rva" else value-base if kind.lower() == "va" else -1
            section = next((s for s in policy if s["rva"] <= rva < s["rva"]+s["size"]), None)
            if section is None or not section["allowed"] or not section["executable"]:
                raise ValueError(f"Seed is outside allowed executable sections: {address}")
            if rva in seen:
                continue
            seen.add(rva)
            normalized.append({"rva": rva, "name": str(row.get("name", f"wa_seed_{rva:x}"))[:160],
                               "class_name": str(row.get("class_name") or "")[:160],
                               "subsystem": str(row.get("subsystem", "seeded_logic"))[:80],
                               "evidence": row.get("evidence", []),
                               "create_function": bool(row.get("create_function", True))})
        return policy, normalized


def ghidra_release_version(launcher: Path) -> str:
    """Read Ghidra application.version from application.properties."""
    props = launcher.parent.parent / "Ghidra" / "application.properties"
    if props.is_file():
        m = re.search(r"(?m)^application\.version=(.+)$", props.read_text(encoding="utf-8", errors="replace"))
        if m:
            return m.group(1).strip()
    return "unknown"


def java_release_version(java_home: str | None) -> str:
    """Read JAVA_VERSION from portable JDK release file."""
    if not java_home:
        return "unknown"
    rel = Path(java_home) / "release"
    if rel.is_file():
        m = re.search(r'JAVA_VERSION="([^"]+)"', rel.read_text(encoding="utf-8", errors="replace"))
        if m:
            return m.group(1).strip()
    return "unknown"


def java_environment(
    config: AppConfig, launcher: Path, state_dir: Path | None = None,
) -> dict[str, str] | None:
    """Choose a compatible portable JDK without modifying the server environment."""
    properties = launcher.parent.parent / "Ghidra" / "application.properties"
    minimum = 21
    if properties.is_file():
        match = re.search(r"(?m)^application\.java\.min=(\d+)",
                          properties.read_text(encoding="utf-8"))
        if match:
            minimum = int(match.group(1))
    configured = config.tools.get("ghidra_java")
    candidates = ([configured.parent.parent] if configured else []) + [
        config.root / "tools" / f"jdk{minimum}", config.root / "tools" / "jdk"]
    if os.getenv("JAVA_HOME"):
        candidates.append(Path(os.environ["JAVA_HOME"]))
    for home in candidates:
        java = home / "bin" / ("java.exe" if os.name == "nt" else "java")
        release = home / "release"
        if not java.is_file() or not release.is_file():
            continue
        version = re.search(r'JAVA_VERSION="(\d+)', release.read_text(encoding="utf-8"))
        if version and int(version.group(1)) >= minimum:
            # OSGi caches can retain failed bundles after interrupted compilation.
            # Callers isolate each Headless invocation alongside its other evidence.
            state = state_dir or config.workspace_dir / ".ghidra-state"
            for folder in ["roaming", "local", "profile"]:
                (state / folder).mkdir(parents=True, exist_ok=True)
            return {"JAVA_HOME": str(home.resolve()),
                    "PATH": str(home.resolve() / "bin") + os.pathsep + os.environ.get("PATH", ""),
                    "APPDATA": str(state / "roaming"), "LOCALAPPDATA": str(state / "local"),
                    "USERPROFILE": str(state / "profile")}
    return None


def _headless(
    target: str, config: AppConfig, operation: str, query: str, offset: int, limit: int,
) -> dict[str, Any]:
    try:
        path = target_file(target)
        if file_sha256(path) == PROTECTED_CORE_SHA256:
            return failure("protected_target_excluded",
                           "The original protected 360Auto.dll is excluded from broad Headless analysis.",
                           target=str(path))
        tool = config.tool_path("ghidra_headless")
        if not tool.is_file():
            return missing_tool(tool)
        scripts = bundled_path("ghidra_scripts")
        if not (scripts / "WinArchQuery.java").is_file():
            return failure("script_missing", f"Missing packaged support script in {scripts}")
        workspace = WorkspaceManager(config)
        output = workspace.new_run(path, "ghidra")
        projects = output / "projects"
        projects.mkdir()
        report = output / "query.json"
        encoded = base64.b64encode(query.encode("utf-8")).decode("ascii") or "-"
        command = [
            str(tool), str(projects), "WinArch", "-import", str(path), "-deleteProject",
            "-analysisTimeoutPerFile", str(max(1, int(config.headless_timeout - 30))),
            "-scriptPath", str(scripts), "-postScript", "WinArchQuery.java",
            operation, encoded, str(offset), str(limit), str(report),
        ]
        java_env = java_environment(config, tool, output / "ghidra-state")
        result = run_command(command, timeout=config.headless_timeout, cwd=output, logs_dir=output,
                             env=java_env)
        result.update(backend="headless", target=str(path), target_binding="imported_selected_file",
                      run_dir=str(output))
        if java_env:
            result["java_home"] = java_env["JAVA_HOME"]
        if result.get("ok"):
            if report.is_file():
                data = json.loads(report.read_text(encoding="utf-8"))
                result.update(ok=bool(data.get("ok")), data=data)
                if not result["ok"]:
                    result["error"] = {"code": "query_failed", "message": data.get("error", "Query failed.")}
            else:
                result.update(ok=False, error={"code": "output_missing",
                              "message": "Headless completed without a query report; check stderr.log."})
        workspace.write_json(output / "result.json", result)
        return result
    except (OSError, ValueError) as exc:
        return failure("headless_error", str(exc), target=target)


async def ghidra_query(
    target: str, config: AppConfig, operation: str = "functions", query: str = "",
    offset: int = 0, limit: int = 100,
) -> dict[str, Any]:
    """Read functions/strings/pseudo-C via configured MCP or Headless backend."""
    if operation not in {"functions", "strings", "pseudocode", "references"}:
        return failure("invalid_argument", "operation must be functions, strings, pseudocode, or references.")
    if offset < 0 or not 1 <= limit <= 1000:
        return failure("invalid_argument", "offset must be nonnegative and limit between 1 and 1000.")
    if operation in {"pseudocode", "references"} and not query.strip():
        return failure("invalid_argument", f"{operation} requires an address or name in query.")
    service = config.service("ghidra")
    if service.backend == "headless":
        return await anyio.to_thread.run_sync(_headless, target, config, operation, query, offset, limit)
    result = await call_upstream(service, operation, {
        "target": target, "query": query, "offset": offset, "limit": limit})
    result.update(backend="mcp", requested_target=target, target_binding="upstream_active_program",
                  note="Confirm the open Ghidra program matches target. This bridge does not import it.")
    return result


def _headless_export_c(
    target: str, config: AppConfig, max_functions: int, timeout_seconds: int,
    output_dir: str = "reconstructed_src", functions: list[str] | None = None,
    extra_entries: list[str] | None = None,
    analysis_timeout_seconds: int | None = None, import_apis: list[str] | None = None,
    allowed_sections: list[str] | None = None, skip_high_entropy_sections: bool = False,
    seed_addresses: list[dict[str, Any] | str] | None = None,
    resume_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Export bounded pseudocode from an unprotected module into a fresh workspace."""
    try:
        path = target_file(target)
        digest = file_sha256(path)
        if digest == PROTECTED_CORE_SHA256:
            return failure(
                "protected_target_excluded",
                "Refusing broad Ghidra export for the VMProtect-sized core DLL.",
                target=str(path),
                hint="Run PE triage or a user-controlled memory dump first.",
            )
        launcher = config.tool_path("ghidra_headless")
        if not launcher.is_file():
            return missing_tool(launcher)
        scripts = bundled_path("ghidra_scripts")
        script = scripts / "WinArchExportC.java"
        if not script.is_file():
            return failure("script_missing", f"Missing packaged support script in {scripts}")
        parent = (config.workspace_dir / output_dir).resolve()
        if not parent.is_relative_to(config.workspace_dir.resolve()):
            raise ValueError("output_dir must stay inside the configured workspace.")
        parent.mkdir(parents=True, exist_ok=True)
        output = Path(tempfile.mkdtemp(prefix=f"{safe_name(path.name)}-{digest[:8]}-", dir=parent))
        projects = output / "projects"
        projects.mkdir(exist_ok=True)
        source = output / "source"
        source.mkdir(exist_ok=True)
        report = output / "export.json"
        section_policy, normalized_seeds = prepare_section_scope(
            path, allowed_sections, skip_high_entropy_sections, seed_addresses)
        scope = {"section_policy": section_policy, "seed_addresses": normalized_seeds,
                 "select_seed_addresses": seed_addresses is not None}
        uses_prescript = path.stat().st_size > 16 * 1024 * 1024 or bool(section_policy) or seed_addresses is not None
        scope_path = output / "section-scope.json"
        WorkspaceManager(config).write_json(scope_path, scope)
        pointer_bindings = []
        if import_apis:
            sidecar = path.with_suffix(path.suffix + ".json")
            evidence = json.loads(sidecar.read_text(encoding="utf-8"))
            if (evidence.get("sha256") != digest or
                    evidence.get("iat_reconstruction") != "synthetic_from_runtime_export_candidates"):
                raise ValueError("API selection requires the matching runtime-import reconstruction sidecar.")
            wanted = {name.casefold() for name in import_apis}
            for match in evidence.get("pointer_matches", []):
                if not match.get("included_in_iat"):
                    continue
                for alias in match["aliases"]:
                    if (alias.get("name") or "").casefold() in wanted:
                        pointer_bindings.append({"slot_rva": match["slot_rva"], **alias,
                                                 "confidence": match["confidence"]})
            if len(pointer_bindings) > 50000:
                raise ValueError("API pointer selection budget exceeded.")
        resume_completed: dict[str, str] = {}
        if resume_dir is not None:
            import shutil as _shutil

            rpath = Path(resume_dir).resolve()
            rsource = rpath / "source"
            cp_file = rpath / "DECOMPILATION_CHECKPOINT.jsonl"
            sm_file = rpath / "FUNCTION_STATUS_MATRIX.json"
            cp_rows: list[dict[str, Any]] = []
            if cp_file.is_file():
                for ln in cp_file.read_text(encoding="utf-8", errors="replace").splitlines():
                    ln = ln.strip()
                    if not ln:
                        continue
                    try:
                        cp_rows.append(json.loads(ln))
                    except ValueError:
                        continue
            elif sm_file.is_file():
                try:
                    cp_rows = json.loads(sm_file.read_text(encoding="utf-8"))
                except ValueError:
                    cp_rows = []
            for row in cp_rows:
                st = str(row.get("status", ""))
                rel = row.get("file")
                if st in {"DECOMPILED", "THUNK"} and rel and rsource.is_dir():
                    src_c = rsource / rel
                    if src_c.is_file() and src_c.stat().st_size > 0:
                        dst_c = source / rel
                        dst_c.parent.mkdir(parents=True, exist_ok=True)
                        _shutil.copy2(src_c, dst_c)
                        if row.get("address"):
                            resume_completed[str(row["address"]).lower()] = str(rel)
                        if row.get("rva"):
                            resume_completed[str(row["rva"]).lower()] = str(rel)

        export_options = {
            "functions": functions or [], "extra_entries": extra_entries or [],
            "import_apis": import_apis or [], "pointer_bindings": pointer_bindings,
            **scope,
            "resume_completed": resume_completed,
            "analysis_receipt": str(output / "analysis-options.json") if uses_prescript else None,
            "prioritize_api_groups": path.stat().st_size > 16 * 1024 * 1024 and not functions,
            "budget_seconds": max(1, min(120, int(config.headless_timeout - 60)))
                if path.stat().st_size > 16 * 1024 * 1024 else max(1, int(config.headless_timeout - 60)),
        }
        options_path = output / "export-options.json"
        WorkspaceManager(config).write_json(options_path, export_options)
        options = "@" + str(options_path)
        analysis_budget = max(1, int(config.headless_timeout - 30))
        if path.stat().st_size > 16 * 1024 * 1024:
            analysis_budget = min(90, max(1, int(config.headless_timeout - 90)))
        if analysis_timeout_seconds is not None:
            if not 1 <= analysis_timeout_seconds <= 600:
                raise ValueError("analysis_timeout_seconds must be 1..600.")
            if config.headless_timeout < analysis_timeout_seconds + 90:
                raise ValueError("headless_timeout must leave at least 90 seconds after auto-analysis.")
            analysis_budget = analysis_timeout_seconds
        command = [
            str(launcher), str(projects), "WinArchExport", "-import", str(path), "-deleteProject",
            "-analysisTimeoutPerFile", str(analysis_budget),
            "-scriptPath", str(scripts),
        ]
        if uses_prescript:
            command += ["-noanalysis", "-preScript", "WinArchBoundedAnalysis.java",
                        str(output / "analysis-options.json"), str(scope_path)]
        command += [
            "-postScript", "WinArchQuery.java",
            "export_c", options, "0", str(max_functions), str(report), str(source), str(timeout_seconds),
        ]
        java_env = java_environment(config, launcher, output / "ghidra-state")
        t0 = time.perf_counter()
        result = run_command(command, timeout=config.headless_timeout, cwd=output, logs_dir=output,
                             env=java_env)
        duration = round(time.perf_counter() - t0, 4)
        ghidra_ver = ghidra_release_version(launcher)
        java_ver = java_release_version(java_env["JAVA_HOME"] if java_env else None)
        result.update(
            backend="headless", engine="ghidra", engine_version=ghidra_ver,
            java_version=java_ver, command=command, duration_seconds=duration,
            output_level="LEVEL_B_DECOMPILER_PSEUDOCODE",
            target=str(path), output_dir=str(source), run_dir=str(output),
            report=str(report), max_functions=max_functions, sha256=digest,
            target_binding="imported_selected_file",
            auto_analysis_budget_seconds=analysis_budget,
            section_scope=str(scope_path), explicit_seed_count=len(normalized_seeds),
            auto_analysis_completed=headless_analysis_completed(
                result, output / "stdout.log", output / "stderr.log"),
            auto_analysis_status_source="full_stdout_stderr_logs",
        )
        if java_env:
            result["java_home"] = java_env["JAVA_HOME"]
        if uses_prescript:
            receipt_path = output / "analysis-options.json"
            if not receipt_path.is_file() or not json.loads(receipt_path.read_text()).get("completed"):
                result.update(ok=False, status="FAILED", error={"code": "section_scope_not_applied",
                              "message": "PreScript did not complete; automatic analysis was disabled."})
        artifacts: list[dict[str, Any]] = []
        if result.get("ok") and report.is_file():
            report_art = validate_artifact(
                report, artifact_type="ghidra_export_report", engine_producer="ghidra",
                engine_version=ghidra_ver, run_id=output.name, base_dir=output, require_json=True,
            )
            artifacts.append(report_art)
            if not report_art["valid"]:
                result.update(ok=False, status="INVALID_OUTPUT", error={
                    "code": "invalid_output", "message": report_art.get("error", "Invalid export.json")})
            else:
                data = json.loads(report.read_text(encoding="utf-8"))
                result["ok"] = bool(data.get("ok"))
                result["status"] = "SUCCESS" if result["ok"] else "FAILED"
                if not result["ok"]:
                    result["error"] = {"code": "export_failed",
                                       "message": data.get("error", "Ghidra export reported failure.")}
                result["data"] = {key: value for key, value in data.items() if key != "functions"}
                result["functions"] = data.get("functions", [])
                result["coverage"] = data.get("coverage", {})
                result["index"] = str(source / "index.json")
                full_inv_path = output / "FULL_FUNCTION_INVENTORY.json"
                if full_inv_path.is_file():
                    inv_parsed = json.loads(full_inv_path.read_text(encoding="utf-8"))
                    try:
                        from ..address_space import AddressMappingError, BinaryAddressSpace
                        addr_space = BinaryAddressSpace.from_file(path)
                        for fn_row in inv_parsed.get("functions", []):
                            if fn_row.get("is_external"):
                                fn_row["address_provenance"] = {"kind": "external", "section": fn_row.get("section")}
                            elif fn_row.get("rva"):
                                try:
                                    rva_int = int(str(fn_row["rva"]), 16)
                                    prov = addr_space.resolve_rva(rva_int)
                                    fn_row["address_provenance"] = {
                                        "va": prov["va"],
                                        "rva": prov["rva"],
                                        "file_offset": prov["file_offset"],
                                        "section": prov["section"],
                                        "executable": prov["executable"],
                                    }
                                except (ValueError, AddressMappingError):
                                    fn_row["address_provenance"] = {"kind": "unmapped", "rva": fn_row.get("rva")}
                        full_inv_path.write_text(json.dumps(inv_parsed, indent=2), encoding="utf-8")
                    except Exception:
                        pass
                    inv_art = validate_artifact(
                        full_inv_path, artifact_type="full_function_inventory",
                        engine_producer="ghidra", engine_version=ghidra_ver,
                        run_id=output.name, base_dir=output, require_json=True,
                    )
                    artifacts.append(inv_art)
                    result["full_inventory_path"] = str(full_inv_path)
                    result["total_discovered_functions"] = inv_parsed.get("total_discovered", len(inv_parsed.get("functions", [])))
                    result["full_inventory_truncated"] = False
                cp_path = output / "DECOMPILATION_CHECKPOINT.jsonl"
                if cp_path.is_file():
                    result["checkpoint_path"] = str(cp_path)
                for extra_name, art_type in (
                    ("FUNCTION_STATUS_MATRIX.json", "function_status_matrix"),
                    ("DECOMPILATION_COVERAGE.json", "decompilation_coverage"),
                    ("DECOMPILATION_FAILURES.json", "decompilation_failures"),
                ):
                    ep = output / extra_name
                    if ep.is_file():
                        artifacts.append(validate_artifact(
                            ep, artifact_type=art_type, engine_producer="ghidra",
                            engine_version=ghidra_ver, run_id=output.name, base_dir=output, require_json=True,
                        ))
                        result[art_type + "_path"] = str(ep)
                if (source / "index.json").is_file():
                    artifacts.append(validate_artifact(
                        source / "index.json", artifact_type="ghidra_function_index",
                        engine_producer="ghidra", engine_version=ghidra_ver,
                        run_id=output.name, base_dir=output, require_json=True,
                    ))
                from .pcode_z3 import simplify_raw_pcode
                fallbacks = []
                for row in data.get("functions", []):
                    if row.get("raw_pcode") and len(fallbacks) < 64:
                        raw_path = Path(row["raw_pcode"])
                        if raw_path.resolve().is_relative_to(source.resolve()) and raw_path.is_file():
                            raw_data = json.loads(raw_path.read_text(encoding="utf8"))
                            simplified = raw_path.with_suffix(".simplified.json")
                            workspace_result = simplify_raw_pcode(raw_data)
                            WorkspaceManager(config).write_json(simplified, workspace_result)
                            fallbacks.append({"address": row["address"], "raw_pcode": str(raw_path),
                                              "assembly": row.get("assembly"), "simplified": str(simplified),
                                              "complete_for_analyzed_body": raw_data.get("complete_for_analyzed_body")})
                result["fallbacks"] = fallbacks
        elif result.get("ok"):
            result.update(ok=False, status="INVALID_OUTPUT", error={"code": "output_missing",
                                           "message": "Export completed without export.json."})
        else:
            result["status"] = "TIMEOUT" if result.get("timed_out") else "FAILED"
            cp_path = output / "DECOMPILATION_CHECKPOINT.jsonl"
            if cp_path.is_file():
                result["checkpoint_path"] = str(cp_path)
        for log_name in ("stdout.log", "stderr.log"):
            lp = output / log_name
            if lp.is_file():
                artifacts.append(validate_artifact(
                    lp, artifact_type=f"ghidra_{log_name}", engine_producer="ghidra",
                    engine_version=ghidra_ver, run_id=output.name, base_dir=output, min_bytes=0,
                ))
        result["artifacts"] = artifacts
        WorkspaceManager(config).write_json(output / "result.json", result)
        return result
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return failure("headless_export_error", str(exc), target=target)


async def ghidra_export_c(
    target: str, config: AppConfig, max_functions: int = 0, timeout_seconds: int = 10,
    output_dir: str = "reconstructed_src", functions: list[str] | None = None,
    extra_entries: list[str] | None = None,
    analysis_timeout_seconds: int | None = None, import_apis: list[str] | None = None,
    allowed_sections: list[str] | None = None, skip_high_entropy_sections: bool = False,
    seed_addresses: list[dict[str, Any] | str] | None = None,
    resume_dir: str | None = None,
) -> dict[str, Any]:
    """Export C-like pseudocode for one bounded or full (max_functions=0) non-protected module."""
    if not 0 <= max_functions <= 50000 or not 1 <= timeout_seconds <= 600:
        return failure("invalid_argument", "max_functions must be 0..50000 (0=unlimited) and timeout_seconds 1..600.")
    return await anyio.to_thread.run_sync(
        _headless_export_c, target, config, max_functions, timeout_seconds, output_dir, functions, extra_entries,
        analysis_timeout_seconds, import_apis, allowed_sections, skip_high_entropy_sections, seed_addresses, resume_dir)
