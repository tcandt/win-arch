"""Symbolic execution and binary CFG analysis powered by angr."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..workspace import file_sha256
from .common import failure, target_file


def _import_angr() -> tuple[Any, Any]:
    """Lazy-import angr and claripy (supports both angr 9.x and angr 10.x)."""
    try:
        import angr
    except ImportError:
        return None, None
    claripy = getattr(angr, "claripy", None)
    if claripy is None:
        try:
            import claripy as _claripy  # type: ignore[import-not-found]
            claripy = _claripy
        except ImportError:
            claripy = None
    return angr, claripy


def _parse_addr(value: str | int) -> int:
    if isinstance(value, int):
        return value
    return int(str(value).strip(), 0)


def symbolic_analyze(
    target: str | Path,
    *,
    mode: str = "info",
    start_addr: str | None = None,
    find_addrs: list[str] | None = None,
    avoid_addrs: list[str] | None = None,
    stdin_bytes: int = 32,
    max_steps: int = 500,
    max_functions: int = 200,
) -> dict[str, Any]:
    """Analyze a binary using angr (loader info, CFGFast recovery, or bounded symbolic exploration)."""
    angr, claripy = _import_angr()
    if angr is None:
        return failure(
            "dependency_missing",
            "angr is not installed. Run: pip install angr",
            missing="angr",
        )
    if mode not in {"info", "cfg", "explore"}:
        return failure("invalid_argument", "mode must be 'info', 'cfg', or 'explore'.")
    if not 1 <= max_steps <= 10000:
        return failure("invalid_argument", "max_steps must be between 1 and 10000.")
    if not 1 <= max_functions <= 5000:
        return failure("invalid_argument", "max_functions must be between 1 and 5000.")
    if not 0 <= stdin_bytes <= 1024:
        return failure("invalid_argument", "stdin_bytes must be between 0 and 1024.")

    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    try:
        proj = angr.Project(str(path), auto_load_libs=False)
    except Exception as exc:
        return failure("load_error", f"angr failed to load binary: {exc}", target=str(path))

    base_info = {
        "ok": True,
        "available": True,
        "engine": "angr",
        "engine_version": getattr(angr, "__version__", "unknown"),
        "mode": mode,
        "target": str(path),
        "sha256": file_sha256(path),
        "arch": proj.arch.name,
        "bits": proj.arch.bits,
        "entry_point": hex(proj.entry),
        "min_addr": hex(proj.loader.min_addr),
        "max_addr": hex(proj.loader.max_addr),
    }

    if mode == "info":
        sections = [
            {
                "name": s.name,
                "vaddr": hex(s.vaddr),
                "memsize": s.memsize,
                "is_executable": bool(s.is_executable),
                "is_writable": bool(s.is_writable),
            }
            for s in list(proj.loader.main_object.sections)[:128]
        ]
        return {**base_info, "sections": sections}

    if mode == "cfg":
        try:
            cfg = proj.analyses.CFGFast(normalize=True)
            funcs = []
            for addr, func in sorted(cfg.kb.functions.items()):
                funcs.append({
                    "address": hex(addr),
                    "name": func.name,
                    "size": func.size,
                    "blocks": len(list(func.blocks)),
                    "is_plt": bool(func.is_plt),
                    "is_simprocedure": bool(func.is_simprocedure),
                })
            return {
                **base_info,
                "node_count": len(cfg.graph.nodes),
                "edge_count": len(cfg.graph.edges),
                "function_count": len(funcs),
                "functions_truncated": len(funcs) > max_functions,
                "functions": funcs[:max_functions],
            }
        except Exception as exc:
            return failure("cfg_error", f"angr CFGFast failed: {exc}", target=str(path))

    # mode == "explore"
    if not find_addrs:
        return failure("invalid_argument", "mode='explore' requires at least one address in find_addrs.")
    try:
        find_list = [_parse_addr(a) for a in find_addrs]
        avoid_list = [_parse_addr(a) for a in (avoid_addrs or [])]
        stdin_sym = claripy.BVS("winarch_stdin", stdin_bytes * 8) if (stdin_bytes > 0 and claripy is not None) else None
        if start_addr:
            state = proj.factory.blank_state(addr=_parse_addr(start_addr), stdin=stdin_sym)
        else:
            state = proj.factory.entry_state(stdin=stdin_sym)
        simgr = proj.factory.simulation_manager(state)
        steps = 0
        while simgr.active and not simgr.found and steps < max_steps:
            simgr.step()
            simgr.move(from_stash="active", to_stash="found", filter_func=lambda s: s.addr in find_list)
            if avoid_list:
                simgr.move(from_stash="active", to_stash="avoid", filter_func=lambda s: s.addr in avoid_list)
            steps += 1

        solutions: list[dict[str, Any]] = []
        for found_state in simgr.found[:5]:
            sol: dict[str, Any] = {"address": hex(found_state.addr)}
            if stdin_sym is not None:
                raw_sol = found_state.solver.eval(stdin_sym, cast_to=bytes)
                sol["stdin_hex"] = raw_sol.hex()
                sol["stdin_ascii"] = raw_sol.decode("latin-1", "replace")
            solutions.append(sol)

        return {
            **base_info,
            "steps_executed": steps,
            "found_count": len(simgr.found),
            "active_count": len(simgr.active),
            "deadended_count": len(simgr.deadended),
            "solutions": solutions,
        }
    except Exception as exc:
        return failure("explore_error", f"angr symbolic exploration failed: {exc}", target=str(path))
