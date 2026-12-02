"""Cross-engine function address and range reconciliation (Ghidra, Rizin, Ground Truth)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..address_space import AddressMappingError, BinaryAddressSpace


def _normalize_rva(addr_val: str | int, addr_space: BinaryAddressSpace | None) -> int | None:
    try:
        raw = int(addr_val, 16) if isinstance(addr_val, str) and addr_val.lower().startswith("0x") else (
            int(addr_val, 16) if isinstance(addr_val, str) and all(c in "0123456789abcdefABCDEF" for c in addr_val.strip()) and len(addr_val.strip()) >= 6
            else int(str(addr_val), 0)
        )
    except ValueError:
        return None
    if addr_space is None:
        return raw
    try:
        info = addr_space.normalize_any_address(raw)
        return int(info["rva"], 16)
    except AddressMappingError:
        return raw - addr_space.image_base if raw >= addr_space.image_base else raw


def _extract_ghidra_functions(phases: dict[str, Any], addr_space: BinaryAddressSpace | None) -> dict[int, dict[str, Any]]:
    gh = phases.get("ghidra_decompile", {})
    if not gh.get("ok"):
        return {}
    rows = gh.get("functions", [])
    inv_path = gh.get("full_inventory_path")
    if inv_path and Path(inv_path).is_file():
        try:
            rows = json.loads(Path(inv_path).read_text(encoding="utf-8")).get("functions", rows)
        except (OSError, ValueError):
            pass
    out: dict[int, dict[str, Any]] = {}
    for fn in rows:
        if fn.get("is_external"):
            continue
        addr = fn.get("address") or fn.get("entry")
        if addr is None:
            continue
        rva = _normalize_rva(addr, addr_space)
        if rva is None:
            continue
        size = int(fn.get("size", 0) or 0)
        out[rva] = {
            "rva": hex(rva),
            "name": fn.get("name", f"FUN_{rva:x}"),
            "size": size,
            "end_rva": rva + size,
            "category": fn.get("category"),
            "decompile_status": fn.get("decompile_status"),
            "engine": "ghidra",
        }
    return out


def _extract_rizin_functions(phases: dict[str, Any], addr_space: BinaryAddressSpace | None) -> dict[int, dict[str, Any]]:
    rz = phases.get("rizin_functions", {})
    if not rz.get("ok"):
        return {}
    rows = rz.get("data", [])
    inv_path = rz.get("full_inventory_path")
    if inv_path and Path(inv_path).is_file():
        try:
            loaded = json.loads(Path(inv_path).read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                rows = loaded
        except (OSError, ValueError):
            pass
    out: dict[int, dict[str, Any]] = {}
    for fn in rows:
        addr = fn.get("offset")
        if addr is None:
            continue
        rva = _normalize_rva(addr, addr_space)
        if rva is None:
            continue
        size = int(fn.get("size", 0) or 0)
        out[rva] = {
            "rva": hex(rva),
            "name": fn.get("name", f"fcn_{rva:x}"),
            "size": size,
            "end_rva": rva + size,
            "engine": "rizin",
        }
    return out


def cross_validate_functions(
    phases: dict[str, Any],
    addr_space: BinaryAddressSpace | None,
    *,
    ground_truth: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Match normalized function entry RVAs and ranges across Ghidra, Rizin, and optional Ground Truth."""
    gh_funcs = _extract_ghidra_functions(phases, addr_space)
    rz_funcs = _extract_rizin_functions(phases, addr_space)

    engines_compared = sum(1 for d in (gh_funcs, rz_funcs) if d)
    exact_matches: list[dict[str, Any]] = []
    range_overlaps: list[dict[str, Any]] = []
    ghidra_only: list[dict[str, Any]] = []
    rizin_only: list[dict[str, Any]] = []
    disagreements: list[dict[str, Any]] = []

    if gh_funcs and rz_funcs:
        common_rvas = sorted(set(gh_funcs) & set(rz_funcs))
        for rva in common_rvas:
            exact_matches.append({
                "rva": hex(rva),
                "ghidra_name": gh_funcs[rva]["name"],
                "rizin_name": rz_funcs[rva]["name"],
                "ghidra_size": gh_funcs[rva]["size"],
                "rizin_size": rz_funcs[rva]["size"],
                "confidence": "CROSS_VALIDATED",
            })

        matched_rz: set[int] = set(common_rvas)
        for rva, g in sorted(gh_funcs.items()):
            if rva in common_rvas:
                continue
            overlapped = None
            for rrva, r in rz_funcs.items():
                if rrva in matched_rz:
                    continue
                g_end = max(g["end_rva"], rva + 1)
                r_end = max(r["end_rva"], rrva + 1)
                if rva < r_end and rrva < g_end:
                    overlapped = (rrva, r)
                    break
            if overlapped is not None:
                rrva, r = overlapped
                matched_rz.add(rrva)
                range_overlaps.append({
                    "ghidra_rva": hex(rva),
                    "rizin_rva": hex(rrva),
                    "ghidra_name": g["name"],
                    "rizin_name": r["name"],
                    "confidence": "CONFLICTING",
                })
                disagreements.append({
                    "category": "function_boundary",
                    "ghidra_rva": hex(rva),
                    "rizin_rva": hex(rrva),
                    "severity": "low",
                    "detail": "Engines disagree on exact entry boundary for overlapping function range.",
                })
            else:
                ghidra_only.append(g)

        for rrva, r in sorted(rz_funcs.items()):
            if rrva not in matched_rz:
                rizin_only.append(r)

    gt_metrics: dict[str, Any] | None = None
    if ground_truth and ground_truth.get("expected_function_rvas"):
        gt_rvas = {int(x, 16) if isinstance(x, str) else int(x) for x in ground_truth["expected_function_rvas"]}
        gt_metrics = {}
        for eng_name, eng_map in (("ghidra", gh_funcs), ("rizin", rz_funcs)):
            if not eng_map:
                continue
            discovered = set(eng_map.keys())
            tp = len(discovered & gt_rvas)
            precision = round(tp / len(discovered), 4) if discovered else 0.0
            recall = round(tp / len(gt_rvas), 4) if gt_rvas else 0.0
            gt_metrics[eng_name] = {
                "ground_truth_count": len(gt_rvas),
                "discovered_count": len(discovered),
                "exact_matches": tp,
                "precision": precision,
                "recall": recall,
            }

    return {
        "engines_compared": engines_compared,
        "ghidra_function_count": len(gh_funcs),
        "rizin_function_count": len(rz_funcs),
        "exact_entry_match_count": len(exact_matches),
        "range_overlap_count": len(range_overlaps),
        "ghidra_only_count": len(ghidra_only),
        "rizin_only_count": len(rizin_only),
        "exact_matches": exact_matches[:200],
        "range_overlaps": range_overlaps[:100],
        "ghidra_only": ghidra_only[:100],
        "rizin_only": rizin_only[:100],
        "ground_truth_metrics": gt_metrics,
        "disagreements": disagreements[:100],
    }
