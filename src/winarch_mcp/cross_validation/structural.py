"""Structural cross-validation across LIEF, pefile, and Detect It Easy."""

from __future__ import annotations

from typing import Any

from ..address_space import BinaryAddressSpace


def _norm_arch(raw: str | None) -> str:
    if not raw:
        return "unknown"
    low = raw.lower()
    if "amd64" in low or "x86_64" in low or low == "x64":
        return "x64"
    if "i386" in low or low in {"x86", "386"}:
        return "x86"
    if "arm64" in low or "aarch64" in low:
        return "arm64"
    if "arm" in low:
        return "arm"
    return low


def cross_validate_structural(phases: dict[str, Any], addr_space: BinaryAddressSpace | None) -> dict[str, Any]:
    """Compare normalized structural metadata across pefile, LIEF, and DIE."""
    pe_data = phases.get("pe_triage", {}).get("pe") if phases.get("pe_triage", {}).get("ok") else None
    lief_data = phases.get("lief", {}).get("binary") if phases.get("lief", {}).get("ok") else None
    die_res = phases.get("pe_triage", {}).get("diec", {}) if phases.get("pe_triage", {}).get("ok") else {}

    engines_present = [name for name, present in (("pefile", pe_data is not None), ("lief", lief_data is not None), ("diec", bool(die_res.get("ok")))) if present]
    checks: list[dict[str, Any]] = []
    disagreements: list[dict[str, Any]] = []

    def _compare(field: str, values: dict[str, Any]) -> None:
        non_null = {k: v for k, v in values.items() if v is not None}
        unique = set(non_null.values())
        if len(non_null) >= 2 and len(unique) == 1:
            confidence = "CROSS_VALIDATED"
            match = True
        elif len(non_null) >= 2 and len(unique) > 1:
            confidence = "CONFLICTING"
            match = False
            disagreements.append({
                "category": "structural",
                "field": field,
                "values": non_null,
                "severity": "high" if field in {"architecture", "bitness", "image_base", "entry_point_va"} else "medium",
            })
        elif len(non_null) == 1:
            confidence = "SINGLE_ENGINE_EVIDENCE"
            match = True
        else:
            confidence = "UNKNOWN"
            match = True
        checks.append({"field": field, "values": non_null, "match": match, "confidence": confidence})

    # Normalize Architecture
    _compare("architecture", {
        "pefile": _norm_arch(pe_data.get("architecture")) if pe_data else None,
        "lief": _norm_arch(lief_data.get("machine")) if lief_data else None,
        "address_space": addr_space.architecture if addr_space else None,
    })

    # Normalize Bitness
    _compare("bitness", {
        "pefile": pe_data.get("bitness") if pe_data else None,
        "lief": lief_data.get("bitness") if lief_data else None,
        "address_space": addr_space.bitness if addr_space else None,
    })

    # Normalize ImageBase (int comparison)
    pe_ib = int(pe_data["image_base"], 16) if pe_data and pe_data.get("image_base") else None
    lief_ib = int(lief_data["image_base"], 16) if lief_data and lief_data.get("image_base") else None
    _compare("image_base", {
        "pefile": hex(pe_ib) if pe_ib is not None else None,
        "lief": hex(lief_ib) if lief_ib is not None else None,
        "address_space": hex(addr_space.image_base) if addr_space else None,
    })

    # Normalize Entry Point VA (pefile reports RVA -> normalize to VA using image_base!)
    pe_ep_va = (pe_ib + int(pe_data["entry_point_rva"], 16)) if (pe_data and pe_ib is not None and pe_data.get("entry_point_rva")) else None
    lief_ep_va = int(lief_data["entry_point"], 16) if (lief_data and lief_data.get("entry_point")) else None
    _compare("entry_point_va", {
        "pefile": hex(pe_ep_va) if pe_ep_va is not None else None,
        "lief": hex(lief_ep_va) if lief_ep_va is not None else None,
        "address_space": hex(addr_space.entry_va) if (addr_space and addr_space.entry_va is not None) else None,
    })

    # Section count & names
    _compare("section_count", {
        "pefile": len(pe_data.get("sections", [])) if pe_data else None,
        "lief": len(lief_data.get("sections", [])) if lief_data else None,
    })

    # Normalized Import DLL set (case-insensitive) — explicitly distinct from symbol count!
    if pe_data and lief_data and lief_data.get("format") == "PE":
        pe_dlls = {d.lower() for d in pe_data.get("import_dlls", [])}
        lief_dlls = {d.lower() for d in lief_data.get("import_dlls", [])}
        only_pe = sorted(pe_dlls - lief_dlls)
        only_lief = sorted(lief_dlls - pe_dlls)
        # Note: pefile includes delay-loaded DLLs in import_dlls, while LIEF binary.imports excludes delay imports
        delay_dlls = {
            str(imp.get("dll", "")).lower()
            for imp in pe_data.get("imports", [])
            if imp.get("delay_load")
        }
        unexplained_pe = [d for d in only_pe if d not in delay_dlls]
        if unexplained_pe or only_lief:
            disagreements.append({
                "category": "imports",
                "field": "import_dlls_regular",
                "only_pefile": unexplained_pe,
                "only_lief": only_lief,
                "severity": "medium",
            })
        checks.append({
            "field": "import_dlls_regular",
            "values": {"pefile_regular": len(pe_dlls - delay_dlls), "lief": len(lief_dlls), "pefile_delay_load": len(delay_dlls)},
            "match": not (unexplained_pe or only_lief),
            "confidence": "CROSS_VALIDATED" if not (unexplained_pe or only_lief) else "CONFLICTING",
        })

        _compare("export_count", {
            "pefile": pe_data.get("export_count"),
            "lief": lief_data.get("export_count"),
        })

    return {
        "engines_compared": len(engines_present),
        "engines": engines_present,
        "checks": checks,
        "disagreement_count": len(disagreements),
        "disagreements": disagreements,
        "status": "CONFLICTING" if disagreements else ("CROSS_VALIDATED" if len(engines_present) >= 2 else "SINGLE_ENGINE_EVIDENCE"),
    }
