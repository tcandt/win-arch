"""Real Multi-Engine Cross-Validation Engine for Win-Arch 3.1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..address_space import AddressMappingError, BinaryAddressSpace
from .functions import cross_validate_functions
from .instructions import cross_validate_instructions
from .report import render_cross_validation_markdown
from .structural import cross_validate_structural

CONFIDENCE_LEVELS = (
    "DIRECTLY_VERIFIED",
    "CROSS_VALIDATED",
    "SINGLE_ENGINE_EVIDENCE",
    "INFERRED",
    "CONFLICTING",
    "UNKNOWN",
)


def run_cross_validation(
    target: str | Path,
    phases: dict[str, Any],
    output_dir: Path,
    *,
    ground_truth: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute structural, address, function, instruction, and optional semantic cross-validation."""
    output_dir.mkdir(parents=True, exist_ok=True)
    path = Path(target).resolve()

    addr_space: BinaryAddressSpace | None = None
    address_reconciliation: dict[str, Any] = {
        "target": str(path),
        "status": "FAILED",
        "mappings": [],
        "errors": [],
    }
    try:
        addr_space = BinaryAddressSpace.from_file(path)
        ep = addr_space.resolve_entry_point(require_executable=False) if addr_space.entry_va is not None else None
        address_reconciliation = {
            "target": str(path),
            "module_sha256": addr_space.sha256,
            "format": addr_space.format_name,
            "architecture": addr_space.architecture,
            "bitness": addr_space.bitness,
            "endianness": addr_space.endianness,
            "image_base": hex(addr_space.image_base),
            "entry_point": {k: v for k, v in ep.items() if k != "file_offset_int"} if ep else None,
            "section_count": len(addr_space.sections),
            "status": "VERIFIED",
            "errors": [],
        }
    except AddressMappingError as exc:
        address_reconciliation["errors"].append(str(exc))

    structural = cross_validate_structural(phases, addr_space)
    functions = cross_validate_functions(phases, addr_space, ground_truth=ground_truth)
    instructions = cross_validate_instructions(phases, addr_space)

    disagreements: list[dict[str, Any]] = []
    disagreements.extend(structural.get("disagreements", []))
    disagreements.extend(functions.get("disagreements", []))
    disagreements.extend(instructions.get("disagreements", []))

    semantic_validation: dict[str, Any] = {
        "status": "NOT_APPLICABLE" if not ground_truth else "VERIFIED",
        "ground_truth_provided": bool(ground_truth),
        "checks": [],
    }
    if ground_truth:
        gt_imports = {s.lower() for s in ground_truth.get("expected_imports", [])}
        obs_imports = {
            str(i.get("name", "")).lower()
            for i in phases.get("pe_triage", {}).get("pe", {}).get("imports", [])
            if i.get("name")
        }
        matched_imp = sorted(gt_imports & obs_imports)
        missing_imp = sorted(gt_imports - obs_imports)
        gt_classes = set(ground_truth.get("expected_classes", []))
        obs_classes = {str(c.get("name", "")) for c in phases.get("cpp_classes", {}).get("classes", [])}
        matched_cls = sorted(gt_classes & obs_classes)
        missing_cls = sorted(gt_classes - obs_classes)
        semantic_validation["checks"] = [
            {
                "check": "expected_imports",
                "expected": len(gt_imports),
                "matched": len(matched_imp),
                "missing": missing_imp,
                "confidence": "DIRECTLY_VERIFIED" if not missing_imp else "CONFLICTING",
            },
            {
                "check": "expected_cpp_classes",
                "expected": len(gt_classes),
                "matched": len(matched_cls),
                "missing": missing_cls,
                "confidence": "DIRECTLY_VERIFIED" if not missing_cls else ("PARTIAL" if matched_cls else "CONFLICTING"),
            },
        ]

    overall_status = "CONFLICTING" if disagreements else (
        "CROSS_VALIDATED" if (structural.get("engines_compared", 0) >= 2 or functions.get("engines_compared", 0) >= 2)
        else "SINGLE_ENGINE_EVIDENCE"
    )

    # Persist all 7 required Phase 07 output artifacts
    files = {
        "STRUCTURAL_CROSSCHECK.json": structural,
        "ADDRESS_RECONCILIATION.json": address_reconciliation,
        "FUNCTION_MATCH_MATRIX.json": functions,
        "INSTRUCTION_CROSSCHECK.json": instructions,
        "ENGINE_DISAGREEMENTS.json": {
            "target": str(path),
            "disagreement_count": len(disagreements),
            "disagreements": disagreements,
        },
        "SEMANTIC_VALIDATION.json": semantic_validation,
    }
    for fname, payload in files.items():
        (output_dir / fname).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    md_text = render_cross_validation_markdown(
        target=str(path),
        overall_status=overall_status,
        structural=structural,
        address_reconciliation=address_reconciliation,
        functions=functions,
        instructions=instructions,
        disagreements=disagreements,
        semantic_validation=semantic_validation,
    )
    (output_dir / "CROSS_VALIDATION_REPORT.md").write_text(md_text, encoding="utf-8")

    return {
        "ok": True,
        "status": overall_status,
        "output_dir": str(output_dir),
        "disagreement_count": len(disagreements),
        "structural": structural,
        "address_reconciliation": address_reconciliation,
        "functions": functions,
        "instructions": instructions,
        "semantic_validation": semantic_validation,
        "disagreements": disagreements,
    }
