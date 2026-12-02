"""Markdown renderer for multi-engine cross-validation reports."""

from __future__ import annotations

from typing import Any


def render_cross_validation_markdown(
    *,
    target: str,
    overall_status: str,
    structural: dict[str, Any],
    address_reconciliation: dict[str, Any],
    functions: dict[str, Any],
    instructions: dict[str, Any],
    disagreements: list[dict[str, Any]],
    semantic_validation: dict[str, Any],
) -> str:
    lines = [
        f"# Cross-Validation Report: `{target}`",
        "",
        f"- **Overall Confidence / Status**: `{overall_status}`",
        f"- **Total Disagreements**: `{len(disagreements)}`",
        f"- **Address Space Reconciliation**: `{address_reconciliation.get('status')}` "
        f"(`{address_reconciliation.get('format')}` / `{address_reconciliation.get('architecture')}`, "
        f"image_base=`{address_reconciliation.get('image_base')}`)",
        "",
        "## 1. Structural Cross-Check (pefile <-> LIEF <-> DIE)",
        "",
        "| Field | Values | Match | Confidence |",
        "| --- | --- | --- | --- |",
    ]
    for chk in structural.get("checks", []):
        lines.append(f"| `{chk['field']}` | `{chk['values']}` | `{chk['match']}` | `{chk['confidence']}` |")

    lines.extend([
        "",
        "## 2. Function Cross-Validation (Ghidra <-> Rizin)",
        f"- Ghidra functions: `{functions.get('ghidra_function_count', 0)}`",
        f"- Rizin functions: `{functions.get('rizin_function_count', 0)}`",
        f"- Exact RVA entry matches: `{functions.get('exact_entry_match_count', 0)}`",
        f"- Range overlaps (boundary disagreement): `{functions.get('range_overlap_count', 0)}`",
        f"- Ghidra-only: `{functions.get('ghidra_only_count', 0)}` | Rizin-only: `{functions.get('rizin_only_count', 0)}`",
        "",
        "## 3. Instruction Byte Verification (Capstone <-> Disk Mapped Bytes)",
        f"- Status: `{instructions.get('status')}` — verified `{instructions.get('byte_verified_count', 0)}/{instructions.get('instructions_checked', 0)}` instructions",
        "",
        "## 4. Semantic Ground-Truth Validation",
        f"- Ground truth provided: `{semantic_validation.get('ground_truth_provided')}` (status=`{semantic_validation.get('status')}`)",
        "",
    ])

    if disagreements:
        lines.append("## 5. Engine Disagreements")
        for d in disagreements[:50]:
            lines.append(f"- `{d.get('category')}` (`{d.get('severity', 'info')}`): `{d}`")
        lines.append("")
    else:
        lines.append("## 5. Engine Disagreements\n- None recorded.\n")

    return "\n".join(lines)
