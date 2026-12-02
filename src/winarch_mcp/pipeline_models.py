"""Strict pipeline and engine status contracts for Win-Arch 3.1."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

PipelineStatus = Literal["SUCCESS", "PARTIAL", "FAILED", "BLOCKED", "CANCELLED"]
EngineStatus = Literal[
    "SUCCESS",
    "FAILED",
    "TIMEOUT",
    "UNAVAILABLE",
    "UNSUPPORTED",
    "SKIPPED",
    "CANCELLED",
    "INVALID_OUTPUT",
    "NOT_APPLICABLE",
]

PIPELINE_STATUSES = {"SUCCESS", "PARTIAL", "FAILED", "BLOCKED", "CANCELLED"}
ENGINE_STATUSES = {
    "SUCCESS",
    "FAILED",
    "TIMEOUT",
    "UNAVAILABLE",
    "UNSUPPORTED",
    "SKIPPED",
    "CANCELLED",
    "INVALID_OUTPUT",
    "NOT_APPLICABLE",
}


def classify_engine_result(result: dict[str, Any]) -> EngineStatus:
    """Map an adapter result dictionary into a canonical EngineStatus."""
    explicit = result.get("status")
    if isinstance(explicit, str) and explicit in ENGINE_STATUSES:
        return explicit  # type: ignore[return-value]
    if result.get("ok"):
        return "SUCCESS"
    if result.get("skipped"):
        return "SKIPPED"
    if result.get("timed_out"):
        return "TIMEOUT"
    err_code = str((result.get("error") or {}).get("code", "")).lower()
    if err_code in {"tool_missing", "dependency_missing", "missing_runtime_dll"}:
        return "UNAVAILABLE"
    if err_code in {"unsupported_format", "unsupported_architecture"}:
        return "UNSUPPORTED"
    if err_code in {"invalid_output", "output_missing", "parse_error", "empty_output"}:
        return "INVALID_OUTPUT"
    if err_code in {"not_applicable", "no_rtti_found"}:
        return "NOT_APPLICABLE"
    if err_code == "timeout":
        return "TIMEOUT"
    if err_code == "cancelled":
        return "CANCELLED"
    return "FAILED"


@dataclass
class PhaseExecution:
    phase_id: str
    engine_id: str
    required: bool
    started_at: str
    ended_at: str
    duration_seconds: float
    status: EngineStatus
    exit_code: int | None = None
    timed_out: bool = False
    input_sha256: str = ""
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase_id": self.phase_id,
            "engine_id": self.engine_id,
            "required": self.required,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "duration_seconds": round(self.duration_seconds, 4),
            "status": self.status,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "input_sha256": self.input_sha256,
            "artifacts": self.artifacts,
            "warnings": self.warnings,
            "errors": self.errors,
        }


def compute_pipeline_verdict(
    executions: list[PhaseExecution],
    *,
    cross_validation_completed: bool = False,
) -> dict[str, Any]:
    """Compute strict, non-fabricated pipeline status and engine counters.

    Rules:
    - Skipped / unavailable / not_applicable engines are NEVER counted in engines_succeeded.
    - SUCCESS requires ALL required phases to have status == SUCCESS (or NOT_APPLICABLE when explicitly inapplicable)
      and at least one required phase succeeded, with zero required failures/unavailable/timeouts.
    - If any required phase is UNAVAILABLE -> BLOCKED (if 0 required succeeded) or PARTIAL.
    - If any required phase FAILED / TIMEOUT / INVALID_OUTPUT -> FAILED (if 0 succeeded) or PARTIAL.
    - If all required phases succeeded but any optional phase failed -> PARTIAL (with analysis_completed=True, ok=False?
      Wait: required_engines_completed=True, warnings recorded; status is PARTIAL if optional failed, SUCCESS if optional only skipped/not_applicable).
    """
    required_list = [e for e in executions if e.required]
    attempted = [e for e in executions if e.status not in {"SKIPPED", "UNAVAILABLE", "NOT_APPLICABLE"}]
    succeeded = [e for e in executions if e.status == "SUCCESS"]
    failed = [e for e in executions if e.status in {"FAILED", "TIMEOUT", "INVALID_OUTPUT"}]
    skipped = [e for e in executions if e.status in {"SKIPPED", "NOT_APPLICABLE"}]
    unavailable = [e for e in executions if e.status == "UNAVAILABLE"]

    req_failed = [e for e in required_list if e.status in {"FAILED", "TIMEOUT", "INVALID_OUTPUT"}]
    req_unavailable = [e for e in required_list if e.status == "UNAVAILABLE"]
    req_succeeded = [e for e in required_list if e.status == "SUCCESS"]
    opt_failed = [e for e in executions if not e.required and e.status in {"FAILED", "TIMEOUT", "INVALID_OUTPUT"}]

    errors: list[dict[str, Any]] = []
    warnings: list[str] = []
    for e in executions:
        if e.status in {"FAILED", "TIMEOUT", "INVALID_OUTPUT"}:
            entry = {
                "phase_id": e.phase_id,
                "engine_id": e.engine_id,
                "required": e.required,
                "status": e.status,
                "errors": e.errors,
            }
            if e.required:
                errors.append(entry)
            else:
                warnings.append(f"Optional engine '{e.engine_id}' ({e.phase_id}) ended with {e.status}.")
        elif e.status == "UNAVAILABLE":
            msg = f"{'Required' if e.required else 'Optional'} engine '{e.engine_id}' ({e.phase_id}) is UNAVAILABLE."
            if e.required:
                errors.append({"phase_id": e.phase_id, "engine_id": e.engine_id, "required": True, "status": "UNAVAILABLE", "message": msg})
            else:
                warnings.append(msg)
        warnings.extend(e.warnings)

    required_completed = len(req_failed) == 0 and len(req_unavailable) == 0 and (
        len(required_list) == 0 or len(req_succeeded) > 0
    )

    if any(e.status == "CANCELLED" for e in executions):
        status: PipelineStatus = "CANCELLED"
    elif req_failed:
        status = "FAILED" if len(succeeded) == 0 else "PARTIAL"
    elif req_unavailable:
        status = "BLOCKED" if len(succeeded) == 0 else "PARTIAL"
    elif len(succeeded) == 0:
        status = "FAILED"
    elif opt_failed:
        status = "PARTIAL"
    else:
        status = "SUCCESS"

    return {
        "schema_version": "1.0",
        "status": status,
        "ok": status == "SUCCESS",
        "analysis_completed": required_completed,
        "required_engines_completed": required_completed,
        "cross_validation_completed": cross_validation_completed,
        "required_engines": len(required_list),
        "engines_attempted": len(attempted),
        "engines_succeeded": len(succeeded),
        "engines_failed": len(failed),
        "engines_skipped": len(skipped),
        "engines_unavailable": len(unavailable),
        "errors": errors,
        "warnings": warnings,
    }
