"""Canonical report model, test execution/log parser, unique tool summarizer, and consistency auditor."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def decode_log_bytes(raw_bytes: bytes) -> tuple[str, str, str]:
    """Decode raw log bytes without mutating disk files; return (normalized_text, encoding, newline_style)."""
    newline_style = "CRLF_DOUBLE" if b"\r\r\n" in raw_bytes else ("CRLF" if b"\r\n" in raw_bytes else "LF")
    if raw_bytes.startswith(b"\xff\xfe"):
        encoding = "utf-16-le"
        text = raw_bytes.decode("utf-16", errors="replace")
    elif raw_bytes.startswith(b"\xfe\xff"):
        encoding = "utf-16-be"
        text = raw_bytes.decode("utf-16", errors="replace")
    elif b"\x00" in raw_bytes[:256]:
        # Heuristic for UTF-16 without BOM
        encoding = "utf-16-le-nobom"
        text = raw_bytes.decode("utf-16-le", errors="replace")
    elif raw_bytes.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
        text = raw_bytes.decode("utf-8-sig", errors="replace")
    else:
        encoding = "utf-8"
        text = raw_bytes.decode("utf-8", errors="replace")

    if "\r\r\n" in text:
        newline_style = "CRLF_DOUBLE"
    elif "\r\n" in text:
        newline_style = "CRLF"
    elif "\r" in text:
        newline_style = "CR"
    else:
        newline_style = "LF"

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return normalized, encoding, newline_style


def parse_unittest_execution(
    log_path: str | Path,
    *,
    exit_code: int | None = None,
    wrapper_exit_code: int | None = None,
    allow_missing_exit_code: bool = False,
) -> dict[str, Any]:
    """Parse unittest output + independent exit code into a canonical test execution record.

    Rules:
    - Never modifies log_path on disk.
    - Normalizes UTF-8/UTF-16/BOM and CRLF/double-CR/LF before matching.
    - Detects PowerShell stderr wrappers (NativeCommandError / RemoteException / CLIXML)
      without automatically treating them as pass or fail.
    - Separates python/process exit_code from wrapper_exit_code.
    - Never returns ok=True if exit_code is missing (unless allow_missing_exit_code=True),
      malformed log, failures>0, errors>0, or skipped>0.
    """
    path = Path(log_path)
    if not path.is_file():
        return {
            "log_file": str(path),
            "exists": False,
            "encoding": None,
            "newline_style": None,
            "exit_code": exit_code,
            "wrapper_exit_code": wrapper_exit_code,
            "ran": 0,
            "duration_seconds": 0.0,
            "passed": 0,
            "skipped": 0,
            "failures": 0,
            "errors": 0,
            "ok_line_present": False,
            "fail_line_present": False,
            "powershell_stderr_wrapper_detected": False,
            "verdict": "MISSING_LOG",
            "ok": False,
            "contradictions": ["Test log file does not exist."],
        }

    raw_bytes = path.read_bytes()
    txt, encoding, newline_style = decode_log_bytes(raw_bytes)

    ps_wrapper = bool(
        re.search(r"FullyQualifiedErrorId\s*:\s*NativeCommandError", txt)
        or re.search(r"CategoryInfo\s*:.*RemoteException", txt)
        or "#< CLIXML" in txt
    )

    m_ran = re.search(r"Ran\s+(\d+)\s+tests?\s+in\s+([\d.]+)s", txt)
    ran = int(m_ran.group(1)) if m_ran else 0
    dur = float(m_ran.group(2)) if m_ran else 0.0

    # Strip trailing whitespace on each line cleanly; scan all lines so both OK and FAILED in a malformed log are detected
    lines = [ln.strip() for ln in txt.splitlines()]
    ok_match = None
    fail_match = None
    for ln in reversed(lines):
        if ok_match is None:
            m = re.fullmatch(r"OK(?:\s*\(([^)]+)\))?", ln)
            if m:
                ok_match = m
                continue
        if fail_match is None:
            m = re.fullmatch(r"FAILED\s*\(([^)]+)\)", ln)
            if m:
                fail_match = m
                continue

    skipped = failures = errors = 0
    if ok_match and ok_match.group(1):
        ms = re.search(r"skipped=(\d+)", ok_match.group(1))
        if ms:
            skipped = int(ms.group(1))
    if fail_match:
        mf = re.search(r"failures=(\d+)", fail_match.group(1))
        me = re.search(r"errors=(\d+)", fail_match.group(1))
        ms = re.search(r"skipped=(\d+)", fail_match.group(1))
        failures = int(mf.group(1)) if mf else 0
        errors = int(me.group(1)) if me else 0
        skipped = int(ms.group(1)) if ms else 0

    # Also count FAIL: / ERROR: markers in case summary line was truncated
    fail_headers = len(re.findall(r"^FAIL:\s+", txt, re.M))
    error_headers = len(re.findall(r"^ERROR:\s+", txt, re.M))
    if fail_headers > failures:
        failures = fail_headers
    if error_headers > errors:
        errors = error_headers

    passed = max(0, ran - skipped - failures - errors)
    contradictions: list[str] = []

    log_malformed = (m_ran is None) or (ok_match is None and fail_match is None) or (ran == 0)
    if (ok_match and fail_match) or (ok_match and (failures > 0 or errors > 0)):
        contradictions.append("Unittest log has both OK summary and failure/error indicators.")
        log_malformed = True
    if ran > 0 and (skipped + failures + errors > ran):
        contradictions.append("Sum of skipped+failures+errors exceeds total ran tests.")
        log_malformed = True

    effective_wrapper_code = wrapper_exit_code
    if effective_wrapper_code is None and ps_wrapper and exit_code not in (None, 0):
        # Caller may have passed wrapper's non-zero exit code when PowerShell caught stderr
        effective_wrapper_code = exit_code

    if log_malformed:
        verdict = "MALFORMED_LOG"
        ok = False
    elif failures > 0 or errors > 0 or fail_match is not None:
        verdict = "FAILED"
        ok = False
    elif exit_code is None and not allow_missing_exit_code:
        verdict = "MISSING_EXIT_CODE"
        ok = False
        contradictions.append("Independent process exit code was not captured.")
    elif effective_wrapper_code is not None and effective_wrapper_code != 0 and ok_match is not None:
        verdict = "WRAPPER_EXIT_CONTRADICTION"
        ok = False
        contradictions.append(
            f"Shell wrapper exited {effective_wrapper_code} (PowerShell stderr={ps_wrapper}) while unittest reported OK ({ran} tests)."
        )
    elif exit_code is not None and exit_code != 0 and ok_match is not None:
        verdict = "EXIT_CODE_CONTRADICTION"
        ok = False
        contradictions.append(f"Process exited with code {exit_code} while unittest printed OK.")
    elif skipped > 0:
        verdict = "SKIPPED"
        ok = False
    else:
        verdict = "PASS"
        ok = True

    return {
        "log_file": str(path),
        "exists": True,
        "encoding": encoding,
        "newline_style": newline_style,
        "exit_code": exit_code,
        "wrapper_exit_code": wrapper_exit_code,
        "ran": ran,
        "duration_seconds": dur,
        "passed": passed,
        "skipped": skipped,
        "failures": failures,
        "errors": errors,
        "ok_line_present": ok_match is not None,
        "fail_line_present": fail_match is not None,
        "powershell_stderr_wrapper_detected": ps_wrapper,
        "verdict": verdict,
        "ok": ok,
        "contradictions": contradictions,
    }


def summarize_unique_tools(
    results: list[dict[str, Any]],
    *,
    registered_tools: list[str] | None = None,
) -> dict[str, Any]:
    """Deduplicate MCP tool matrix entries by unique tool ID and separate every verification tier."""
    by_tool: dict[str, list[dict[str, Any]]] = {}
    for row in results:
        tname = str(row.get("tool", "")).strip()
        if not tname:
            continue
        by_tool.setdefault(tname, []).append(row)

    duplicate_tools = {
        tname: [r.get("test_mode") for r in rows]
        for tname, rows in sorted(by_tool.items())
        if len(rows) > 1
    }

    # Precedence per unique tool: if any call failed -> FAILED; else highest verified operational state
    unique_rows: list[dict[str, Any]] = []
    tiers: dict[str, list[str]] = {
        "registered": sorted(set(registered_tools)) if registered_tools else sorted(by_tool.keys()),
        "invoked": [],
        "operational_verified": [],
        "contract_verified": [],
        "output_validated": [],
        "cross_validated": [],
        "unavailable": [],
        "source_mode_only": [],
        "not_tested": [],
        "failed": [],
    }

    for tname in sorted(set(tiers["registered"]) | set(by_tool.keys())):
        calls = by_tool.get(tname, [])
        if not calls:
            tiers["not_tested"].append(tname)
            unique_rows.append({
                "tool": tname,
                "call_count": 0,
                "canonical_status": "NOT_TESTED",
                "registered": True,
                "invoked": False,
                "contract_verified": False,
                "operational_verified": False,
                "output_validated": False,
                "cross_validated": False,
                "unavailable": False,
                "source_mode_only": False,
            })
            continue

        tiers["invoked"].append(tname)
        statuses = [str(c.get("status", "")) for c in calls]
        has_fail = any(s.startswith(("FAILED", "UNEXPECTED")) for s in statuses)
        is_op = any(s in {"VERIFIED_OPERATIONAL", "OPERATIONAL_VERIFIED"} for s in statuses)
        is_contract = is_op or any(s == "CONTRACT_VERIFIED" for s in statuses)
        is_unavail = any(s in {"UNAVAILABLE_VERIFIED", "UNAVAILABLE"} for s in statuses)
        is_src_only = any(s in {"SOURCE_MODE_ONLY_VERIFIED", "SOURCE_MODE_ONLY"} for s in statuses)
        is_out_val = any(bool(c.get("output_validated", is_op)) for c in calls)
        is_cv = any(bool(c.get("cross_validated", False)) for c in calls)

        if has_fail:
            canon = "FAILED"
            tiers["failed"].append(tname)
        elif is_op:
            canon = "OPERATIONAL_VERIFIED"
            tiers["operational_verified"].append(tname)
            tiers["contract_verified"].append(tname)
        elif is_src_only:
            canon = "SOURCE_MODE_ONLY"
            tiers["source_mode_only"].append(tname)
            tiers["contract_verified"].append(tname)
        elif is_unavail:
            canon = "UNAVAILABLE"
            tiers["unavailable"].append(tname)
            tiers["contract_verified"].append(tname)
        elif is_contract:
            canon = "CONTRACT_VERIFIED"
            tiers["contract_verified"].append(tname)
        else:
            canon = "NOT_TESTED"
            tiers["not_tested"].append(tname)

        if is_out_val and not has_fail:
            tiers["output_validated"].append(tname)
        if is_cv and not has_fail:
            tiers["cross_validated"].append(tname)

        unique_rows.append({
            "tool": tname,
            "classification": calls[0].get("classification", "unknown"),
            "call_count": len(calls),
            "test_modes": [c.get("test_mode") for c in calls],
            "canonical_status": canon,
            "registered": tname in tiers["registered"],
            "invoked": True,
            "contract_verified": is_contract,
            "operational_verified": is_op and not has_fail,
            "output_validated": is_out_val and not has_fail,
            "cross_validated": is_cv and not has_fail,
            "unavailable": is_unavail,
            "source_mode_only": is_src_only,
        })

    return {
        "total_calls": len(results),
        "unique_tools_registered": len(tiers["registered"]),
        "unique_tools_invoked": len(tiers["invoked"]),
        "unique_tools_operational_verified": len(tiers["operational_verified"]),
        "unique_tools_contract_only": len([t for t in tiers["contract_verified"] if t not in tiers["operational_verified"] and t not in tiers["unavailable"] and t not in tiers["source_mode_only"]]),
        "unique_tools_contract_verified_any": len(tiers["contract_verified"]),
        "unique_tools_output_validated": len(tiers["output_validated"]),
        "unique_tools_cross_validated": len(tiers["cross_validated"]),
        "unique_tools_unavailable": len(tiers["unavailable"]),
        "unique_tools_source_mode_only": len(tiers["source_mode_only"]),
        "unique_tools_not_tested": len(tiers["not_tested"]),
        "unique_tools_failed": len(tiers["failed"]),
        "duplicate_tool_calls": duplicate_tools,
        "tiers": tiers,
        "tools": unique_rows,
    }


def verify_sha256sums(sums_path: str | Path) -> dict[str, Any]:
    """Verify every artifact in SHA256SUMS.txt byte-for-byte."""
    spath = Path(sums_path)
    if not spath.is_file():
        return {"exists": False, "path": str(spath), "all_hashes_valid": False, "matched": 0, "total_files": 0, "mismatched": [], "extra_files": []}
    base = spath.parent
    checks: list[dict[str, Any]] = []
    listed_names: set[str] = set()
    for line in spath.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            checks.append({"file": line, "expected": None, "actual": None, "match": False, "error": "malformed_line"})
            continue
        expected, fname = parts[0].strip(), parts[1].strip()
        listed_names.add(fname)
        fpath = base / fname
        if not fpath.is_file():
            checks.append({"file": fname, "expected": expected, "actual": None, "match": False, "error": "missing_file"})
            continue
        actual = sha256_file(fpath)
        checks.append({"file": fname, "expected": expected, "actual": actual, "match": actual == expected})

    extra_files = sorted(
        p.name for p in base.iterdir()
        if p.is_file() and p.name != spath.name and p.name not in listed_names
    )
    mismatched = [c for c in checks if not c["match"]]
    return {
        "exists": True,
        "path": str(spath),
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "total_files": len(checks),
        "matched": sum(1 for c in checks if c["match"]),
        "mismatched": mismatched,
        "extra_unlisted_files": extra_files,
        "all_hashes_valid": len(checks) > 0 and len(mismatched) == 0 and len(extra_files) == 0,
        "checks": checks,
    }


def collect_git_provenance(
    root: str | Path,
    *,
    reported_source_commit: str | None = None,
    build_commit: str | None = None,
    build_artifact_path: str | Path | None = None,
    ignore_prefixes: tuple[str, ...] = ("scripts/", "artifacts/v3.1/01-baseline/", "artifacts/v3.1/02-critical-fixes/"),
) -> dict[str, Any]:
    """Collect real git source/build provenance without fabricating unrecorded commits."""
    repo = Path(root)

    def _git(args: list[str]) -> str:
        proc = subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True, check=False)
        return proc.stdout.strip() if proc.returncode == 0 else ""

    head = _git(["rev-parse", "HEAD"])
    branch = _git(["rev-parse", "--abbrev-ref", "HEAD"])
    status_lines = [ln for ln in _git(["status", "--porcelain"]).splitlines() if ln.strip()]
    tracked_dirty_src = [
        ln for ln in status_lines
        if ln[3:].strip().startswith("src/") or ln[3:].strip().startswith("tests/") or ln[3:].strip().startswith("benchmarks/src/")
    ]

    artifact_info: dict[str, Any] | None = None
    if build_artifact_path is not None:
        ap = Path(build_artifact_path)
        if ap.is_file():
            st = ap.stat()
            artifact_info = {
                "path": str(ap),
                "size_bytes": st.st_size,
                "sha256": sha256_file(ap),
                "mtime_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            }
        else:
            artifact_info = {"path": str(ap), "exists": False}

    source_build_mismatch = bool(build_commit and head and build_commit != head)
    report_commit_mismatch = bool(reported_source_commit and head and reported_source_commit != head)

    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "branch": branch,
        "head_commit": head,
        "reported_source_commit": reported_source_commit,
        "build_commit": build_commit,
        "source_build_commit_mismatch": source_build_mismatch,
        "reported_commit_mismatch": report_commit_mismatch,
        "dirty_src_or_test_files": tracked_dirty_src,
        "working_tree_clean_for_core": len(tracked_dirty_src) == 0,
        "build_artifact": artifact_info,
    }


def audit_report_consistency(
    report_json: dict[str, Any],
    report_md: str | None = None,
    *,
    tool_matrix: dict[str, Any] | None = None,
    sha256sums_path: str | Path | None = None,
    provenance: dict[str, Any] | None = None,
    expected_artifact_names: list[str] | None = None,
    stale_after_commit_ts: float | None = None,
) -> dict[str, Any]:
    """Detect contradictions across unit tests, JSON fields, Markdown text, tool counts, hashes, and provenance."""
    findings: list[dict[str, Any]] = []

    ut = report_json.get("unit_tests", {})
    ran = int(ut.get("ran", 0) or 0)
    passed = int(ut.get("passed", 0) or 0)
    skipped = int(ut.get("skipped", 0) or 0)
    failures = int(ut.get("failures", 0) or 0)
    errors = int(ut.get("errors", 0) or 0)
    ut_ok = bool(ut.get("ok"))

    if ran > 0 and passed == ran and failures == 0 and errors == 0 and skipped == 0 and not ut_ok:
        findings.append({
            "id": "UNIT_TEST_PASSED_OK_CONTRADICTION",
            "severity": "critical",
            "detail": f"unit_tests reports passed={passed}/{ran} (0 failures/errors/skipped) yet ok={ut_ok}.",
        })
    if ut_ok and (ran == 0 or failures > 0 or errors > 0 or skipped > 0 or passed != ran):
        findings.append({
            "id": "UNIT_TEST_FALSE_OK_CONTRADICTION",
            "severity": "critical",
            "detail": f"unit_tests reports ok=True despite ran={ran}, passed={passed}, skipped={skipped}, failures={failures}, errors={errors}.",
        })
    if "exit_code" not in ut or ut.get("exit_code") is None:
        findings.append({
            "id": "MISSING_TEST_EXIT_CODE",
            "severity": "high",
            "detail": "unit_tests lacks independent process exit_code evidence.",
        })

    # Gate B / RTTI edge count parity between JSON and Markdown (legacy RC + canonical FQ04)
    gates = report_json.get("gates", {})
    gate_b = gates.get("Gate_B_PE64_Cpp_Class_Graph", {}).get("summary", {})
    json_rtti = str(gate_b.get("pe64_hierarchy_rtti_on", ""))
    m_json_edges = re.search(r"edges=(\d+)", json_rtti)
    if report_md is not None and m_json_edges:
        json_edges = int(m_json_edges.group(1))
        m_md_edges = re.search(r"pe64_class_hierarchy[^|\n]*?(\d+)\s+edges", report_md)
        if m_md_edges and int(m_md_edges.group(1)) != json_edges:
            findings.append({
                "id": "JSON_VS_MD_INHERITANCE_EDGE_MISMATCH",
                "severity": "high",
                "detail": f"JSON reports edges={json_edges} while Markdown reports {m_md_edges.group(1)} edges.",
            })

    # Canonical FQ v2.0 JSON vs Markdown parity checks
    if report_md is not None and "overall_release_status" in report_json:
        rel_dec = str(report_json["overall_release_status"])
        m_md_dec = re.search(r"\*\*Release Decision\*\*:\s*`([^`]+)`", report_md)
        if m_md_dec and m_md_dec.group(1) != rel_dec:
            findings.append({
                "id": "JSON_VS_MD_RELEASE_DECISION_MISMATCH",
                "severity": "critical",
                "detail": f"JSON overall_release_status={rel_dec} while Markdown reports {m_md_dec.group(1)}.",
            })
        m_md_ut = re.search(r"\*\*Unit Test Suite\*\*:\s*\*\*`(\d+)/(\d+)\s+([A-Z_]+)`\*\*", report_md)
        if m_md_ut:
            md_passed, md_ran, md_verdict = int(m_md_ut.group(1)), int(m_md_ut.group(2)), m_md_ut.group(3)
            if md_passed != passed or md_ran != ran or md_verdict != str(ut.get("verdict", "")):
                findings.append({
                    "id": "JSON_VS_MD_UNIT_TEST_MISMATCH",
                    "severity": "critical",
                    "detail": f"JSON unit_tests={passed}/{ran} {ut.get('verdict')} while Markdown reports {md_passed}/{md_ran} {md_verdict}.",
                })
        fq04_rtti = str(gates.get("FQ04_Class_Graph_And_Type_Recovery", {}).get("summary", {}).get("pe64_hierarchy_rtti_on", ""))
        m_fq04_tot = re.search(r"total=(\d+)", fq04_rtti)
        m_md_fq04 = re.search(r"`FQ04_Class_Graph_And_Type_Recovery`[^\n]*?total=(\d+)", report_md)
        if m_fq04_tot and m_md_fq04 and int(m_fq04_tot.group(1)) != int(m_md_fq04.group(1)):
            findings.append({
                "id": "JSON_VS_MD_INHERITANCE_EDGE_MISMATCH",
                "severity": "high",
                "detail": f"FQ04 JSON total={m_fq04_tot.group(1)} while Markdown reports total={m_md_fq04.group(1)}.",
            })

    # Gate D / FQ08 Unique tool vs call count check
    gate_d = gates.get("Gate_D_Portable_30_Tool_Runtime", {}).get("summary", {})
    if tool_matrix is not None:
        raw_rows = tool_matrix.get("results") if "results" in tool_matrix else tool_matrix.get("raw_call_records", [])
        summary = summarize_unique_tools(raw_rows)
        json_op = gate_d.get("verified_operational_calls")
        if json_op is not None and json_op != summary["unique_tools_operational_verified"]:
            findings.append({
                "id": "DUPLICATE_TOOL_CALL_COUNT_INFLATION",
                "severity": "high",
                "detail": (
                    f"Report cites verified_operational_calls={json_op}, whereas unique operational tools="
                    f"{summary['unique_tools_operational_verified']} (duplicates={list(summary['duplicate_tool_calls'].keys())})."
                ),
            })
        tsum_json = report_json.get("tool_summary")
        if isinstance(tsum_json, dict) and tsum_json:
            if tsum_json.get("unique_tools_operational_verified") != summary["unique_tools_operational_verified"]:
                findings.append({
                    "id": "TOOL_SUMMARY_OP_COUNT_MISMATCH",
                    "severity": "high",
                    "detail": (
                        f"tool_summary.unique_tools_operational_verified={tsum_json.get('unique_tools_operational_verified')} "
                        f"!= matrix unique operational={summary['unique_tools_operational_verified']}."
                    ),
                })

    if sha256sums_path is not None:
        hash_res = verify_sha256sums(sha256sums_path)
        if not hash_res.get("all_hashes_valid"):
            findings.append({
                "id": "SHA256SUMS_INTEGRITY_FAILURE",
                "severity": "critical",
                "detail": f"mismatched={hash_res.get('mismatched')}, extra={hash_res.get('extra_unlisted_files')}",
            })
        if expected_artifact_names and Path(sha256sums_path).is_file():
            base = Path(sha256sums_path).parent
            missing_expected = [n for n in expected_artifact_names if not (base / n).is_file()]
            if missing_expected:
                findings.append({
                    "id": "MISSING_EXPECTED_ARTIFACTS",
                    "severity": "high",
                    "detail": f"Missing expected artifacts: {missing_expected}",
                })
            if stale_after_commit_ts is not None:
                stale = [
                    p.name for p in base.iterdir()
                    if p.is_file() and p.stat().st_mtime < stale_after_commit_ts
                ]
                if stale:
                    findings.append({
                        "id": "STALE_ARTIFACTS_DETECTED",
                        "severity": "medium",
                        "detail": f"Artifacts older than reference timestamp: {stale}",
                    })

    if provenance is not None:
        if provenance.get("source_build_commit_mismatch") or provenance.get("reported_commit_mismatch"):
            findings.append({
                "id": "SOURCE_BUILD_COMMIT_MISMATCH",
                "severity": "high",
                "detail": (
                    f"HEAD={provenance.get('head_commit')}, reported={provenance.get('reported_source_commit')}, "
                    f"build={provenance.get('build_commit')}"
                ),
            })

    return {
        "consistent": len(findings) == 0,
        "finding_count": len(findings),
        "findings": findings,
    }


@dataclass
class CanonicalQualityGateReport:
    """Single source of truth for JSON, Markdown, and release decision verdicts."""

    version: str
    branch: str
    source_commit: str
    build_commit: str | None
    generated_at: str
    release_decision: str  # WINDOWS_CORE_RELEASE_READY | RELEASE_CANDIDATE | NOT_RELEASE_READY
    unit_tests: dict[str, Any]
    binaries: dict[str, Any]
    gates: dict[str, dict[str, Any]]
    release_blockers: list[str] = field(default_factory=list)
    tool_summary: dict[str, Any] = field(default_factory=dict)
    perf_records: list[dict[str, Any]] = field(default_factory=list)

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "2.0",
            "generated_at": self.generated_at,
            "version": self.version,
            "branch": self.branch,
            "source_commit": self.source_commit,
            "build_commit": self.build_commit,
            "overall_release_status": self.release_decision,
            "release_promotion_blockers": self.release_blockers,
            "binaries": self.binaries,
            "unit_tests": self.unit_tests,
            "tool_summary": self.tool_summary,
            "gates": self.gates,
            "process_tree_performance": self.perf_records,
        }

    def render_markdown(self) -> str:
        ut = self.unit_tests
        exe = self.binaries.get("portable_mcp_exe", {})
        lines = [
            f"# Win-Arch {self.version} — Canonical Quality Gate Report",
            "",
            f"- **Release Decision**: `{self.release_decision}`",
            f"- **Branch**: `{self.branch}` | **Source Commit**: `{self.source_commit}` | **Build Commit**: `{self.build_commit or 'UNKNOWN'}`",
            f"- **Generated (UTC)**: `{self.generated_at}`",
            (
                f"- **Unit Test Suite**: **`{ut.get('passed', 0)}/{ut.get('ran', 0)} {ut.get('verdict', 'UNKNOWN')}`** "
                f"(`ok={ut.get('ok')}`, `exit_code={ut.get('exit_code')}`, `{ut.get('skipped', 0)}` skipped, "
                f"`{ut.get('failures', 0)}` failed, `{ut.get('errors', 0)}` errors, `{ut.get('duration_seconds', 0)}s`)"
            ),
            f"- **Portable EXE**: `{exe.get('path', 'N/A')}` (`{exe.get('size_bytes')}` bytes, SHA-256 `{exe.get('sha256')}`)",
            "",
            "## Release Gate Verdict Matrix",
            "",
            "| Gate | Status | Summary |",
            "| --- | --- | --- |",
        ]
        for gname, gbody in self.gates.items():
            summary_str = json.dumps(gbody.get("summary", {}), ensure_ascii=False)
            if len(summary_str) > 220:
                summary_str = summary_str[:217] + "..."
            lines.append(f"| `{gname}` | **{gbody.get('status')}** | `{summary_str}` |")

        if self.perf_records:
            lines.extend([
                "",
                "## Process-Tree Performance Summary",
                "",
                "| Fixture | Mode | Wall Clock | Python CPU | Peak Process-Tree RSS | Peak Tree Private |",
                "| --- | --- | --- | --- | --- | --- |",
            ])
            for r in self.perf_records:
                lines.append(
                    f"| `{r.get('fixture')}` | `{r.get('mode')}` | {r.get('wall_clock_seconds')}s | "
                    f"{r.get('python_self_cpu_seconds')}s | **{r.get('peak_process_tree_rss_mb')} MB** | "
                    f"{r.get('peak_process_tree_private_mb')} MB |"
                )

        lines.extend(["", "## Release Blockers & Scope Limitations"])
        if self.release_blockers:
            for idx, blk in enumerate(self.release_blockers, 1):
                lines.append(f"{idx}. {blk}")
        else:
            lines.append("- None.")
        lines.append("")
        return "\n".join(lines)
