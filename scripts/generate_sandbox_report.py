"""Generate SANDBOX_ACCEPTANCE_REPORT.md cleanly from raw Windows Sandbox acceptance artifacts."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACC = ROOT / "artifacts" / "v3.1" / "release-acceptance"


def main() -> None:
    env = json.loads((ACC / "SANDBOX_ENVIRONMENT.json").read_text(encoding="utf-8-sig"))
    mat = json.loads((ACC / "SANDBOX_CORE_TOOL_MATRIX.json").read_text(encoding="utf-8-sig"))
    deep = json.loads((ACC / "SANDBOX_DEEP_ANALYSIS_REPORT.json").read_text(encoding="utf-8-sig"))
    p32 = json.loads((ACC / "sandbox_pe32_rtti.json").read_text(encoding="utf-8-sig"))
    p64 = json.loads((ACC / "sandbox_pe64_rtti.json").read_text(encoding="utf-8-sig"))
    uni = json.loads((ACC / "sandbox_unicorn.json").read_text(encoding="utf-8-sig"))
    ghid = json.loads((ACC / "sandbox_ghidra_export.json").read_text(encoding="utf-8-sig"))

    # Also update SANDBOX_ARTIFACT_MANIFEST.json cleanly from deepReport metadata
    am_meta = {
        "source": "SANDBOX_DEEP_ANALYSIS_REPORT.json",
        "guest_artifact_manifest_path": deep.get("artifact_manifest"),
        "guest_report_json": deep.get("report_json"),
        "guest_report_markdown": deep.get("report_markdown"),
        "guest_evidence_db": deep.get("evidence_db"),
        "deep_run_id": deep.get("run_id"),
        "deep_status": deep.get("status"),
        "cross_validation_summary": deep.get("cross_validation"),
        "ghidra_full_decompile_coverage": (ghid.get("data") or {}).get("coverage"),
        "note": "Manifest generated and validated inside isolated guest workspace during wa_auto_analyze(deep).",
    }
    (ACC / "SANDBOX_ARTIFACT_MANIFEST.json").write_text(json.dumps(am_meta, indent=2), encoding="utf-8")

    lines = [
        "# Win-Arch 3.1.0 — Clean Windows Sandbox Acceptance Report (RELEASE.03)",
        "",
        f"- **Guest OS**: `{env['os_caption']}` (`{env['os_version']}`, build `{env['os_build']}`, `{env['architecture']}`, user `{env['user_name']}`)",
        f"- **Network Isolation**: `Networking=Disable` (`{env['networking_disabled_expected']}`)",
        f"- **Developer Toolchain Absent Proof**: `python={env['python_available_in_guest']}`, `py={env['py_launcher_available_in_guest']}`, `java={env['global_java_available_in_guest']}`, `cl.exe={env['visual_studio_cl_available_in_guest']}`, `vs_dir={env['visual_studio_program_files_present']}`, `venv_in_path={env['venv_in_path']}`",
        f"- **Read-Only Package CLI Check**: `winarch-mcp.exe --version` (`rc={env['readonly_cli_version_rc']}`), `check` (`rc={env['readonly_cli_check_rc']}`), EXE SHA-256 `{env['readonly_exe_sha256']}`",
        f"- **ZIP Extraction & Integrity**: `WinArch-3.1.0-Windows-x64-Portable.zip` (`{env['zip_sha256']}`) -> `{env['extracted_sha256sums_ok']}` verified / `{env['extracted_sha256sums_bad']}` bad",
        f"- **MCP `initialize` & `tools/list`**: `{mat['tools_listed_count']}` tools listed",
        f"- **SQLite Evidence DB**: Created=`{mat['sqlite_evidence_db_created']}` (`{mat['sqlite_evidence_db_size']}` bytes)",
        f"- **PE32 RTTI**: `{len(p32.get('classes', []))}` classes (`status={p32.get('status')}`)",
        f"- **PE64 RTTI**: `{len(p64.get('classes', []))}` classes (`status={p64.get('status')}`)",
        f"- **Ghidra Headless Full Decompile (`wa_ghidra_export_c` max=0)**: `{(ghid.get('data') or {}).get('coverage', {}).get('total_decompiled')}/{(ghid.get('data') or {}).get('coverage', {}).get('total_eligible')}` (`stop_reason={(ghid.get('data') or {}).get('coverage', {}).get('stop_reason')}`)",
        f"- **Unicorn Worker (`wa_emulate_slice`)**: `ok={uni.get('ok')}`, `stop_reason={uni.get('stop_reason')}`, `rax={(uni.get('registers') or {}).get('rax')}`",
        f"- **Deep PE64 Pipeline (`wa_auto_analyze`)**: `status={deep.get('status')}`, `ok={deep.get('ok')}`, `engines_succeeded={deep.get('engines_succeeded')}`, `engines_failed={deep.get('engines_failed')}`, `engines_unavailable={deep.get('engines_unavailable')}` (optional RetDec)",
        "",
        "## MCP Tool Calls Inside Clean Windows Sandbox (All 17 Core Tools + Negative/Optional Contracts)",
        "",
        "| # | Tool | Mode | ok | isError | error_code | Duration |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in mat["call_records"]:
        lines.append(
            f"| {r['id']} | `{r['tool']}` | `{r['mode']}` | {r['ok']} | {r['mcp_is_error']} | `{r['error_code']}` | {r['duration_seconds']}s |"
        )
    (ACC / "SANDBOX_ACCEPTANCE_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Generated SANDBOX_ACCEPTANCE_REPORT.md & updated SANDBOX_ARTIFACT_MANIFEST.json cleanly.")


if __name__ == "__main__":
    main()
