"""RELEASE.04: Wait for remote GitHub Actions CI run, collect job/step breakdown & raw log."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACC = ROOT / "artifacts" / "v3.1" / "release-acceptance"
ACC.mkdir(parents=True, exist_ok=True)
RUN_ID = int(sys.argv[1]) if len(sys.argv) > 1 else 46876991127


def get_git_token() -> str | None:
    try:
        proc = subprocess.run(
            ["git", "credential", "fill"],
            input="protocol=https\nhost=github.com\n\n",
            capture_output=True, text=True, timeout=10,
        )
        for ln in proc.stdout.splitlines():
            if ln.startswith("password="):
                return ln.split("=", 1)[1].strip()
    except Exception:
        pass
    return None


def gh_api(path: str, token: str | None = None, binary: bool = False):
    url = path if path.startswith("http") else f"https://api.github.com{path}"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "winarch-ci-monitor"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read()
        return data if binary else json.loads(data.decode("utf-8"))


def main() -> None:
    token = get_git_token()
    run_info = {}
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        run_info = gh_api(f"/repos/tcandt/win-arch/actions/runs/{RUN_ID}", token)
        status = run_info.get("status")
        conc = run_info.get("conclusion")
        print(f"[CI] run_id={RUN_ID} status={status} conclusion={conc}", flush=True)
        if status == "completed":
            break
        time.sleep(15)

    jobs_data = gh_api(f"/repos/tcandt/win-arch/actions/runs/{RUN_ID}/jobs", token)
    jobs = jobs_data.get("jobs", [])

    raw_log_text = ""
    log_status = "UNAVAILABLE_WITHOUT_TOKEN"
    if token:
        try:
            zbytes = gh_api(f"/repos/tcandt/win-arch/actions/runs/{RUN_ID}/logs", token, binary=True)
            with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
                parts = []
                for name in sorted(zf.namelist()):
                    parts.append(f"===== {name} =====\n" + zf.read(name).decode("utf-8", errors="replace"))
                raw_log_text = "\n".join(parts)
            log_status = "DOWNLOADED_FROM_GITHUB_API"
        except Exception as exc:
            log_status = f"API_LOG_ERROR: {exc}"

    if not raw_log_text:
        # Fallback: record full structured job & step details from GitHub API
        lines = [f"Run ID: {RUN_ID}", f"Status: {run_info.get('status')}", f"Conclusion: {run_info.get('conclusion')}"]
        for j in jobs:
            lines.append(f"Job {j['id']} ({j['name']}) runner={j.get('runner_name')} conclusion={j.get('conclusion')}")
            for s in j.get("steps", []):
                lines.append(f"  Step {s['number']}: {s['name']} -> {s['conclusion']} ({s.get('started_at')} .. {s.get('completed_at')})")
        raw_log_text = "\n".join(lines) + "\n"

    (ACC / "GITHUB_CI_WORKFLOW_LOG.txt").write_text(raw_log_text, encoding="utf-8")

    ci_doc = {
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository": "tcandt/win-arch",
        "branch": run_info.get("head_branch"),
        "workflow_name": run_info.get("name"),
        "run_id": RUN_ID,
        "run_number": run_info.get("run_number"),
        "head_sha": run_info.get("head_sha"),
        "event": run_info.get("event"),
        "status": run_info.get("status"),
        "conclusion": run_info.get("conclusion"),
        "html_url": run_info.get("html_url"),
        "log_fetch_status": log_status,
        "jobs": [
            {
                "id": j["id"],
                "name": j["name"],
                "runner_name": j.get("runner_name"),
                "runner_os": j.get("labels"),
                "status": j["status"],
                "conclusion": j.get("conclusion"),
                "steps": [
                    {
                        "number": s["number"],
                        "name": s["name"],
                        "status": s["status"],
                        "conclusion": s.get("conclusion"),
                        "started_at": s.get("started_at"),
                        "completed_at": s.get("completed_at"),
                    }
                    for s in j.get("steps", [])
                ],
            }
            for j in jobs
        ],
    }
    (ACC / "GITHUB_CI_RUN.json").write_text(json.dumps(ci_doc, indent=2), encoding="utf-8")

    md = [
        "# Win-Arch 3.1.0 — Remote GitHub Actions CI Results (RELEASE.04)",
        "",
        f"- **Workflow**: `{ci_doc['workflow_name']}` (Run ID `{RUN_ID}`, Run #{ci_doc['run_number']})",
        f"- **URL**: {ci_doc['html_url']}",
        f"- **Branch / Commit**: `{ci_doc['branch']}` @ `{ci_doc['head_sha']}`",
        f"- **Status / Conclusion**: `{ci_doc['status']}` / **`{ci_doc['conclusion']}`**",
        f"- **Log Capture**: `{log_status}` (`GITHUB_CI_WORKFLOW_LOG.txt`)",
        "",
        "## Job & Step Matrix",
        "",
    ]
    for j in ci_doc["jobs"]:
        md.append(f"### Job `{j['name']}` (`{j['conclusion']}`, runner `{j['runner_name']}`)")
        md.append("")
        md.append("| # | Step | Status | Conclusion |")
        md.append("| --- | --- | --- | --- |")
        for s in j["steps"]:
            md.append(f"| {s['number']} | {s['name']} | {s['status']} | **{s['conclusion']}** |")
        md.append("")
    (ACC / "GITHUB_CI_RESULTS.md").write_text("\n".join(md), encoding="utf-8")
    print(f"CI FINISHED: conclusion={ci_doc['conclusion']} log={log_status}", flush=True)


if __name__ == "__main__":
    main()
