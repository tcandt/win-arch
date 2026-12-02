"""Read-only workspace drift audit with a fail-closed two-snapshot gate."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT/"workspace/Mobot-layer4-analysis"
DEEP = WORK/"deep_static"
TARGET = WORK/"elf_copies/libhotgirl-x86.so"
EXPECTED = "f779fbb6694171ecfb805e3094352cffcc347127eaa6440ffbef79ce65239c35"
OUTPUT = DEEP/"workspace_drift_audit.json"
REPORT = WORK/"LAYER4_MONOLITH_AND_DRIFT_AUDIT.md"
SOURCE = DEEP/"blind_spot_closure_validation.json"


def utc():
    return datetime.now(timezone.utc).isoformat()


def timestamp(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat()


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024*1024), b""):
            h.update(block)
    return h.hexdigest()


def delta(first, second):
    return [dict(path=p, t0=first.get(p), t1=second.get(p),
                 kind="added" if p not in first else "removed" if p not in second else "modified")
            for p in sorted(first.keys() | second.keys()) if first.get(p) != second.get(p)]


def snapshot(excluded):
    started, hashes, metadata, errors = utc(), {}, {}, []
    def walk_error(exc):
        errors.append(dict(path=str(exc.filename), error=str(exc), kind="directory_enumeration"))
    for folder, directories, files in os.walk(WORK, followlinks=False, onerror=walk_error):
        for name in list(directories):
            path = Path(folder)/name
            try:
                if path.is_symlink() or path.is_junction():
                    errors.append(dict(path=str(path), kind="unfollowed_link_directory"))
                    directories.remove(name)
            except OSError as exc:
                errors.append(dict(path=str(path), kind="directory_stat", error=str(exc)))
                directories.remove(name)
        for name in sorted(files):
            path = Path(folder)/name
            if path in excluded:
                continue
            relative = path.relative_to(WORK).as_posix()
            try:
                before = path.stat(follow_symlinks=False)
                if not stat.S_ISREG(before.st_mode) or path.is_symlink():
                    errors.append(dict(path=relative, kind="not_regular_file"))
                    continue
                value = digest(path)
                after = path.stat(follow_symlinks=False)
                hashes[relative] = value
                metadata[relative] = dict(size=after.st_size, mtime_utc=timestamp(after.st_mtime),
                                          mtime_ns=after.st_mtime_ns)
                if (before.st_size, before.st_mtime_ns, before.st_ino) != (
                        after.st_size, after.st_mtime_ns, after.st_ino):
                    errors.append(dict(path=relative, kind="changed_during_hash_read"))
            except OSError as exc:
                errors.append(dict(path=relative, kind="unreadable_file", error=str(exc)))
    return dict(started_at_utc=started, completed_at_utc=utc(), manifest=hashes,
                file_metadata=metadata, file_count=len(hashes), errors=errors,
                manifest_sha256=hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest())


def self_test():
    assert delta({"a": "1"}, {"a": "2"}) == [
        dict(path="a", t0="1", t1="2", kind="modified")]
    assert {r["kind"] for r in delta({"a": "1"}, {"b": "2"})} == {"removed", "added"}
    assert delta({"a": "1"}, {"a": "1"}) == []
    assert not gate_equal({"manifest": {"a": "1"}, "errors": [dict(kind="locked")]},
                          {"manifest": {"a": "1"}, "errors": []})
    return dict(passed=True, cases=["changed_hash", "added_removed", "equal",
                                    "identical_partial_manifest_fails_closed"])


def gate_equal(first, second):
    return first["manifest"] == second["manifest"] and not first["errors"] and not second["errors"]


def historical(source):
    emissions = []
    for name in ("data_writes_bias_algebra.json", "data_writes_unicorn_checks.json",
                 "monolith_boundary_context.json", "fallback_xrefs_seeded.json",
                 "blind_spot_closure_validation.json"):
        path = DEEP/name
        content = json.loads(path.read_text(encoding="utf-8"))
        provenance = content.get("provenance", {})
        emissions.append(dict(path=path.relative_to(WORK).as_posix(),
                              generated_at_utc=provenance.get("generated_at_utc"),
                              script=provenance.get("script"), current_sha256=digest(path)))
    times = [datetime.fromisoformat(r["generated_at_utc"]) for r in emissions
             if r["generated_at_utc"]]
    lower, upper = min(times), max(times)
    rows, groups = [], defaultdict(list)
    for record in source["changed_prior_files"]:
        path = Path(record["path"])
        if not path.is_relative_to(WORK):
            raise ValueError("Historical drift path outside selected workspace")
        relative = path.relative_to(WORK).as_posix()
        row = dict(path=relative, historical_before=record["before"],
                   historical_after=record["after"])
        try:
            info = path.stat()
            mtime = datetime.fromtimestamp(info.st_mtime, timezone.utc)
            row.update(current_sha256=digest(path), mtime_utc=mtime.isoformat(), size=info.st_size,
                       current_matches_recorded_after=digest(path) == record["after"],
                       mtime_within_receipt_emission_window=lower <= mtime <= upper,
                       seconds_from_nearest_receipt=min(abs((mtime-t).total_seconds()) for t in times))
        except OSError as exc:
            row["observation_error"] = str(exc)
        groups[path.parent.relative_to(WORK).as_posix()].append(row)
        rows.append(row)
    grouped = []
    for directory, members in sorted(groups.items()):
        mtimes = [r["mtime_utc"] for r in members if "mtime_utc" in r]
        grouped.append(dict(directory=directory, file_count=len(members),
                            mtime_utc_earliest=min(mtimes) if mtimes else None,
                            mtime_utc_latest=max(mtimes) if mtimes else None,
                            mtime_within_receipt_window_count=sum(
                                r.get("mtime_within_receipt_emission_window", False) for r in members)))
    return dict(recorded_changed_count=source["changed_prior_file_count"], observed_rows=len(rows),
                groups=grouped, files=rows, closure_receipt_timestamps=emissions,
                receipt_emission_window=dict(start_utc=lower.isoformat(), end_utc=upper.isoformat()),
                qualification="Current mtimes are not historical write events. Receipt timestamps "
                              "are completion/emission observations, not full execution intervals.")


def producer_traces(second, history):
    traces, reports = [], []
    for path, meta in second["file_metadata"].items():
        name = Path(path).name.lower()
        if name.endswith((".log", ".lock", ".lock~", ".lck")) or "lock" in name:
            traces.append(dict(path=path, **meta, evidence="filename_and_metadata_only"))
        if path.startswith("reports/") and name.endswith((".md", ".json", ".txt")):
            reports.append(dict(path=path, **meta))
    for error in second["errors"]:
        if "lock" in error.get("path", "").lower():
            traces.append(dict(**error, evidence="lock_filename_and_read_failure"))
    matches = []
    for report in reports:
        t = datetime.fromisoformat(report["mtime_utc"])
        near = [r["path"] for r in history["files"] if "mtime_utc" in r and abs(
            (datetime.fromisoformat(r["mtime_utc"])-t).total_seconds()) <= 2]
        if near:
            matches.append(dict(report=report["path"], mtime_utc=report["mtime_utc"],
                                changed_files_within_two_seconds=near))
    return dict(lock_and_log_candidates=traces, report_timestamp_correlations=matches,
                attribution="Unattributed. Filenames, timestamps and read locks do not identify "
                            "a writer process or prove which producer changed the 114 files.",
                log_contents_read=False, processes_started_or_stopped=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--interval", type=float, default=6)
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    if not 5 <= args.interval <= 10:
        parser.error("--interval must be between 5 and 10 seconds")
    for path in (OUTPUT, REPORT):
        if path.exists():
            raise FileExistsError("Refusing to overwrite "+str(path))
    source_hash, elf_before, script_before = digest(SOURCE), digest(TARGET), digest(__file__)
    if elf_before != EXPECTED:
        raise ValueError("Input ELF hash mismatch")
    source = json.loads(SOURCE.read_text(encoding="utf-8"))
    history = historical(source)
    first = snapshot({OUTPUT, REPORT})
    print(json.dumps(dict(stage="T0_complete", files=first["file_count"],
                          errors=len(first["errors"]), wait_seconds=args.interval)), flush=True)
    pause_start = time.monotonic()
    time.sleep(args.interval)
    waited = time.monotonic()-pause_start
    second = snapshot({OUTPUT, REPORT})
    changes = delta(first["manifest"], second["manifest"])
    elf_after = digest(TARGET)
    source_unchanged = source_hash == digest(SOURCE)
    script_unchanged = script_before == digest(__file__)
    passed = gate_equal(first, second) and elf_after == EXPECTED and source_unchanged and script_unchanged
    result = dict(schema_version=1, historical_drift=history,
                  producer_evidence=producer_traces(second, history),
                  snapshots=dict(T0=first, T1=second), observed_wait_seconds=waited,
                  gate=dict(passed=passed, t0_t1_hash_manifests_equal=not changes,
                            changed_file_count=len(changes), changes=changes,
                            unreadable_or_unstable_observations=len(first["errors"])+len(second["errors"]),
                            source_receipt_unchanged=source_unchanged, audit_script_unchanged=script_unchanged,
                            phase_1_to_3_authorized_by_gate=passed),
                  elf_sha_before=elf_before, elf_sha_after=elf_after,
                  excluded_new_outputs=[str(OUTPUT), str(REPORT)],
                  native_payload_execution=False)
    result["provenance"] = dict(
        schema_version=1, generated_at_utc=utc(), self_test_passed=True,
        script=dict(path=str(Path(__file__).resolve()), sha256=script_before),
        inputs=[dict(path=str(TARGET), sha256=elf_before), dict(path=str(SOURCE), sha256=source_hash),
                *[dict(path=str(WORK/r["path"]), sha256=r["current_sha256"])
                  for r in history["closure_receipt_timestamps"]]],
        coordinate_system="ELF_VA zero-based; GOT_VA=0xea78f0; no payload loading")
    with OUTPUT.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=True)
        stream.write("\n")
    if not passed:
        lines = [
            "# Workspace Integrity Gate 0", "",
            "Cổng 0: **DỪNG**. Không chạy Pha 1–3.", "",
            f"- Hai manifest cách nhau {waited:.3f} giây: {len(changes)} đường dẫn đổi hash/thêm/xóa.",
            f"- T0 đọc được {first['file_count']} file; T1 đọc được {second['file_count']} file.",
            f"- Số quan sát không đọc được hoặc biến đổi ngay khi hash: "
            f"{len(first['errors'])+len(second['errors'])}.",
            f"- ELF trước/sau: `{elf_before}` / `{elf_after}`.", "",
            "## File đang biến đổi", ""]
        lines += [f"- `{r['path']}`: {r['kind']}; `{r['t0']}` -> `{r['t1']}`."
                  for r in changes]
        if not changes:
            lines.append("Không quan sát sai khác giữa các hash đọc được; cổng vẫn chặn nếu manifest không đầy đủ.")
        lines += ["", "## Lỗi quan sát", ""]
        lines += [f"- {stage}: `{r['path']}`; {r['kind']}; {r.get('error', '')}"
                  for stage, snap in (("T0", first), ("T1", second)) for r in snap["errors"]]
        lines += ["", "## 114 sai khác lịch sử", "",
                  "| Thư mục | Số file | mtime UTC sớm nhất | mtime UTC muộn nhất |",
                  "|---|---:|---|---|"]
        lines += [f"| `{g['directory']}` | {g['file_count']} | {g['mtime_utc_earliest']} | "
                  f"{g['mtime_utc_latest']} |" for g in history["groups"]]
        lines += ["", "Receipt đầy đủ: `deep_static/workspace_drift_audit.json`.",
                  "mtime hiện tại và timestamp receipt không đủ để quy kết tiến trình ghi hoặc khôi phục lịch sử thực thi.",
                  "Dấu vết log/lock và tương quan timestamp chỉ là bằng chứng ứng viên; không chạy hoặc dừng producer.",
                  "Cần cô lập các producer đang ghi/giữ lock rồi thực hiện một lần kiểm tra mới với tên output mới.",
                  "Không sửa, khôi phục hoặc ghi đè artifact cũ; không sửa src/, không chạy build_exe.bat, "
                  "không nạp payload bằng OS, không ghi workspace/AutoKHT-analysis/.", ""]
        with REPORT.open("x", encoding="utf-8") as stream:
            stream.write("\n".join(lines))
    print(json.dumps(dict(gate_passed=passed, changed_files=len(changes),
                          errors=result["gate"]["unreadable_or_unstable_observations"],
                          historical_groups=history["groups"], receipt=str(OUTPUT),
                          stopped_before_phase_1=not passed)))


if __name__ == "__main__":
    main()
