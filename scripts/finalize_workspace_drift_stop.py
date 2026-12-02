"""Record a failed post-T1 workspace gate; never run the blocked analysis phases."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
from audit_workspace_drift import snapshot, delta, digest, WORK, TARGET, EXPECTED

ROOT = Path(__file__).resolve().parents[1]
DEEP = WORK/"deep_static"
GATE = DEEP/"workspace_drift_audit.json"
OUTPUT = DEEP/"workspace_drift_stop.json"
REPORT = WORK/"LAYER4_MONOLITH_AND_DRIFT_AUDIT.md"


def self_test():
    assert delta({"a":"1"},{"a":"2"})[0]["kind"]=="modified"
    assert delta({"a":"1"},{"a":"1"})==[]
    assert delta({},{"b":"2"})[0]["kind"]=="added"
    return dict(passed=True,cases=["modified","equal","added"])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    tests=self_test()
    if args.self_test:
        print(json.dumps(tests));return
    for path in (OUTPUT,REPORT):
        if path.exists():
            raise FileExistsError("Refusing overwrite "+str(path))
    gate=json.loads(GATE.read_text(encoding="utf-8"))
    excluded={OUTPUT,REPORT,DEEP/"workspace_drift_audit.json",
              DEEP/"indirect_monolith_refs.json",DEEP/"monolith_ends_and_callee.json",
              DEEP/"monolith_drift_validation.json"}
    stopped=snapshot(excluded)
    changes=delta(gate["snapshots"]["T1"]["manifest"],stopped["manifest"])
    if not changes and not stopped["errors"]:
        raise RuntimeError("Stop snapshot no longer shows drift; do not silently resume phases")
    now=datetime.now(timezone.utc).isoformat()
    result=dict(schema_version=1,generated_at_utc=now,
                status="stopped_before_phase_1_analysis",
                gate_0_two_snapshots_passed=gate["gate"]["passed"],
                post_t1_workspace_gate_passed=False,
                phase_1_analysis_executed=False,phase_2_executed=False,
                t2_after_phases_available=False,
                stop_snapshot=stopped,changes_from_t1=changes,
                change_counts={k:sum(r["kind"]==k for r in changes)
                               for k in ("added","removed","modified")},
                elf_sha256_at_stop=digest(TARGET),
                elf_matches_expected=digest(TARGET)==EXPECTED,
                provenance=dict(schema_version=1,generated_at_utc=now,self_test_passed=True,
                    script=dict(path=str(Path(__file__).resolve()),sha256=digest(__file__)),
                    inputs=[dict(path=str(p),sha256=digest(p)) for p in (
                        TARGET,GATE,ROOT/"scripts/audit_workspace_drift.py",
                        ROOT/"scripts/monolith_audit_common.py")],
                    coordinate_system="ELF_VA zero-based; no payload execution"),
                attribution="Unattributed external workspace writes; no process identity established.",
                native_payload_execution=False)
    with OUTPUT.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,indent=2,ensure_ascii=True);stream.write("\n")
    lines=["# LAYER4 Monolith And Drift Audit","",
           "Kết quả: **DỪNG tại cổng toàn vẹn trước Pha 1**. Pha 1–2 chưa được chạy.","",
           "## Cổng 0","",
           f"T0 và T1 có {gate['snapshots']['T0']['file_count']} file, cách nhau "
           f"{gate['observed_wait_seconds']:.3f} giây; hash manifest bằng nhau, 0 sai khác và 0 lỗi đọc.",
           f"T0: `{gate['snapshots']['T0']['started_at_utc']}` -> "
           f"`{gate['snapshots']['T0']['completed_at_utc']}`.",
           f"T1: `{gate['snapshots']['T1']['started_at_utc']}` -> "
           f"`{gate['snapshots']['T1']['completed_at_utc']}`.","",
           "Cổng lặp lại ở đầu Pha 1 phát hiện workspace đổi sau T1 và chặn trước khi phân tích. "
           "Tstop là snapshot khi dừng, không phải T2 sau hai pha. Không thể tuyên bố T0 == T1 == T2.","",
           "## 114 sai khác vòng trước","",
           "| Thư mục | File | mtime UTC sớm nhất | mtime UTC muộn nhất |",
           "|---|---:|---|---|"]
    history=gate["historical_drift"]
    for g in history["groups"]:
        lines.append(f"| `{g['directory']}` | {g['file_count']} | {g['mtime_utc_earliest']} | "
                     f"{g['mtime_utc_latest']} |")
    matches=sum(r.get("current_matches_recorded_after",False) for r in history["files"])
    lines+=["",f"{matches}/114 file khớp hash sau đã ghi trong receipt vòng trước. "
            "mtime hiện tại của 114 file nằm trong khoảng phát hành receipt vòng trước. "
            "Đó không phải lịch sử ghi đáng tin cậy hoặc timestamp bắt đầu/kết thúc thực thi của từng script.",
            f"Dấu vết filename/metadata log hoặc lock: "
            f"{len(gate['producer_evidence']['lock_and_log_candidates'])} ứng viên; "
            f"tương quan mtime báo cáo ±2 giây: "
            f"{len(gate['producer_evidence']['report_timestamp_correlations'])} báo cáo. "
            "Không xác định được PID hay producer cụ thể; không đọc nội dung payload hoặc chạy/dừng tiến trình.","",
            "## Thay đổi sau T1","",
            f"Snapshot dừng: `{stopped['started_at_utc']}` -> `{stopped['completed_at_utc']}`. "
            f"Đếm được {len(changes)} đường dẫn sai khác: "
            f"{result['change_counts']['modified']} file cũ sửa, "
            f"{result['change_counts']['added']} file thêm, "
            f"{result['change_counts']['removed']} file mất. Lỗi quan sát: {len(stopped['errors'])}.","",
            "| File | Loại |","|---|---|"]
    lines += [f"| `{r['path']}` | {r['kind']} |" for r in changes]
    lines += ["","Đầy đủ SHA-256 trước/sau và manifest: `deep_static/workspace_drift_stop.json`. "
              "Đây là sai khác giữa các snapshot; không quy kết nguồn ghi và không khôi phục file.","",
              "## Trạng thái pha phân tích","",
              "- Pha 1: chỉ tạo script và chạy self-test; main bị chặn ở kiểm tra toàn vẹn đầu vào, "
              "chưa quét FDE/GOT/fallback, chưa tạo `indirect_monolith_refs.json`.",
              "- Pha 2: chưa chạy, chưa tạo `monolith_ends_and_callee.json`.",
              "- Chưa có T2 sau pha phân tích. Không kết luận về PIC mở rộng, GOT, footer hoặc hành vi callee.","",
              "## Toàn vẹn và tái lập","",
              f"ELF SHA-256 tại lúc dừng: `{result['elf_sha256_at_stop']}`; "
              f"khớp yêu cầu: `{result['elf_matches_expected']}`.",
              "Không sửa `src/`, không chạy `build_exe.bat`, không chạy/nạp payload bằng OS, "
              "không ghi `workspace/AutoKHT-analysis/`, không sửa/khôi phục/ghi đè JSON hoặc báo cáo cũ.",
              "Script và output dùng chế độ tạo mới độc quyền. Cần cô lập các producer của thư mục này "
              "trước một lần kiểm toán mới; không tự động đặt lại baseline để bỏ qua drift.","",
              "Lệnh đã chạy từ `C:\\Users\\TINH-NGUYEN\\Music\\mcp`:","",
              "```powershell",
              ".venv\\Scripts\\python.exe -B scripts\\audit_workspace_drift.py --self-test",
              ".venv\\Scripts\\python.exe -B scripts\\audit_workspace_drift.py --interval 6",
              ".venv\\Scripts\\python.exe -B scripts\\audit_indirect_monolith_refs.py --self-test",
              ".venv\\Scripts\\python.exe -B scripts\\audit_indirect_monolith_refs.py",
              "# Lenh tren bi chan tai cong toan ven truoc phan tich.",
              ".venv\\Scripts\\python.exe -B scripts\\finalize_workspace_drift_stop.py --self-test",
              ".venv\\Scripts\\python.exe -B scripts\\finalize_workspace_drift_stop.py",
              "```","",
              "Các lệnh main từ chối ghi đè output đã tồn tại. Self-test có thể chạy lại; "
              "lần kiểm toán mới cần tên output/phiên mới, giữ nguyên receipt phiên này.",""]
    with REPORT.open("x",encoding="utf-8") as stream:
        stream.write("\n".join(lines))
    print(json.dumps(dict(status=result["status"],changes=result["change_counts"],
                          observed_paths=len(changes),errors=len(stopped["errors"]),
                          elf_matches_expected=result["elf_matches_expected"],report=str(REPORT))))


if __name__=="__main__":
    main()
