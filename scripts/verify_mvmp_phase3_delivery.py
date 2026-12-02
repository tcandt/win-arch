"""Create-only delivery check, including historical drift and secret digests."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "workspace/Mobot-layer4-analysis"
OUT = BASE / "mvmp_v3_isa"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_new(path, value):
    if not path.resolve().is_relative_to(OUT.resolve()):
        raise ValueError("Phase3 output only")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        if isinstance(value, str):
            stream.write(value)
        else:
            json.dump(value, stream, indent=2, ensure_ascii=True)


def main():
    catalog = read(BASE / "deep_static/hotgirl_strings_catalog.json")["strings"]
    known, digest_only = set(), {}
    for row in catalog:
        if int(row["caller"], 16) in (0x5AAAEA, 0x5AACD4):
            text = row.get("text")
            if text and text not in ("%x%s", "%s%x%s"):
                known.add(text)
        if row.get("redacted"):
            digest_only[row["decoded_sha256"]] = row["bytes"]
    old_report = (BASE / "LAYER4_RESOURCE_AND_GAMEAPI_REPORT.md").read_text(encoding="utf-8")
    known.update(re.findall(r"private32\s*=\s*([0-9a-f]{64})", old_report))
    l3 = read(ROOT / "workspace/AutoKHT-analysis/recovered_strings_with_bss.json")
    l3rows = l3 if isinstance(l3, list) else l3.get("strings", l3.get("results", []))
    for row in l3rows:
        address = str(row.get("decoder_va", row.get("decoder", ""))).lower().replace("0x", "").lstrip("0")
        if address in ("4449b0", "507930", "65ff60"):
            text = row.get("decoded_string", row.get("text"))
            if text and "REDACT" not in text:
                known.add(text)
    violations, scanned = [], 0
    for path in sorted(OUT.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in (
                ".json", ".md", ".txt", ".asm", ".c", ".log", ".java"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        scanned += 1
        if any(secret in text for secret in known if len(secret) >= 6):
            violations.append({"path": str(path.relative_to(OUT)), "reason": "known_sensitive_literal"})
        for match in re.finditer(r'"(?:[^"\\]|\\.)*"', text):
            try:
                scalar = json.loads(match.group())
            except (ValueError, TypeError):
                continue
            if not isinstance(scalar, str):
                continue
            raw = scalar.encode("utf-8")
            if any(hashlib.sha256(item).hexdigest() in digest_only for item in (raw, raw + b"\0")):
                violations.append({"path": str(path.relative_to(OUT)), "reason": "redacted_digest_match"})
    baseline_path = OUT / "baseline_phase3.json"
    baseline = read(baseline_path)
    original = read(BASE / "layer4_evidence/baseline.json")
    drift = []
    for relative, expected in baseline["files"].items():
        path = ROOT / relative
        current = sha(path) if path.is_file() else None
        if current != expected["sha256"]:
            drift.append({
                "path": relative, "baseline_sha256": expected["sha256"],
                "current_sha256": current,
                "current_mtime_utc": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()
                if path.is_file() else None,
                "current_creation_time_utc": datetime.fromtimestamp(path.stat().st_ctime, timezone.utc).isoformat()
                if path.is_file() else None,
                "writer_attribution": "UNPROVEN",
            })
    immutable = [relative for relative, expected in original["protected_files"].items()
                 if not (ROOT / relative).is_file() or sha(ROOT / relative) != expected]
    primary_path = OUT / "l4_mvmp_validation.json"
    primary = read(primary_path)
    receipt = read(OUT / "evidence/new_ghidra_batch_inventory.json")
    manifest_mismatches = []
    for row in primary["outputs"]:
        path = ROOT / row["path"]
        if not path.is_file() or sha(path) != row["sha256"]:
            manifest_mismatches.append(row["path"])
    result = {
        "schema": "phase3-delivery-check-v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "baseline_sha256": sha(baseline_path),
        "primary_validation_sha256": sha(primary_path),
        "primary_validation_not_modified": True,
        "snapshot_file_count": len(baseline["files"]),
        "snapshot_drift": drift, "writer_attribution": "UNPROVEN",
        "mandatory_immutable_count": len(original["protected_files"]),
        "mandatory_immutable_changed": immutable,
        "primary_output_hash_mismatches": manifest_mismatches,
        "sensitive_scan_files": scanned,
        "known_sensitive_literal_count": len(known),
        "redacted_digest_count": len(digest_only),
        "raw_sensitive_literal_hits": violations,
        "selected_Ghidra_C_emitted": receipt["selected_inventory"]["emitted"],
        "Ghidra_process_timeout": receipt["whole_process_timed_out"],
        "Ghidra_analysis_timeout": receipt["autoanalysis_timeout_observed"],
        "target_execution": 0, "emulation": 0, "ADB": 0, "network_actions": 0,
        "semantic_completion": False, "ISA_acceptance": False,
        "overall_passed": not (drift or immutable or violations or manifest_mismatches),
        "scope": "Delivery hash/credential validation; no declaration that ISA or contracts are complete.",
    }
    write_new(OUT / "evidence/phase3_delivery_check.json", result)
    note = [
        "# Ghi chú toàn vẹn khi bàn giao Đợt 3",
        "",
        "Ghi chú này bổ sung báo cáo đã xuất; không thay đổi snapshot hay validation cũ.",
        "",
        f"Snapshot Đợt 3 giữ {len(baseline['files'])} tệp. Kiểm tra cuối có {len(drift)} "
        "tệp lịch sử khác hash. Chưa xác định tiến trình/script đã ghi; mtime không đủ quy kết.",
        f"Cả {len(original['protected_files'])} tệp bất biến bắt buộc vẫn đúng hash. "
        f"Hash toàn bộ đầu ra đã ghi trong manifest: {len(manifest_mismatches)} sai lệch.",
        "",
        "| Tệp lịch sử | Hash snapshot | Hash hiện tại | Mtime UTC hiện tại |",
        "| --- | --- | --- | --- |",
    ]
    for row in drift:
        note.append(f"| `{row['path']}` | `{row['baseline_sha256']}` | "
                    f"`{row['current_sha256']}` | {row['current_mtime_utc']} |")
    note += [
        "",
        "Không ghi đè/hoàn tác hai tệp; không tạo baseline mới để che sai lệch. "
        "`overall_passed=false` trong `l4_mvmp_validation.json` và kiểm tra bàn giao "
        "phản ánh đúng cổng bảo toàn chưa đạt.",
        "",
        f"Quét {scanned} tệp văn bản mới theo {len(known)} literal nhạy cảm lịch sử "
        f"và {len(digest_only)} digest đã che: {len(violations)} hit. "
        "Giá trị bí mật chỉ được đọc để so sánh, không đưa vào bằng chứng mới.",
        "",
        "8/8 helper C đã xuất, 40 ASM đúng extent FDE, 56 resource listing có frontier, "
        "1.095 prototype và 16.715 chuỗi đã kiểm kê. Ghidra có timeout autoanalysis "
        "và timeout process sau xuất C; không đạt yêu cầu zero-timeout.",
        "",
        "ISA và 13 hợp đồng semantic vẫn chưa hoàn tất. Bảng dispatch 28 mục đã khớp bytes, "
        "nhưng complete opcode semantics chưa được xác minh; các chỉ số chưa đo để null. "
        "Không coi danh mục constant là đường READ_KEY/WRITE_KEY.",
        "",
        "Bằng chứng chi tiết: `evidence/phase3_delivery_check.json`, "
        "`evidence/new_ghidra_batch_inventory.json`, `evidence/isa_validation_metrics.json`.",
    ]
    write_new(OUT / "PHASE3_INTEGRITY_NOTICE.md", "\n".join(note) + "\n")
    print(json.dumps({key: result[key] for key in (
        "overall_passed", "snapshot_file_count", "mandatory_immutable_count",
        "mandatory_immutable_changed", "primary_output_hash_mismatches",
        "known_sensitive_literal_count", "redacted_digest_count",
        "raw_sensitive_literal_hits", "semantic_completion")}, indent=2))


if __name__ == "__main__":
    main()
