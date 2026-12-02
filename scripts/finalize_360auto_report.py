"""Refresh derived indexes and integrity records without executing target code."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "workspace" / "360Auto-analysis-2026-11-30"


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main() -> None:
    index = {}
    dossiers = sorted(REPORT.glob("trace-*/architecture.json"), key=lambda p: p.stat().st_mtime_ns)
    for dossier in dossiers:
        data = read_json(dossier)
        module = data["program"]
        if module not in {"360Auto.exe", "360AutoExt.dll"}:
            raise ValueError(f"Unexpected Ghidra input: {module}")
        for function in data["functions"]:
            if not function.get("code"):
                continue
            address = function["address"]
            name = re.sub(r"[^A-Za-z0-9_.-]", "_", function["name"])
            output = REPORT / "recovered-structure" / module / f"{address}_{name}.c"
            output.parent.mkdir(parents=True, exist_ok=True)
            evidence = dossier.relative_to(REPORT).as_posix()
            output.write_text(
                "/* Ghidra pseudocode approximation; not original source.\n"
                f"Module: {module}; static address: {address}\nEvidence: {evidence}\n"
                "Preserve decompiler warnings; execution and types are not verified.\n*/\n"
                + function["code"].replace("\r", ""),
                encoding="utf-8",
            )
            index[f"{module}!{address}"] = {
                "name": function["name"], "path": output.relative_to(REPORT).as_posix(),
                "evidence": evidence,
            }
    write_json(REPORT / "procedure-index.json", dict(sorted(index.items())))
    lines = [
        "# Chỉ mục mã giả đã trích xuất", "",
        "Địa chỉ tĩnh theo image base trong PE; mã giả Ghidra không phải mã nguồn gốc.",
        "Chỉ gồm EXE và extension. Số lượng dưới đây là các hàm được chọn để xem sâu,",
        "khác với tổng hàm Ghidra nhận diện trong từng tệp.", "",
        "| Module / địa chỉ | Tên Ghidra | Mã giả |", "|---|---|---|",
    ]
    for key, entry in sorted(index.items()):
        lines.append(f"| `{key}` | `{entry['name']}` | [Mở]({entry['path']}) |")
    (REPORT / "PROCEDURES.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    api_map = read_json(REPORT / "win32-api-map.json")
    categories = {
        "graphics_capture": "Đồ họa / chụp màn hình",
        "network": "Mạng",
        "system_hook_threads": "Hệ thống / hook / luồng",
        "loading_trust": "Nạp module / trust",
        "filesystem_lifecycle": "Tệp / vòng đời",
    }
    lines = [
        "# Bản đồ các nhóm Win32 API được chọn", "",
        "Đây là nhóm con của bảng import đã quan sát, không phải toàn bộ API ứng dụng sử dụng.",
        "Địa chỉ là slot IAT tĩnh, không phải địa chỉ hàm trong DLL hệ thống khi chạy.",
        "Import cho thấy khả năng liên kết; không chứng minh API đã được thực thi.",
        "Đặc biệt bảng import 360Auto.dll chịu giới hạn của VMProtect.", "",
        "| Module | Nhóm | DLL / API | IAT tĩnh |", "|---|---|---|---|",
    ]
    for module, groups in api_map.items():
        for category, entries in groups.items():
            for entry in entries:
                lines.append(
                    f"| `{module}` | {categories.get(category, category)} | "
                    f"`{entry['dll']}!{entry['name']}` | `{entry['iat_address']}` |"
                )
    (REPORT / "API_MAP.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    integrity = {}
    for module, entry in read_json(REPORT / "input-manifest.json").items():
        original = Path(entry["original"])
        copied = Path(entry["copy"])
        original_hash, copy_hash = digest(original), digest(copied)
        integrity[module] = {
            "expected_sha256": entry["sha256"],
            "original_sha256": original_hash,
            "analysis_copy_sha256": copy_hash,
            "unchanged": original_hash == copy_hash == entry["sha256"],
        }
    if not all(entry["unchanged"] for entry in integrity.values()):
        raise ValueError("An original or analysis copy changed.")
    skills = {
        path.name: digest(path) == digest(ROOT / "dist" / "skills" / path.name)
        for path in (ROOT / "skills").glob("*.md")
    }
    write_json(REPORT / "integrity-verification.json", {
        "date": "2026-11-30",
        "targets": integrity,
        "config_synced": digest(ROOT / "config.yaml") == digest(ROOT / "dist" / "config.yaml"),
        "skills_synced": skills,
        "ghidra_dossiers": [p.relative_to(REPORT).as_posix() for p in dossiers],
        "selected_decompiled_functions": len(index),
        "target_execution_performed": False,
    })
    findings = [{
        "verdict": "needs_validation",
        "fingerprint": "360Auto.exe:004013f0:wintrust-status",
        "skill": "authorized-artifact-auditor",
        "title": "Xử lý chọn lọc kết quả WinVerifyTrust",
        "category": "signature-policy",
        "location": {"file": "360Auto.exe", "line": 0},
        "evidence": [
            "00401300 kiểm tra đường dẫn EXE lấy từ GetModuleFileNameW; assembly được lưu riêng.",
            "004013f0 chỉ trả false với 0x800B0100 và 0x80096010.",
            "004019c0 chỉ gọi bootstrap khi predicate trả true.",
            "Chỉ quan sát tĩnh; chưa chứng minh tác động hoặc vi phạm ranh giới tin cậy.",
        ],
        "missing_fact": "Chính sách trust dự kiến và hành vi chạy thật với các trạng thái lỗi trust hợp lệ.",
        "validation_plan": (
            "Chủ sở hữu kiểm thử trong máy ảo với fixture ký số do mình kiểm soát, "
            "ghi LONG trả về và nhánh chương trình; không sửa nhánh hoặc bỏ bảo vệ của target."
        ),
    }]
    write_json(REPORT / "findings.json", findings)
    plugin_config = ROOT / "tools" / "x64dbg" / "release" / "x32" / "mcp_config.json"
    secret_inventory = []
    if plugin_config.is_file():
        # Hash only; never copy or print the token in a report.
        token = read_json(plugin_config).get("AuthToken")
        if token:
            secret_inventory.append({
                "location": str(plugin_config),
                "type": "local-debugger-mcp-bearer-token",
                "fingerprint_sha256": hashlib.sha256(token.encode()).hexdigest(),
                "raw_value_included": False,
                "handling": "Loaded into child process environment by start_debugger_bridge.ps1.",
            })
    write_json(REPORT / "redacted-secrets-inventory.json", {
        "scope": "Only the debugger integration token, not a whole-target secrets scan.",
        "entries": secret_inventory,
    })
    print(json.dumps({
        "selected_decompiled_functions": len(index),
        "all_targets_unchanged": True,
        "config_synced": digest(ROOT / "config.yaml") == digest(ROOT / "dist" / "config.yaml"),
        "skills_synced": all(skills.values()),
    }))


if __name__ == "__main__":
    main()
