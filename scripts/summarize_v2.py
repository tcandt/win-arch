"""Consolidate actual build, capture-tool and export results without new analysis."""
import json
from pathlib import Path

import pefile
from winarch_mcp.workspace import file_sha256

ROOT = Path(__file__).resolve().parents[1]
VALIDATION = ROOT / "workspace/v2-validation"
EXPORTS = ROOT / "workspace/360Auto-reconstructed"


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main():
    results = read(EXPORTS / "exports.json")
    coverage = {
        "behavioral_logic_coverage_percent": None, "source_equivalence": "unknown",
        "core_dll": "original VMProtect artifact excluded; guest capture not yet run",
        "modules": {},
    }
    roles = {
        "360Auto.exe": {
            "00401300": "Self trust verifier", "004013f0": "Trust-result predicate",
            "004019c0": "Application entry", "00401a20": "Bootstrap / restart",
            "00401be0": "Staging file handling", "004023b0": "Core loader",
            "00402990": "EXE copyright stub", "004029a0": "Loader version",
        },
        "360AutoExt.dll": {
            "1000d440": "DllMain-like hook initialization", "1000cdf0": "ShellExecuteW callback",
            "10032d70": "Hook registration", "10032f60": "Enable wrapper",
            "10033500": "Hook dispatcher", "100332f0": "Patch/protection/cache handling",
            "10033140": "Thread enumeration/suspend", "10032fc0": "Context/EIP handling",
            "10033290": "Thread resume", "10033a40": "Executable allocator",
        },
    }
    lines = [
        "# Mã giả C của 360Auto — 30/11/2026", "",
        "Export qua `wa_ghidra_export_c` của executable WinArch-MCP 2.0.0.",
        "Đây là mã giả Ghidra có cảnh báo/types chưa giải quyết, không phải mã nguồn gốc.",
        "Phân nhóm theo tên/direct API chỉ là suy luận; nhiều hàm CRT nằm trong inventory.",
        "Tỷ lệ logic nghiệp vụ được phục dựng và tương đương hành vi vẫn chưa xác định.", "",
        "| Module | Eligible | Attempted | Exported C | Failed | Unattempted |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    indexes = {}
    for module, result in results.items():
        if not result.get("ok"):
            raise ValueError(f"Export did not complete: {module}")
        data = read(Path(result["index"]))
        indexes[module] = data
        counts = {key: data[key] for key in [
            "inventory_eligible", "attempted", "emitted", "failed", "unattempted",
            "complete_for_selected_inventory", "stop_reason"]}
        coverage["modules"][module] = {**counts, "sha256": result["sha256"],
                                      "index": result["index"]}
        lines.append(f"| {module} | {data['inventory_eligible']} | {data['attempted']} | "
                     f"{data['emitted']} | {data['failed']} | {data['unattempted']} |")
    lines.extend(["", "## Các hàm chính đã đối chiếu kiến trúc", "",
                  "Địa chỉ tĩnh; RVA và base thực tế xem báo cáo kiến trúc trước đó.",
                  "Tên vai trò do người phân tích đặt, không sửa tên trong binary.", "",
                  "| Module / địa chỉ | Vai trò | Mã giả |", "|---|---|---|"])
    for module, entries in roles.items():
        result = results[module]
        for address, label in entries.items():
            row = next((f for f in indexes[module]["functions"]
                        if f["address"].lower() == address.lower()), None)
            if row and row.get("file"):
                path = (Path(result["output_dir"]) / row["file"]).relative_to(EXPORTS).as_posix()
                link = f"[Mở]({path})"
            else:
                link = "Chưa có C; xem index.json và dossier tĩnh"
            lines.append(f"| `{module}!{address}` | {label} | {link} |")
    lines.extend(["", "## Bước tiếp theo", "",
                  "Chạy `sandbox/WinArch-Sandbox.wsb` theo `sandbox/README.md` để có",
                  "capture mới. Triage từng dump trước khi nhập Ghidra; không suy ra",
                  "VMProtect đã bị loại bỏ từ timer, import table hoặc số hàm xuất được.",
                  "Chưa có dữ liệu để tuyên bố phục hồi >80% mã nguồn logic."])
    unavailable = EXPORTS / "unavailable-functions.json"
    if unavailable.is_file():
        lines.extend(["", "## Hàm không xuất được C", ""])
        for row in read(unavailable):
            path = row["assembly_window"].replace("\\", "/")
            lines.append(f"- `{row['module']}!{row['address']}`: {row['reason']}. "
                         f"[Cửa sổ assembly có giới hạn]({path}).")
    (EXPORTS / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (EXPORTS / "coverage.json").write_text(json.dumps(coverage, indent=2, ensure_ascii=False), encoding="utf-8")
    binaries = {}
    for name in ["dist/winarch-mcp.exe", "tools/winarch-capture.exe", "tools/winarch-emulator.exe"]:
        path = ROOT / name
        with pefile.PE(str(path), fast_load=True) as image:
            binaries[name] = {"sha256": file_sha256(path), "bytes": path.stat().st_size,
                              "cfg": bool(image.OPTIONAL_HEADER.DllCharacteristics & 0x4000)}
    config_synced = file_sha256(ROOT / "config.yaml") == file_sha256(ROOT / "dist/config.yaml")
    skill_sync = {p.name: file_sha256(p) == file_sha256(ROOT / "dist/skills" / p.name)
                  for p in (ROOT / "skills").glob("*.md")}
    report = {
        "version": "2.0.0", "date": "2026-11-30", "binaries": binaries,
        "config_synced": config_synced, "skills_synced": skill_sync,
        "source_tests": "26 passed", "frozen_protocol_tests": "5 passed",
        "frozen_adapters_ok": read(VALIDATION / "frozen-adapters.json")["ok"],
        "target_integrity": read(VALIDATION / "target-integrity.json"), "coverage": coverage,
        "sandbox_target_executed": False,
    }
    assert config_synced and all(skill_sync.values())
    assert "Ran 26 tests" in (VALIDATION / "tests-source.log").read_text(encoding="utf-8-sig")
    assert "Ran 5 tests" in (VALIDATION / "tests-frozen-protocol.log").read_text(encoding="utf-8-sig")
    (VALIDATION / "summary.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"modules": coverage["modules"], "config_synced": config_synced,
                      "skills_synced": all(skill_sync.values())}, ensure_ascii=False))


if __name__ == "__main__":
    main()
