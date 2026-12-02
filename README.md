# Win-Arch 3.1 — Evidence-Driven Multi-Engine Reverse Engineering Framework & Unified MCP Server

**Win-Arch (`WinArch-MCP` 3.1.0)** là một **AI-Powered, Evidence-Driven Reverse Engineering Framework** hợp nhất các engine phân tích độc lập thành **một MCP server duy nhất (30 MCP tools + 8 AI workflow skills)** theo kiến trúc chuẩn:

```text
DETECT -> CLASSIFY -> PLAN -> ANALYZE -> DECOMPILE -> NORMALIZE -> CROSS-VALIDATE -> VERIFY -> EXPORT EVIDENCE
```

---

## Điểm mới trọng tâm trong Win-Arch 3.1

1. **Ghidra Headless thực sự trong Deep Pipeline (`wa_auto_analyze(depth="deep")`)**: Ghidra Headless là Primary Decompiler bắt buộc của profile `deep` (không cần GUI), ghi nhận đầy đủ command, Ghidra version, portable Java version, thời gian chạy, function inventory và artifact manifest có SHA-256.
2. **Contract trạng thái nghiêm ngặt (Zero False Success)**: Phân tách rõ `report_generated`, `analysis_completed`, `required_engines_completed` và `PipelineStatus` (`SUCCESS`, `PARTIAL`, `FAILED`, `BLOCKED`, `CANCELLED`). Engine bị `SKIPPED` hoặc `UNAVAILABLE` không bao giờ được tính vào `engines_succeeded`.
3. **Unified Engine Registry (`wa_engine_registry`)**: Quản lý tập trung 25 mục (phân biệt rõ 23 third-party engines và 2 internal analyzers của Win-Arch) với thang kiểm định sức khỏe 6 mức (`L1_DETECTED` → `L6_CROSS_VALIDATED`).
4. **Unified Binary Address Space (`address_space.py`)**: Chuẩn hóa VA ↔ RVA ↔ file offset kèm provenance cho **PE32, PE32+, ELF32, ELF64 và Mach-O**. Khắc phục hoàn toàn lỗi ELF disassembly mặc định về offset `0` (nay phân giải `e_entry` qua `PT_LOAD` và từ chối địa chỉ không hợp lệ/virtual-only).
5. **Native C/C++ Semantic Recovery (PE32 & PE64)**: Mở rộng `wa_analyze_cpp_classes` hỗ trợ cả **MSVC PE32** và **MSVC PE64** (`RTTICompleteObjectLocator` signature=1 RVA-based, `ClassHierarchyDescriptor`, `BaseClassDescriptor`, và 64-bit VTables). Báo `NOT_APPLICABLE` khi binary không chứa RTTI.
6. **Real Cross-Validation Engine (`cross_validation/`)**: Đối chiếu thực sự giữa các engine:
   - Structural: `pefile ↔ LIEF ↔ DIE` (đã chuẩn hóa RVA/VA và phân tách import DLL thường vs delay-load).
   - Functions: `Ghidra ↔ Rizin` (exact RVA entry matches, range overlaps, engine-only, ground-truth precision/recall).
   - Instructions: `Capstone ↔ mapped on-disk bytes`.
   - Xuất 7 artifact đối chiếu và ghi nhận công khai mọi xung đột trong `ENGINE_DISAGREEMENTS.json`.
7. **Unified Evidence SQLite Database (`evidence_db.py`, `wa_query_evidence`)**: Lưu trữ có phiên bản schema (`schema_migrations`), cô lập theo `binary_sha256`, hỗ trợ truy vấn phân trang cho AI (`binaries`, `runs`, `engines`, `sections`, `imports`, `exports`, `functions`, `classes`, `vtables`, `resources`, `artifacts`, `discrepancies`).
8. **Ground-Truth Benchmark Suite (`benchmarks/`)**: Bộ benchmark C/C++ tự sở hữu biên dịch bằng **MSVC x86 Release/Debug**, **MSVC x64 Release**, **MSVC PE32 Win32 GUI C++ (.rc Dialog/VersionInfo/StringTable + RTTI)** và **Clang x64**, với ground truth đọc độc lập từ `.map` và mã nguồn gốc.
9. **Reproducible Supply Chain & Portable EXE**: Khóa phiên bản qua `engines.lock.json` + `requirements.lock` (`scripts/install_all_engines.ps1 -VerifyOnly`), bổ sung `THIRD_PARTY_NOTICES.md`, `.github/workflows/ci.yml`, và bundle **Capstone + LIEF + YARA-X** trực tiếp trong `dist/winarch-mcp.exe`.

---

## Cài đặt nhanh & Khóa phiên bản trên Windows

Yêu cầu **Python 3.11+**.

```powershell
# 1. Cài đặt môi trường & kiểm tra
.\start.bat --version
.\start.bat check

# 2. Cài hoặc kiểm chứng toàn bộ portable engines theo lockfile engines.lock.json
powershell -ExecutionPolicy Bypass -File .\scripts\install_all_engines.ps1 -Suite All -UseLockfile
powershell -ExecutionPolicy Bypass -File .\scripts\install_all_engines.ps1 -VerifyOnly

# 3. Cài Java + Ghidra + x64dbg + x64dbg-MCP-Server
powershell -ExecutionPolicy Bypass -File .\scripts\install_analysis_tools.ps1 -Phase JavaGhidra
powershell -ExecutionPolicy Bypass -File .\scripts\install_analysis_tools.ps1 -Phase Debugger
```

---

## Kết nối MCP cho AI Client

```json
{
  "mcpServers": {
    "winarch-mcp": {
      "command": "C:\\path\\to\\win-arch\\.venv\\Scripts\\python.exe",
      "args": [
        "-m", "winarch_mcp",
        "--config", "C:\\path\\to\\win-arch\\config.yaml",
        "serve", "--transport", "stdio"
      ]
    }
  }
}
```

Hoặc SSE transport (`http://127.0.0.1:8765/sse`):
```powershell
.\.venv\Scripts\winarch.exe serve --transport sse --host 127.0.0.1 --port 8765
```

---

## Danh mục 30 MCP Tools

| Nhóm | MCP Tools |
| --- | --- |
| **Framework, Registry & Evidence DB** | `wa_get_server_info`, `wa_engine_registry`, `wa_query_evidence`, `wa_auto_analyze` |
| **Triage, Structure & Signatures** | `wa_inspect_pe`, `wa_inspect_binary`, `wa_yara_scan`, `wa_extract_strings`, `wa_capa_analyze`, `wa_extract_resources` |
| **Disassembly & Decompilation** | `wa_disassemble`, `wa_analyze_cpp_classes`, `wa_rizin_analyze`, `wa_ghidra_query`, `wa_ghidra_export_c`, `wa_retdec_decompile` |
| **.NET, Script & Android** | `wa_extract_dotnet_source`, `wa_launch_dnspy`, `wa_extract_script_app`, `wa_decompile_apk`, `wa_unpack_apk_resources` |
| **Dynamic, Emulation & Symbolic/DBA** | `wa_x64dbg_bridge`, `wa_memory_dump`, `wa_frida_trace`, `wa_emulate_slice`, `wa_symbolic_analyze`, `wa_triton_analyze`, `wa_pcode_z3_simplify` |
| **Unpacking & Devirtualization** | `wa_vmp_unpack`, `wa_vmp_devirt` |

## 8 AI Workflow Skills (`skill://`)
- `01_binary_triage.md` · `02_architecture_blueprint.md` · `03_runtime_diagnostics.md` · `04_evidence_re_workflow.md` · `04_full_reconstruction.md` · `05_vmp_pcode_z3.md` · `06_autonomous_multi_engine.md` · `07_cross_validation_and_evidence.md`

---

## Phân tách mức độ bằng chứng
- **LEVEL A — Original Binary Evidence**: Bytes, Capstone disassembly, PE/ELF/Mach-O headers, resources, RTTI descriptors, imports/exports.
- **LEVEL B — Decompiler-Generated Pseudocode**: Ghidra / RetDec C-like output (không phải source gốc).
- **LEVEL C — Reconstructed Source**: Mã nguồn được viết lại độc lập có kiểm thử hành vi và dẫn chứng bằng chứng.

---

## Kiểm thử, Benchmark & Build Portable
```powershell
# Chạy toàn bộ test suite
.\.venv\Scripts\python.exe -m unittest discover -s tests -v

# Biên dịch & chạy ground-truth benchmark suite (yêu cầu MSVC Build Tools)
powershell -ExecutionPolicy Bypass -File .\benchmarks\build_benchmarks.ps1
.\.venv\Scripts\python.exe benchmarks\run_benchmarks.py

# Build portable EXE (bundling Capstone, LIEF, YARA-X, Frida, Z3; Unicorn chạy qua tools/winarch-emulator.exe)
.\build_exe.bat
.\dist\winarch-mcp.exe --version
.\dist\winarch-mcp.exe check
```

Xem chi tiết kết quả kiểm định thực tế, các giới hạn đã biết (như yêu cầu OpenSSL 1.1 `libcrypto-1_1-x64.dll` của RetDec trên Windows và phạm vi frozen EXE) tại `VERIFICATION.md` và `artifacts/v3.1/final/FINAL_ACCEPTANCE_REPORT.md`.
