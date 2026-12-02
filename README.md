# Win-Arch 3.0 — AI-Powered Multi-Engine Reverse Engineering Framework & Unified MCP Server

**Win-Arch (`WinArch-MCP`)** là một **AI-Powered Reverse Engineering Framework** hợp nhất **22+ engine phân tích độc lập** thành **một MCP server duy nhất (28 MCP tools + 7 AI workflow skills)** cho phép các AI agent (Antigravity, Claude Desktop, Cursor, Windsurf, Codex) thực hiện phân tích ngược **tự động hoàn toàn** trên Windows PE (x86/x64/ARM64), .NET, ELF, Mach-O, Electron, PyInstaller và Android APK/DEX.

Thay vì chỉ là một workspace rời rạc chứa các repo reverse engineering, Win-Arch điều phối các engine độc lập qua một pipeline thống nhất (`wa_auto_analyze`), tự động phát hiện định dạng binary, đối chiếu chéo kết quả giữa nhiều engine (ví dụ **Ghidra ↔ RetDec ↔ Rizin ↔ Capstone**, **pefile ↔ LIEF ↔ DIE ↔ YARA**), xuất báo cáo JSON + Markdown trong workspace cô lập, và cung cấp các tool chuyên sâu cho AI agent phân tích tiếp.

---

## Kiến trúc Multi-Engine của Win-Arch 3.0

### 1. Core Analysis & Native Engines
| Engine / Repo | Vai trò trong Win-Arch | MCP Tool |
| --- | --- | --- |
| **Autonomous Orchestrator** | Điều phối tự động toàn bộ pipeline đa engine & tổng hợp báo cáo | `wa_auto_analyze` |
| **Ghidra** | Decompiler chính cho Native C/C++ (Headless & P-code) | `wa_ghidra_query`, `wa_ghidra_export_c`, `wa_pcode_z3_simplify` |
| **GhidraMCP** | Cho phép AI tương tác trực tiếp phiên Ghidra đang mở | `wa_ghidra_query` (`backend: mcp`) |
| **LIEF** | Phân tích đa định dạng PE / ELF / Mach-O, Import, Export, mitigations, Rich header, TLS, signatures | `wa_inspect_binary` |
| **Capstone** | Multi-architecture disassembler (x86/x64/ARM/ARM64/MIPS) & đối chiếu mã máy | `wa_disassemble` |
| **pefile** | Phân tích cấu trúc Windows PE & trích xuất PE resources | `wa_inspect_pe`, `wa_extract_resources` |
| **Detect It Easy (DIE)** | Phân loại binary, compiler, linker, packer | `wa_inspect_pe` |
| **FLARE capa** | Nhận diện chức năng binary, MITRE ATT&CK & MBC | `wa_capa_analyze` |
| **FLARE FLOSS** | Trích xuất static, stack, tight & decoded strings (kèm Python fallback) | `wa_extract_strings` |
| **x64dbg / x32dbg** | Kiểm chứng runtime Windows qua local MCP bridge | `wa_x64dbg_bridge` |
| **Avast RetDec** | Decompiler đối chiếu độc lập với Ghidra | `wa_retdec_decompile` |
| **Rizin** | Engine phân tích tĩnh độc lập (functions, xrefs, CFG, disasm) | `wa_rizin_analyze` |
| **C++ Class / RTTI Analyzer** | Phục hồi cấu trúc Class, MSVC RTTI hierarchy, vftables & business seeds | `wa_analyze_cpp_classes` |

### 2. Extended Multi-Platform, Emulation, Symbolic, DBA & Unpacking Engines
| Engine / Repo | Công dụng trong Win-Arch | MCP Tool |
| --- | --- | --- |
| **ILSpy (`ilspycmd`)** | Decompile .NET assembly sang project C# hoàn chỉnh | `wa_extract_dotnet_source` |
| **dnSpyEx** | Phân tích và debug .NET trực quan | `wa_launch_dnspy` |
| **JADX** | Decompile Android APK / DEX / AAR / JAR sang Java source | `wa_decompile_apk` |
| **Apktool** | Giải mã `AndroidManifest.xml`, resources, native `.so` & Smali | `wa_unpack_apk_resources` |
| **Unicorn** | CPU emulation có giới hạn cho các đoạn mã x86/x64 | `wa_emulate_slice` |
| **angr** | Symbolic execution, CFGFast recovery & giải ràng buộc đường đi | `wa_symbolic_analyze` |
| **Triton** | Dynamic Binary Analysis (symbolic execution, taint analysis, AST slicing) | `wa_triton_analyze` |
| **YARA / YARA-X** | Nhận diện binary theo signature (tích hợp sẵn `rules/winarch_default.yar`) | `wa_yara_scan` |
| **Resource Hacker + PE Extractor** | Trích xuất Windows PE resources (Manifest, VersionInfo, Dialogs, Icons, RCDATA; hỗ trợ thêm `ResourceHacker.exe` CLI) | `wa_extract_resources` |
| **Electron ASAR & PyInstaller** | Giải nén ứng dụng Electron `.asar` và PyInstaller | `wa_extract_script_app` |
| **Frida + pe-sieve + VMP Suite** | Runtime tracing, memory dumping, VMP unpacking & devirtualization | `wa_frida_trace`, `wa_memory_dump`, `wa_vmp_unpack`, `wa_vmp_devirt` |

---

## Cài đặt nhanh trên Windows

Yêu cầu **Python 3.11+** (đã kiểm thử tới Python 3.14).

### Bước 1: Khởi tạo môi trường & MCP Server
```powershell
.\start.bat --version
.\start.bat check
```

Hoặc cài thủ công:
```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[analysis]"
.\.venv\Scripts\winarch.exe check
```

### Bước 2: Cài tự động toàn bộ Portable Engines
Win-Arch cung cấp các script cài đặt portable (không làm bẩn PATH hệ thống, mọi công cụ nằm gọn trong `tools/`):

```powershell
# 1. Cài capa, FLOSS, Rizin, RetDec, JADX, Apktool + thư viện Python (LIEF, YARA-X, Capstone, Unicorn, angr, Triton)
powershell -ExecutionPolicy Bypass -File .\scripts\install_all_engines.ps1 -Suite All

# 2. Cài Java + Ghidra + x64dbg + x64dbg-MCP-Server
powershell -ExecutionPolicy Bypass -File .\scripts\install_analysis_tools.ps1 -Phase JavaGhidra
powershell -ExecutionPolicy Bypass -File .\scripts\install_analysis_tools.ps1 -Phase Debugger

# 3. Cài pe-sieve, TinyTracer, NoVmp, Frida CLI
powershell -ExecutionPolicy Bypass -File .\scripts\install_advanced_tools.ps1
```

Các công cụ tùy chọn (như `ResourceHacker.exe` — không phải mã nguồn mở) có thể đặt vào `tools/resource_hacker/ResourceHacker.exe`; nếu chưa cài, `wa_extract_resources` vẫn hoạt động đầy đủ bằng engine `pefile` tích hợp sẵn.

Kiểm tra trạng thái toàn bộ engine:
```powershell
.\.venv\Scripts\winarch.exe check
```

---

## Kết nối MCP cho AI Client (Antigravity / Claude Desktop / Cursor / Windsurf)

### Stdio Transport (Khuyên dùng)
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

### SSE Transport
```powershell
.\.venv\Scripts\winarch.exe serve --transport sse --host 127.0.0.1 --port 8765
```
Sau đó cấu hình URL `http://127.0.0.1:8765/sse` trong MCP client.

---

## Quy trình phân tích tự động hoàn toàn cho AI

Chỉ cần gọi một lệnh duy nhất:
```json
{
  "name": "wa_auto_analyze",
  "arguments": {
    "target": "C:\\path\\to\\sample.exe",
    "depth": "standard"
  }
}
```

Win-Arch sẽ tự động:
1. Nhận diện định dạng target (`pe`, `dotnet_pe`, `pyinstaller_pe`, `electron_asar`, `elf`, `macho`, `android_apk`, `android_dex`).
2. Chạy song song/tuần tự các engine phù hợp (`pefile/DIE`, `LIEF`, `YARA-X`, `FLOSS`, `capa`, `PE Resources`, `Capstone`, `C++ RTTI`, `Rizin`, `ILSpy`, `JADX`, `Apktool`, và `RetDec` ở chế độ `deep`).
3. Lưu toàn bộ kết quả có SHA-256 và manifest vào `workspace/<target>-<sha256>/auto_analyze_<depth>-<run-id>/`:
   - `analysis_report.json` (dữ liệu cấu trúc đầy đủ cho AI)
   - `analysis_report.md` (báo cáo tóm tắt dễ đọc kèm danh sách bước phân tích đề xuất tiếp theo).

---

## Danh mục 28 MCP Tools

| Nhóm | MCP Tools |
| --- | --- |
| **Framework & Orchestration** | `wa_get_server_info`, `wa_auto_analyze` |
| **Triage, Structure & Signatures** | `wa_inspect_pe`, `wa_inspect_binary`, `wa_yara_scan`, `wa_extract_strings`, `wa_capa_analyze`, `wa_extract_resources` |
| **Disassembly & Decompilation** | `wa_disassemble`, `wa_analyze_cpp_classes`, `wa_rizin_analyze`, `wa_ghidra_query`, `wa_ghidra_export_c`, `wa_retdec_decompile` |
| **.NET, Script & Android** | `wa_extract_dotnet_source`, `wa_launch_dnspy`, `wa_extract_script_app`, `wa_decompile_apk`, `wa_unpack_apk_resources` |
| **Dynamic, Emulation & Symbolic/DBA** | `wa_x64dbg_bridge`, `wa_memory_dump`, `wa_frida_trace`, `wa_emulate_slice`, `wa_symbolic_analyze`, `wa_triton_analyze`, `wa_pcode_z3_simplify` |
| **Unpacking & Devirtualization** | `wa_vmp_unpack`, `wa_vmp_devirt` |

---

## AI Skills tích hợp (`skill://`)
Server tự động đăng ký toàn bộ file trong `skills/` thành MCP Prompts và MCP Resources:
- `01_binary_triage.md`
- `02_architecture_blueprint.md`
- `03_runtime_diagnostics.md`
- `04_evidence_re_workflow.md`
- `04_full_reconstruction.md`
- `05_vmp_pcode_z3.md`
- `06_autonomous_multi_engine.md`

---

## Chạy kiểm thử (Unit & MCP Protocol Tests)
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Build bản Portable `.exe`
```powershell
.\build_exe.bat
.\dist\winarch-mcp.exe check
```

## Lưu ý sử dụng hợp pháp
Mọi công cụ trong Win-Arch chỉ dành cho nghiên cứu bảo mật, kiểm thử và phân tích trên phần mềm do bạn sở hữu hoặc được cấp phép hợp lệ. Không phân tích trái phép phần mềm thương mại có bảo vệ bản quyền.
