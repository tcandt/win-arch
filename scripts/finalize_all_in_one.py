"""Publish conclusions only after recorded real validation succeeds."""
import json
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/360Auto-v2-analysis"
V = OUT / "validation"
data = json.loads((OUT / "analysis-results.json").read_text(encoding="utf8"))
frozen = json.loads((V / "frozen-adapters.json").read_text(encoding="utf8"))
check = json.loads((V / "frozen-check.json").read_text(encoding="utf-8-sig"))
assert frozen["ok"] and data["originals_unchanged"]
assert all(x["matches"] for x in data["predicate-unicorn"])
assert check["tools"]["ghidra_headless"]["exists"]
source_log = (ROOT / "build/all-in-one-tests.log").read_text(encoding="utf-8-sig")
protocol_log = (V / "frozen-protocol.log").read_text(encoding="utf-8-sig")
assert re.search(r"\nOK\s*$", source_log) and re.search(r"\nOK\s*$", protocol_log)
source_count = re.search(r"Ran (\d+) tests", source_log).group(1)
protocol_count = re.search(r"Ran (\d+) tests", protocol_log).group(1)
ext = data["360AutoExt.dll-pcode"]
core = data["360Auto.dll-unicorn-boundary"]
for filename in ["all-in-one-provenance.json", "all-in-one-upstream.json", "emulator-jit-build.json"]:
    shutil.copy2(ROOT / "build" / filename, V / filename)
shutil.copy2(ROOT / "build/all-in-one-tests.log", V / "source-tests.log")
shutil.copy2(ROOT / "build/vmpunpack-setup.log", V / "vmpunpack-setup.log")
shutil.copy2(ROOT / "build/vmpunpack-check.log", V / "vmpunpack-check.log")
hash_lines = "\n".join(f"| `{name}` | `{digest}` |" for name, digest in data["original_hashes_after"].items())
text = f"""# WinArch-MCP 2.0.0 — All-in-One / 360Auto

Ngày kiểm chứng: **30/11/2026**. Đường dẫn dự án:
`C:\\Users\\TINH-NGUYEN\\Music\\mcp`.

## Phạm vi và trạng thái

Yêu cầu của người dùng cho phép kiểm tra ba module 360Auto, xuất P-code,
giả lập CPU có giới hạn và chuẩn bị quan sát/dump trong Windows Sandbox.
Đã thực hiện phân tích tĩnh và giả lập; **chưa chạy 360Auto native trên host
hoặc mở phiên Sandbox**. Các kiểm thử Frida/pe-sieve trực tiếp dùng tiến trình
Python do bộ kiểm thử tự tạo. Không thay đổi target, trust predicate hay cơ chế
bảo vệ. Output lưu cục bộ tại workspace và sandbox/shared_out; không thu header
HTTP hoặc tham số ShellExecute có thể chứa thông tin nhạy cảm.

Giới hạn: P-code tối đa 4.096 ops, decompiler 30 giây cho mỗi hàm thử nghiệm;
solver có timeout; CPU tối đa 48 lệnh cho các boundary và 2 giây emulation.
Thiếu ngữ nghĩa hoặc chạm giới hạn phải ghi UNKNOWN/UNVERIFIED.

## Kết quả nâng cấp

- **14 MCP tools**, giữ nguyên 11 tools trước đó và thêm
  `wa_pcode_z3_simplify`, `wa_vmp_unpack`, `wa_vmp_devirt`.
  Hai tên `wa_memory_dump`/`wa_frida_trace` đã tồn tại; đăng ký trùng không tạo
  thêm khả năng. Vì vậy tổng đúng là 14, không phải 12.
- Sáu workflows/prompts/resources, gồm hai workflow mới về bằng chứng và P-code/Z3.
- Z3-solver 5.4.1.0 đã cài và đóng gói native library vào executable.
  Capstone/Unicorn/Frida tiếp tục được giữ. Frida CLI ở môi trường riêng
  `tools/frida-cli` vì phụ thuộc websockets xung đột FastMCP.
- pe-sieve32/64 hiện là release mới nhất được kiểm tra: v0.4.1.1.
- vmpunpack đã clone, cài emulation root và engine sogen đúng pin của driver:
  `vmpunpack-1.0.1`, SHA-256 archive
  `464263badb031875f81b42dc6b4083ffbcee45163f363d53b90d701553ec1e13`.
  Setup `--check` đạt. Có release 1.0.2 mới hơn nhưng không tự thay pin tương thích.
  Backend static chỉ nhận native x64; chưa chạy trên mẫu 360Auto x86.
- de4vmp đã có source trong `tools/de4vmp`; GitHub không có release ở lần kiểm
  tra này, `dotnet --list-sdks` rỗng nên chưa build binary. Xem
  `tools/de4vmp/WINARCH-BUILD.md`. TFM upstream là net7.0; frontend còn ReadKey.
- Bốn đường dẫn lifter đã cấu hình. VMPLift/Mergen có hợp đồng CLI được đọc từ
  source, chạy trên bản sao target và nén C/LLVM bằng gzip kèm hash/preview.
  Chưa có binary build tại các đường dẫn này nên tool trả `build_required`.
  vmp-devirt là pipeline nhiều bước cần trace artifacts; thresh main dùng
  đường dẫn hardcoded, nên không có lệnh một bước giả định.
- Đã build lại `dist/winarch-mcp.exe`, đồng bộ config/skills. `dist/tools` là
  junction tới tools của dự án; cần mang tools thật khi chuyển sang máy khác.
  `check`: ghidra_headless **exists: true**, Z3 có metadata.
  `all_tools_present` vẫn false do ASAR và các backend tùy chọn chưa build.

## Thử nghiệm thực tế

| Vùng | Kết quả quan sát | Giới hạn kết luận |
|---|---|---|
| EXE RVA `0x13F0`, VA `0x004013F0` | 5 high P-code ops; biểu thức return rút gọn; Z3 UNSAT cho cả tự rút gọn và claim viết riêng; **5/5 ca Unicorn đạt** | Chứng minh biểu thức IR, chưa là chứng minh toàn bộ hành vi máy hoặc một lỗ hổng đã khai thác |
| Ext RVA `0xCDF0`, VA `0x1000CDF0` | {ext["pcode"]["operation_count"]} P-code ops, không bị cắt; các điều kiện/return còn **UNVERIFIED** do LOAD/CALL/CALLIND | Không có biểu thức sạch tương đương toàn callback; cần trạng thái/trace runtime |
| Core RVA `0x14F4E0`, VA `0x1014F4E0` | Capstone vùng 256 bytes, Unicorn **{core["steps"]} lệnh**, dừng `{core["stop_reason"]}` | Chưa hoàn thành hàm; chưa đủ xác nhận dispatcher/VM Entry hay devirtualization |
| Fixture x64 tự tạo | Ghidra `x86:LE:64:default` và Z3 hoạt động ở cả source/frozen | Chỉ fixture nhỏ, chưa chứng minh khả năng xử lý mọi handler x64 |

Predicate EXE, xét đối số 32 bit `x`:

```c
return x != 0x80096010 && x != 0x800B0100;
```

Hai mã là TRUST_E_BAD_DIGEST và TRUST_E_NOSIGNATURE. Các đầu vào thử:
`0`, `0x80096010`, `0x800B0100`, `0x800B0101`, `0xFFFFFFFF`.
Kết quả return byte lần lượt `1, 0, 0, 1, 1`.
Diễn giải trust tổng thể vẫn cần ngữ cảnh caller và hành vi thực; không patch
hay thay return value.

Ext dừng giả lập sau 13 lệnh tại đọc `fs:[0]`, vì CPU worker không mô hình hóa
TEB/SEH. Lỗi được giữ trong JSON; không tự tạo trạng thái hệ điều hành để coi
callback đã phục hồi. Core bắt đầu bằng prologue thông thường rồi đọc nhiều
global và thực hiện phép toán trộn; đoạn đầu không tự đủ chứng minh một mẫu
VM-entry cụ thể. Original core **không được đưa vào Ghidra auto-analysis**;
guard từ chối cả P-code và export C đã được kiểm thử qua executable.

## Kiểm chứng bản build

- **{source_count}/{source_count} unit/integration/protocol tests source đạt.**
- **{protocol_count}/{protocol_count} protocol tests đạt với executable**: stdio JSON-RPC,
  SSE, danh mục 14 tools và sáu prompts/resources.
- Frozen adapters: P-code/Z3 thật x86/x64, Unicorn worker x86/x64,
  Frida `api_boundary` và pe-sieve trên tiến trình tự tạo; static unpack plan
  và missing-backend routing hoạt động.
- Boundary JS được nạp thành công trên fixture tự tạo; đủ bảy API yêu cầu
  được cài hook; không có script errors. Core không tồn tại trong fixture nên
  RPC snapshot trả `module_not_observed`, đúng dự kiến.
- Main server giữ CFG. Chỉ worker Unicorn do dự án build có cấu hình JIT
  riêng; lỗi native được giữ trong tiến trình worker.
- Hai môi trường Python đạt `pip check`.

Bằng chứng: `analysis-results.json`, `predicate-independent-claim.json`,
`predicate-unicorn.json`, các `*-pcode.json` và `*-unicorn-boundary.json`.
Validation chi tiết nằm ở `validation/frozen-adapters.json`,
`validation/frozen-check.json`, logs tests, provenance và setup/check sogen.
Mọi JSON P-code đầy đủ có đường dẫn trong `pcode_report` của từng kết quả.

## Kiến trúc đã biết và phần còn thiếu

EXE bootstrap/staging → `LoadLibraryW("360Auto.dll")` → tra export
`copyright_by_mobot`. Core có dependency đồ họa, mạng và hệ thống/trust.
Extension có inline-hook callback ShellExecuteW và trampoline; **module nào
nạp extension vẫn chờ call stack thực tế**. Quan hệ import chỉ là dependency,
không chứng minh API đã chạy.

Phân tích nền tảng, API map và C-like exports trước đó vẫn ở
`workspace/360Auto-analysis-2026-11-30` và `workspace/360Auto-reconstructed`.
Không suy ra tỷ lệ phục hồi source từ số lượng hàm được xuất.

## Hai bước lấy bằng chứng trong Windows Sandbox

1. Bật Windows Sandbox trên máy nếu chưa bật, rồi bấm đúp
   `C:\\Users\\TINH-NGUYEN\\Music\\mcp\\sandbox\\WinArch-Sandbox.wsb`.
   vGPU Enable; tools/targets chỉ đọc; mạng tắt; shared_out ghi được.
   Guest tự sao chép target, gắn Frida trước resume, ghi API/call stack, đợi
   8 giây sau core load, chụp readable pages và chạy pe-sieve32 `/imp 3 /dmode 3`.
   Cửa sổ quan sát PID ban đầu 45 giây; scanner có timeout riêng 90 giây.
2. Khi hoàn tất, mở `sandbox\\shared_out\\capture_report.json` và
   `api_trace.json`; xem `dumps\\capture-*\\` để lấy pe-sieve outputs,
   `360Auto.mapped.mem` và `360Auto.mapped.json`. Dùng `wa_inspect_pe` trên
   từng **PE dump hợp lệ**, kiểm tra base/RVA/imports và coverage trước khi
   chọn hàm đưa vào Ghidra. `.mem` là raw mapped memory, không phải PE đã sửa.

Script boundary: `tools/frida_scripts/360auto_boundary.js`.
Ghi WinVerifyTrust, LoadLibraryW, ShellExecuteW, CreateDXGIFactory1, BitBlt,
AccessibleObjectFromWindow, WinHttpAddRequestHeaders cùng tham số chọn lọc,
return value và loader backtrace. Header values và tham số ShellExecute được
bỏ; đường dẫn cục bộ vẫn có thể xuất hiện.

Chỉ PID ban đầu được theo dõi; restart/child process nằm ngoài coverage.
Không có event không chứng minh không bao giờ load module. Snapshot không
nguyên tử, bỏ trang unreadable/guard; pe-sieve chỉ dump vùng được phát hiện.
`decryption_complete` giữ **unknown**. Chưa có dump nào của 360Auto được thu
trong guest ở phiên làm việc này; không có cơ sở gọi một DLL là “dump sạch”.

## Tính toàn vẹn tệp gốc

| Module | SHA-256 trước và sau, không đổi |
|---|---|
{hash_lines}
"""
(OUT / "SUMMARY.md").write_text(text, encoding="utf8")
print(OUT / "SUMMARY.md")
