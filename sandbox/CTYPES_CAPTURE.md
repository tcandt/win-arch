# Thu thập 360Auto bằng Win32 ctypes

Launcher hiện dùng `tools/guest-python/win32_ctypes_tracer.py` với Python
embeddable 3.13.17 win32. Guest không import Frida, psutil hoặc PyYAML,
không gọi pe-sieve hay executable worker tự đóng gói.

## Chuẩn bị và chạy

Python signed đã có tại `tools/python-embed-x86`; hash và chữ ký trong
`install-manifest.json`. Installer cũ vẫn hỗ trợ môi trường Frida, nhưng
các package đó không được import bởi tracer mới.

Bấm đúp `WinArch-Sandbox.wsb`, hoặc mở bằng CLI Windows Sandbox.
Không chạy `tools/sandbox_capture.ps1` trên host: launcher và Python worker
đều kiểm tra guest `WDAGUtilityAccount` và đường dẫn `C:\WinArch`.
Các `.wsb` chứa HostFolder tuyệt đối của dự án; cập nhật khi chuyển máy.

- Networking Disable; dùng `WinArch-Sandbox-Network.wsb` với Networking Default
  cho lượt bật mạng đã được yêu cầu.
- Tools và target được map chỉ đọc; target được sao chép vào
  `C:\WinArch\run\target` trong guest.
- Chỉ `sandbox/shared_out` được map ghi về host.
- Clipboard, audio/video input và printer redirection Disable; vGPU Enable.

## Luồng worker

1. Self-test x86 `cmd.exe /d /c exit 0` trong tối đa hai giây. Phải nhận debug
   events hợp lệ trước khi chạy target. Kết quả tại `ctypes-self-test.json`.
2. `CreateProcessW(DEBUG_PROCESS)` tạo target và quan sát cả con do Windows
   debug API chuyển đến; không attach vào tiến trình host hoặc tiến trình
   ngoài cây debug. Giới hạn 16 process và 20.000 events.
3. Module event dùng đường dẫn hFile khi có và đóng handle đó; khi hFile
   không có, dùng `K32GetMappedFileNameW` để giữ đường dẫn mapping.
4. Khi core/Ext nạp, ghi EIP/ESP/EBP và tối đa 64 EBP frames kèm module/RVA.
   Frame-pointer omission có thể làm mất caller; không gọi đây là full stack.
5. Đặt tối đa bốn hardware execution breakpoints theo thread tại
   WinHttpOpen, ws2_32!connect, LoadLibraryW và ShellExecuteW sau khi resolve
   exports trong image remote. Chỉ ghi LoadLibraryW có caller trực tiếp
   thuộc 360Auto.dll; fixture riêng được phép ghi mọi caller.
   Khi hit, đọc arguments và set RF cho một instruction để tránh retrigger.
   Không sửa code hoặc return value; breakpoint/exception khác chuyển lại
   cho ứng dụng.
6. Sau tám giây từ module load, hoặc API hit, đọc core bằng VirtualQueryEx và
   ReadProcessMemory; thread đã biết được suspend/resume khi dump theo timer.
   Snapshot không được coi là nguyên tử hoặc đã unpack hoàn toàn.
7. Sau cửa sổ 60 giây, thu thêm snapshot `pid-*-final` và export inventory,
   rồi worker kết thúc target còn sống do chính debug tree tạo;
   report có event `observer_termination_requested` để phân biệt với tự thoát.

Fixture `python.exe win32_ctypes_tracer.py --fixture` chỉ chạy trong guest.
Fixture dùng system DLL và chương trình con cmd.exe; đã kiểm chứng đủ bốn API
và theo dõi process con. Không gán kết quả fixture cho 360Auto.

## Output

- `capture_report.json`: phiên mới nhất, process/module events, stack, lỗi,
  hardware breakpoint addresses và snapshot metadata.
- `api_trace.json`: API/debug events thực tế; HTTP header content và
  ShellExecute parameters được bỏ.
- `dumps/pid-*/360Auto_ram_dump.bin` và `.json`: image raw theo RVA, SHA-256,
  BaseAddress, section metadata, VirtualQuery regions/Protect và page coverage.
  Metadata mới chứa PID, BaseAddress/SizeOfImage của DLL hệ thống và EAT đọc
  từ đúng process tại thời điểm snapshot. Forwarders, alias, ordinal và
  export chưa resolve được giữ tách biệt; không tra export bằng DLL của host.
  Thiếu trang có `complete_image=false`; bytes zero trong lỗ không phải
  memory đã đọc. Snapshot dở giữ đuôi `.partial`.
- `worker-self-test.json`, `worker-self-test.stderr.log`, `worker.stdout.log`,
  `worker.stderr.log`, `launcher_error.json`: chẩn đoán launcher/worker.
- `policy_diagnostics.json`: chữ ký các binary stdlib và bounded Code
  Integrity events, từ script chỉ đọc `tools/sandbox_diagnostics.ps1`.

Log Frida Event 3077 cũ nằm tại `shared_out/history/frida-policy-3077`.
Tracer ctypes đã chạy và tạo dump thật mà không thay đổi Application Control.
Chữ ký `_ctypes.pyd`, `libffi-8.dll`, Python và các binary stdlib đã kiểm tra
trong guest. Source là Python; các thành phần native stdlib vẫn tồn tại và đã ký.

Các lượt offline và các lượt bật mạng đã thu chưa nạp Ext hoặc gọi bốn API
đang theo dõi. Fixture xác nhận observer bắt được cả bốn API trên system DLL.
Không suy ra module không bao giờ được nạp từ cửa sổ quan sát hữu hạn.

## Tái dựng và phân tích tĩnh

```powershell
.\.venv\Scripts\python.exe scripts\reconstruct_mapped_pe.py `
  sandbox\shared_out\dumps\pid-7476\360Auto_ram_dump.bin `
  sandbox\shared_out\dumps\pid-7476\360Auto_ram_dump.json `
  workspace\360Auto-full-src\360Auto_unpacked.dll
```

Ví dụ là snapshot thật đầu tiên đã tái dựng. Output có sẵn được giữ nguyên:
script từ chối ghi đè. Với lượt mới chọn PID/đường dẫn theo report và output
mới. Hash, đủ trang và PE32 headers phải khớp trước khi ghi PE.

Script chỉ dùng stdlib để sửa raw offsets, raw sizes, ImageBase và checksum.
Thêm `--rebuild-iat` với metadata mới để tạo section `.wa_iat` chứa descriptors,
INT và IAT dùng cho phân tích. Tên `.winarch_iat` dài quá giới hạn tám byte.
Exact export pointers ở section dữ liệu được đưa vào Import; trường hợp pointer
bị redirect dùng tên INT gốc còn nguyên cộng export quan sát được của DLL khai báo,
và được ghi riêng `declared_import_with_runtime_redirect`. Giá trị trùng địa chỉ
trong section executable được ghi riêng. DLL đuôi `.drv` cũng được thu. Slot gốc giữ nguyên,
để `wa_ghidra_export_c(import_apis=[...], analysis_timeout_seconds=180)` chọn
hàm từ xref thật đến slot đó. Script không tìm OEP hoặc chứng minh DLL chạy được.
PID 7476 không có EAT metadata và sẽ bị từ chối khi yêu cầu dựng IAT.

`workspace/360Auto-full-src/ARCHITECTURE_FINAL.md` giữ kết quả và giới hạn thực tế.
Không chạy DLL/EXE thu được trên host.
