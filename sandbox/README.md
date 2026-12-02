# Capture 360Auto trong Windows Sandbox

**Worker hiện tại là stdlib ctypes.** Xem [CTYPES_CAPTURE.md](CTYPES_CAPTURE.md)
cho cách chạy, schema output và các kiểm chứng mới. Các phần Frida bên dưới
được giữ làm hồ sơ phương án cũ bị Event 3077 chặn; launcher mặc định đã
chuyển sang `tools/guest-python/win32_ctypes_tracer.py`.

Chuẩn bị Python guest như dưới đây, rồi bấm đúp **WinArch-Sandbox.wsb**. Không chạy
`tools/sandbox_capture.ps1` trực tiếp trên host. Tệp `.wsb` chứa đường dẫn tuyệt đối
của dự án hiện tại; chỉnh ba HostFolder nếu chuyển dự án sang nơi khác.

Máy cần Windows Sandbox được bật và hỗ trợ ảo hóa. Việc thấy `WindowsSandbox.exe`
trên host không xác nhận guest đã khởi động thành công. Build, check và unit tests
không tự mở Sandbox hoặc chạy 360Auto.

## Python guest

Chạy từ thư mục dự án:

```powershell
.\scripts\install_python_embed_x86.ps1
.\.venv\Scripts\python.exe scripts\prepare_guest_python.py
.\.venv\Scripts\python.exe scripts\sync_boundary_script.py
```

Installer giữ runtime có sẵn; chỉ dùng `-Resume` cho một lần cài dở cần tiếp tục.
Runtime hiện tại là Python 3.13.17 win32, Frida 17.29.0, psutil 7.1.1.
Chữ ký PSF của `python.exe` và `python313.dll` không bao phủ `_frida.pyd`.
Manifest hash/chữ ký nằm tại `tools/python-embed-x86/install-manifest.json`.
Worker dùng source ở `tools/guest-python`, không gọi `winarch-capture.exe`.
Sau khi sửa source capture, chạy lại hai script đồng bộ trước lượt thu mới.

Lượt offline ngày 30/11/2026 lúc 20:44 (+07:00) đã chạy được Python nhưng
self-test bị Application Control chặn `frida/_frida.pyd`. Target chưa được chạy.
Không tắt policy để xử lý lỗi này. Cần bản dependency được policy chấp nhận
hoặc môi trường thử nghiệm đã được quản trị viên phê duyệt.

## Cấu hình

- Mạng: Disable. Có sẵn `WinArch-Sandbox-Network.wsb` dùng Default cho lượt riêng
  khi bằng chứng cho thấy target cần mạng; không dùng để xử lý lỗi import/policy.
- vGPU: Enable để guest dùng hỗ trợ đồ họa sẵn có; không bảo đảm mọi API DirectX
  hay thao tác chụp màn hình của ứng dụng hoạt động như trên host.
- Tools/target: chỉ đọc. Target được sao chép vào `C:\WinArch\run\target` trong guest
  để các thao tác ghi cấu hình/staging không sửa bộ tệp host.
- `shared_out`: map ghi được. Đây là kênh ghi về host, vì vậy không phải cách ly
  tuyệt đối khỏi host. Chỉ map thư mục output dành riêng này.
- Clipboard, audio/video input và printer redirection: Disable.

## Luồng tự động

1. Script kiểm tra đang ở guest `WDAGUtilityAccount`, sao chép target, chạy
   self-test Python/native dependencies. Self-test thất bại thì không chạy target.
2. Worker dùng Frida spawn, attach observer/hook rồi resume tiến trình.
3. Ghi module name/path/base/size và call stack của LoadLibrary/LdrLoadDll.
4. Khi thấy `360Auto.dll`, dùng chuyển quyền bảo vệ và nhịp GetProcAddress
   ổn định, hoặc tối đa 8 giây sau module load, để gọi RPC `dumpcore()`.
   Python nhận chunks, xác minh page inventory và ghi snapshot/metadata.
   Sau đó thử pe-sieve32 với `/imp 3 /dmode 3 /ofilter 0`; lỗi scanner được giữ
   riêng và không làm mất snapshot Frida.
5. Theo dõi tối đa 45 giây, detach, kết thúc tiến trình ban đầu do worker tạo.
   Scanner có timeout 90 giây riêng. Child gating theo tối đa 16 tiến trình
   gốc/con; toàn bộ phiên giữ tối đa 50.000 event.

Thời gian đợi chỉ tính từ **module load**. Không có tín hiệu khẳng định DLL đã
giải mã xong; report ghi `decryption_complete: "unknown"`. VMProtect có thể phản ứng
với instrumentation, và mã bị ảo hóa vẫn có thể tồn tại trong dump.

## Kết quả trên host

`sandbox/shared_out/capture_report.json` là báo cáo phiên mới nhất, gồm PID/hash,
module events, API events, lỗi, counters/truncation và trạng thái scanner.
Từng phiên giữ tại `shared_out/capture-*/`; dump/log scanner nằm trong
`dumps/capture-*/`. Báo cáo có `run_dir`/`dump_dir` theo đường dẫn guest; thay tiền tố
`C:\WinArch\out` bằng thư mục `sandbox/shared_out` của host khi mở tệp.

`extension_loader_candidates` chứa các loader event liên quan
`360AutoExt.dll` cùng backtrace để đối chiếu. Nếu không quan sát được, quan hệ
core → extension vẫn là unknown. Không suy ra việc không có event đồng nghĩa
module không bao giờ được nạp.

`api_trace.json` ở thư mục gốc và từng phiên chứa các event API, call ID, return
value, stack của loader và các tham số đã chọn. Boundary script nằm ở
`tools/frida_scripts/360auto_boundary.js`; preset bao gồm WinVerifyTrust,
LoadLibraryW, ShellExecuteW, CreateDXGIFactory1, BitBlt,
AccessibleObjectFromWindow và WinHttpAddRequestHeaders.
HTTP header values và ShellExecute parameters được bỏ vì có thể chứa dữ liệu nhạy cảm.
Nếu API/module chưa xuất hiện trong cửa sổ quan sát thì không có bằng chứng về nó.

`dumps/capture-*/pid-*/360Auto_ram_dump.bin` là snapshot raw theo offset từ module base;
`360Auto_ram_dump.json` ghi base, section RVAs/sizes/protection, pages, bytes và hash.
Giới hạn 128 MiB/module; các trang unreadable/guard được bỏ qua, không phải một
snapshot nguyên tử. `complete_image=false` đánh dấu thiếu trang. Snapshot chưa
nhận đủ chunks giữ đuôi `.partial`; tệp `.bin` không phải PE đã dựng IAT.

Nếu worker không khởi động, xem `launcher_error.json`, `worker.stdout.log` và
`worker.stderr.log`. Self-test có `worker-self-test.json` và
`worker-self-test.stderr.log`; launcher giữ đầy đủ stderr qua ProcessStartInfo.
`tools/sandbox_diagnostics.ps1` chỉ đọc chữ ký/hash và Code Integrity events
trong guest, ghi `policy_diagnostics.json`. Không chạy script này trên host.
Không tự tắt bảo vệ hay patch target để vượt lỗi.

## Đưa dump trở lại Ghidra

Với snapshot Frida đầy đủ và khớp hash, dùng:

```powershell
.\.venv\Scripts\python.exe scripts\reconstruct_mapped_pe.py `
  sandbox\shared_out\dumps\capture-EXACT\pid-EXACT\360Auto_ram_dump.bin `
  sandbox\shared_out\dumps\capture-EXACT\pid-EXACT\360Auto_ram_dump.json `
  workspace\360Auto-full-src\360Auto_unpacked.dll
```

Thay `capture-EXACT`/`pid-EXACT` bằng đường dẫn từ report thực tế. Script từ chối
snapshot thiếu trang, hash sai hoặc output đã tồn tại. Tái dựng đặt raw offsets
bằng RVAs và cập nhật raw sizes/ImageBase/checksum; không khôi phục IAT/OEP,
không xác nhận VMProtect đã giải nén xong. Bản fixture Microsoft đã kiểm chứng
pipeline tại `workspace/360Auto-full-src/validation/embedded-fixture`.

Sau đó dùng `wa_inspect_pe` kiểm tra kiến trúc, headers/imports, hash và dấu
hiệu packing của từng dump. Sau đó chọn đúng tệp cho `wa_ghidra_export_c`, đặt
giới hạn phù hợp. Giữ nguyên report pe-sieve để biết base/RVA, mode và lỗi IAT.

pe-sieve chỉ dump những vùng nó phát hiện; `/dmode 3` là realigned raw và `/imp 3`
là dựng IAT theo chế độ restrictive. Không bảo đảm có toàn bộ DLL/EXE hay có
một DLL có thể chạy/biên dịch lại. Không chạy EXE/DLL từ shared_out trên host.

Mã giả đã xuất trước của Loader/extension nằm trong `workspace/360Auto-reconstructed`.
Đó là tài liệu phân tích có warnings/types chưa giải quyết; chưa là mã nguồn C++
clean-room hoặc chứng minh đã phục hồi trên 80% logic.
