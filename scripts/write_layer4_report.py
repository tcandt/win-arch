"""Assemble the evidence-bounded Layer 4 report without running target code."""
import hashlib
import json
import sys
from pathlib import Path


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace" / "Mobot-layer4-analysis"


def load(name):
    return json.loads((OUT / name).read_text(encoding="utf-8"))


def main():
    data = load("static_analysis.json")
    native = load("native_analysis.json")
    dex = load("dex_analysis.json")
    configs = load("configs_verbatim.json")
    integrity = load("integrity_verification.json")
    text_size = next(s["size"] for s in native["sections"] if s["name"] == ".text")
    original = ROOT / "workspace" / "AutoKHT-analysis"
    related = original / "mpk_extracted" / "entry_02_93c3f23d97591fbf.bin"
    from inspect_android_agent import parse_elf
    related_bytes = related.read_bytes()
    related_elf = parse_elf(related_bytes)
    related_hits = [s for s in related_elf["strings"] if any(t in s["text"] for t in (
        "Frida.Device.inject_library_file", "Frida.Injector",
        "../subprojects/frida-core/src/linux/linjector.vala"))]
    (OUT / "reports" / "related_ghostengine_inventory.json").write_text(json.dumps({
        "scope": "supporting static inventory only; not a reconstruction of an injection procedure",
        "path": str(related), "sha256": hashlib.sha256(related_bytes).hexdigest(),
        "entry": hex(related_elf["entry"]), "observed_family_strings": related_hits,
        "sections": related_elf["sections"], "symbols": related_elf["symbols"],
    }, indent=2, ensure_ascii=True), encoding="utf-8")
    lines = [
        "# Tầng 4: Android Runtime Agent",
        "",
        "Ngày phân tích: 01/12/2026. Trạng thái: **đã khôi phục cấu trúc Java và nhiều điểm vào native; "
        "chưa khôi phục đầy đủ lõi nghiệp vụ game A–Z**. Phần chưa xác minh được nêu rõ, không thay bằng suy đoán.",
        "",
        "## Phạm vi và bảo toàn",
        "",
        "Đầu vào là các payload đã bung, đối chiếu hai manifest Đợt 1. Chỉ đọc APK/ELF như dữ liệu; "
        "không khởi chạy, load library, emulate, attach debugger, hook, đăng nhập game hay gửi IPC. "
        "Python, Capstone và Ghidra là công cụ phân tích được chạy; payload của đối tượng không được thực thi. "
        "Không sửa `src/`, không chạy `build_exe.bat`, không ghi đè `workspace/AutoKHT-analysis/`.",
        "",
        "Các tệp nguồn được kiểm tra SHA-256 khớp manifest cho cả 16/16 entry. Bản sao, log, "
        "mã giả và dữ liệu báo cáo nằm dưới `workspace/Mobot-layer4-analysis/`; các script phân tích nằm trong `scripts/` "
        "theo yêu cầu. `integrity_verification.json` ghi từng hash và kết quả đối chiếu.",
        "",
        "Python từng sinh cache khi import adapter. Riêng 11 cache phát sinh từ lượt này đã được chuyển vào "
        "`runtime_cache/`; cache có sẵn từ trước được giữ nguyên. Các script đã tắt ghi bytecode cho các lần chạy tiếp. "
        "Không có chỉnh sửa mã nguồn trong `src/`.",
        "",
        "| Payload | Entry | Số byte | SHA-256 |",
        "| --- | ---: | ---: | --- |",
    ]
    for name, index in (("libhotgirl-x86.so", 0), ("entry_01", 1), ("libghostengine.so", 4)):
        v = data["artifacts"]["elf"][name]
        lines.append(f"| `{name}` | {index} | {v['bytes']:,} | `{v['sha256']}` |")
    apk = data["artifacts"]["apk"]
    lines.append(f"| `login.apk` | 6 | {apk['bytes']:,} | `{apk['sha256']}` |")
    lines += [
        "",
        "## Các kết luận chính",
        "",
        "1. `entry_01` có luồng triển khai tệp và xử lý ZIP. Chưa có bằng chứng nó là injector, hoặc archive đầu vào "
        "chắc chắn là `Mobot.mpk`/`login.apk`.",
        "2. `GetLoginUsername`, `GetLoginPassword`, `GetLoginMethod` là native method của `PreloadJava`; "
        "không phải tên method game đã bị hook.",
        "3. Whale/Xposed tồn tại dưới namespace `com.lody.whale.xposed`, nhưng code `com.mobot` trong DEX "
        "không trực tiếp gọi hook API. Sự có mặt của framework không xác nhận một hook game cụ thể.",
        "4. `JNI_OnLoad` chỉ giữ JavaVM và trả `0x10006`. Luồng kích hoạt native cần phân tích riêng.",
        "5. `hg_activate_ghost` là hàm giao tiếp local Unix stream socket có các nhánh connect/send/recv-helper; "
        "chưa chứng minh nó là bộ nhận toàn bộ lệnh nhiệm vụ từ PC.",
        "6. Chưa tìm được Lua source/bytecode nhúng đã xác minh; bốn tên JSON cũng không xuất hiện plaintext "
        "trong native. Chưa đủ bằng chứng mô tả toàn bộ chiến đấu/tìm đường/cửa hàng.",
        "",
        "## Bản đồ kiến trúc",
        "",
        "Mũi tên liền biểu thị liên hệ có bằng chứng tĩnh. Mũi tên nét đứt biểu thị liên hệ còn chưa xác minh; "
        "không phải thứ tự thực thi đã quan sát.",
        "",
        "```mermaid",
        "flowchart LR",
        '  E["entry_01: tìm/copy/giải nén tệp"] -. "chưa chứng minh caller/đích" .-> X["ghostengine executable: footprint Frida"]',
        '  X -. "chưa nối call graph" .-> G["libghostengine.so: lifecycle 2 nhóm trạng thái"]',
        '  G -. "chưa xác minh load APK" .-> A["login.apk: PreloadJava.init"]',
        '  A --> R["Reflection + SDK login + Cocos fallback"]',
        '  A --> J["6 khai báo native"]',
        '  J --- H["libhotgirl: bảng 6 bộ name/signature/function"]',
        '  H --> N["JNI_OnLoad: giữ JavaVM"]',
        '  H --> S["hg_activate_ghost: local socket activation"]',
        '  H -. "chưa giải nghĩa đầy đủ" .-> Q["Task loop / Lua / native game state"]',
        "```",
        "",
        "Đợt 1 định danh entry 2 là executable `ghostengine`, khác entry 4 là `libghostengine.so`. "
        "Inventory bổ sung của entry 2 quan sát các chuỗi Frida injector và source path frida-core. "
        "Điều này giải thích vì sao giả định `entry_01` chính là injector chưa hợp lý; footprint framework "
        "vẫn không chứng minh lệnh/caller triển khai cụ thể. Xem `reports/related_ghostengine_inventory.json`.",
        "",
        "## APK và Java",
        "",
        "Package `com.mobot.robot.ttl`, version 1/1.0, minSdk 19, targetSdk 29. Manifest có application "
        "nhưng không khai báo permission, activity, service, receiver, provider hay launcher. "
        "`PreloadJava.init(String,String)` là entry lập trình, không phải manifest launcher.",
        "",
        f"`classes.dex` có {dex['dex'][0]['header_counts']['class_defs']} class definitions, "
        f"{dex['dex'][0]['header_counts']['methods']:,} method IDs, "
        f"{dex['dex'][0]['header_counts']['fields']:,} field IDs và "
        f"{dex['dex'][0]['header_counts']['strings']:,} chuỗi. Parser kiểm tra SHA-1/Adler32 của DEX, "
        "độ dài MUTF-8/UTF-16, instruction boundaries và branch targets. "
        "Đã decode 2.954 method body; inventory giữ cả package thư viện và nonstandard classes.",
        "",
        "`PreloadJava.init` bổ sung DEX element vào class-loader qua reflection, sử dụng `pathList`, "
        "`DexPathList`, `makeDexElements`/`makePathElements`, `dexElements`. "
        "Không có invoke `System.load/loadLibrary` hoặc `Runtime.load/loadLibrary` trong DEX đã đọc; "
        "không có literal tên hai ELF. Do đó không thể khẳng định cạnh Java -> load hotgirl từ DEX.",
        "",
        "`StartLogin` tạo Handler trên main Looper. Runnable đọc `GetAutoCheck` và getter username/password từ JNI, "
        "quan sát Activity/dialog và SDK qua reflection. SDK literal là `com.lib.tplsdk.utils.GameSDK`: "
        "`activity`, `mDialogLogin`, `isUserLoggedIn`, `showLogin`, `getUserName`. "
        "Fallback Activity là `org.cocos2dx.cpp.AppActivity.getInstance`. "
        "Nội dung DEX hỗ trợ nhận định SDK/Cocos, chưa hỗ trợ Unity/IL2CPP.",
        "",
        "Helper duyệt cây View, phân loại EditText/Button và kiểm tra form login. Cuối runnable có "
        "`Handler.postDelayed(...,1000)`. Nhánh đã đăng nhập gọi `StopLoginLoop` rồi vẫn có đường tới common tail "
        "đặt lịch lại nếu Handler khác null; tên method không đủ chứng minh vòng lặp kết thúc vĩnh viễn.",
        "",
        "Trong thư viện, `XposedBridge.hookMethod` gọi `WhaleRuntime.hookMethodNative`, còn callback được "
        "bridge chuyển tới before/after/original. DEX không có class định nghĩa `de.robv.android.xposed`; "
        "bản đóng gói dùng `com.lody.whale.xposed`. Chưa xác định method game thực tế được hook "
        "hoặc implementation native ART tương ứng. Xem `reports/DEX_JAVA.md` và `dex_analysis.json` cho địa chỉ bytecode/call sites.",
        "",
        "## JNI đối chiếu",
        "",
        "ELF có vùng sáu bộ ba pointer name/signature/function khớp toàn bộ sáu khai báo native trong DEX. "
        "Đây là bằng chứng layout tương thích `JNINativeMethod`, chưa phải quan sát `RegisterNatives` lúc chạy.",
        "",
        "| Native declaration | Signature | Quan sát mã giả |",
        "| --- | --- | --- |",
        "| GetAutoCheck | `()Z` | Đọc một byte trạng thái qua helper nội bộ. |",
        "| GetLoginMethod | `()I` | Trả trạng thái qua logic điều phối bị làm rối. |",
        "| GetLoginUsername | `()Ljava/lang/String;` | Lấy pointer từ object nội bộ rồi gọi JNI vtable. |",
        "| GetLoginPassword | `()Ljava/lang/String;` | Cùng kiểu với username, dùng field nội bộ khác. |",
        "| UpdateMainLoop | `()V` | Mã giả còn control-flow obfuscation; chưa thấy task dispatcher đã giải nghĩa. |",
        "| Log | `(Ljava/lang/String;)V` | Có native body; chưa có kết luận đầy đủ về luồng log. |",
        "",
        "Không trích xuất giá trị username/password. Mã giả có signature/type chưa phục hồi "
        "(ví dụ khai báo void ở getter); đối chiếu prototype từ DEX thay vì coi kiểu C do decompiler đoán là chuẩn.",
        "",
        "## 18,84 MB nằm ở đâu",
        "",
        f"Tệp dài {len((OUT / 'elf_copies/libhotgirl-x86.so').read_bytes()):,} byte "
        "(18,843 MB thập phân; 17,970 MiB). Bảng dưới dùng kích thước file của section, không cộng `.bss` vào dung lượng tệp.",
        "",
        "| Section | ELF VA | File Offset | Byte trên đĩa | Entropy bit/byte |",
        "| --- | --- | --- | ---: | ---: |",
    ]
    for sec in native["sections"]:
        if sec["name"] in (".text", ".rodata", ".data", ".dynsym", ".dynstr", ".rel.dyn",
                            ".eh_frame", ".data.rel.ro", ".bss"):
            ent = f"{sec['entropy']:.6f}" if sec["entropy"] is not None else "N/A"
            lines.append(f"| `{sec['name']}` | `0x{sec['addr']:x}` | `0x{sec['offset']:x}` | {sec['file_bytes']:,} | {ent} |")
    lines += [
        "",
        f"`.text` chiếm {text_size / 18843148 * 100:.2f}% tệp. `.rodata` và `.data` là hai khối lớn tiếp theo. "
        "Có dấu vết OpenSSL, GLib/Gum, Frida, Lua/LuaFileSystem và bảng dữ liệu của thư viện tĩnh. "
        "Chưa có căn cứ phân bổ mọi byte `.rodata` thành map/quest hay khẳng định `.data` là Lua bị mã hóa.",
        "",
        "`.data` entropy khoảng 7,997 bit/byte trên toàn section, phù hợp dữ liệu không dễ đọc nhưng không "
        "phân biệt được mã hóa, nén hay dữ liệu ngẫu nhiên. `.bss` là SHT_NOBITS nên không có bytes file để tính entropy. "
        "Các ELF symbol table có 299 entry, 296 import có tên, hai export hàm: `JNI_OnLoad` và `hg_activate_ghost`. "
        "Không có export `Java_com_mobot_*`, `lua_*` hoặc `luaL_*` trong bảng dynamic symbol đã đọc. "
        "16 chuỗi token Lua là string literals, không phải 16 API export.",
        "",
        "### Lua và cấu hình",
        "",
        "Quét toàn tệp không có header `1b 4c 75 61` (Lua) hoặc `1b 4c 4a` (LuaJIT). "
        "Heuristic `local name =`/`function name(` không tìm được Lua source candidate trong các UTF-8 strings "
        "thu thập từ `.rodata/.data/.data.rel.ro/.dynstr/.comment`. Các match ZIP/gzip ngắn nằm trong `.text`, "
        "chỉ là byte pattern; chưa xác thực archive nào để trích xuất.",
        "",
        "Không tìm được bốn tên JSON dạng plaintext trong danh mục string native. "
        "Kết quả tìm filename và từng giá trị cấu hình theo UTF-8/UTF-16LE được giữ trong "
        "`native_analysis.json` (`config_plaintext_search`). Nếu không có match, không được suy ra native "
        "không dùng dữ liệu đó: PC có thể chuyển giá trị qua IPC, hoặc dữ liệu đã biến đổi.",
        "",
        "`embedded_lua/README.md` giải thích kết quả tìm kiếm; hiện không có tệp được gán nhãn Lua source/bytecode "
        "đã xác minh. Không xuất các đoạn ngẫu nhiên thành `.lua` để tránh bằng chứng giả.",
        "",
        "## Hai điểm vào native",
        "",
        "`JNI_OnLoad`, ELF VA `0x3e0507`, symbol size 36 byte, được Capstone decode đủ 36 byte/12 instruction. "
        "Mã giả Ghidra đã hiệu chỉnh ImageBase tương ứng: lưu tham số JavaVM vào global rồi trả `0x10006`. "
        "Không có gọi load APK, hook hay chạy nhiệm vụ trong body này.",
        "",
        "`hg_activate_ghost`, ELF VA `0x6a10af`, symbol size 18.347 byte, được Capstone decode đủ "
        "18.347 byte/6.203 instruction theo chiều tuyến tính. Body tạo `socket(1,1,0)` và có nhánh `connect`, "
        "`send`, `close`; helper gọi `recv` đọc phản hồi. Điều này hỗ trợ vai trò activation/trao đổi local "
        "Unix stream socket, không tự chứng minh địa chỉ peer hoặc command schema từ PC.",
        "",
        "Body và các helper dùng nhiều hằng điều phối, biểu thức bitwise/số học và global pointer. "
        "Đây là control-flow obfuscation. Không được đọc mỗi state số ngẫu nhiên thành trạng thái "
        "đánh quái/di chuyển/bán đồ. Chưa gắn được các nhánh vào semantic game task.",
        "",
        "Import `dlopen/dlsym/mmap/mprotect` và chuỗi `/proc/self/maps` cùng `GumInterceptor` cho thấy "
        "khả năng phân giải module/instrumentation được liên kết trong tệp. Chưa có value-flow/call chain "
        "đủ để khẳng định game được điều khiển qua Lua state, Cocos function, IL2CPP hoặc pointer chain cụ thể. "
        "Không có chuỗi IL2CPP/Cocos/game engine được gắn với xref nghiệp vụ native đã xác minh.",
        "",
        "## Entry 01 và ghostengine",
        "",
        "`entry_01` bắt đầu tại `0xb80`, startup chuyển `main` vào `__libc_init`. "
        "`main` truyền `argv[1]` vào logic tìm thư mục và triển khai tệp. Đã xác minh helper copy bằng "
        "`sendfile`, helper duyệt thư mục và helper mở/duyệt/ghi chọn mục archive. "
        "Các thông báo ZIP/CRC là lỗi chung, chưa xác định archive/package thật. "
        "Không có import `ptrace/dlopen/dlsym/mmap/mprotect` trong ELF này.",
        "",
        "`libghostengine.so` export `mobot_main`, `mobot_unload`, `ghostengine_init`. "
        "`mobot_main` phân giải symbol và quản lý hai nhóm đối tượng; `mobot_unload` dọn rồi xóa hai nhóm trạng thái. "
        "Chưa chứng minh unload rút toàn bộ module khỏi linker. Bốn tên `.phoenix_*` là function symbols, "
        "không phải section; hai hàm chỉ có byte `c3` (`ret`). "
        "Xem `reports/LOADER_CHAIN.md` cho disassembly, địa chỉ và giới hạn đầy đủ.",
        "",
        "## Quy trình nhiệm vụ: đã biết và chưa biết",
        "",
        "| Yêu cầu | Bằng chứng có | Kết luận hiện tại |",
        "| --- | --- | --- |",
        "| Tự đăng nhập | Runnable Java, Handler, reflection SDK/dialog, JNI getters | Đã mô tả được logic Java; chưa nối nguồn dữ liệu/native registration runtime. |",
        "| Di chuyển/tìm đường | Chưa có pathfinding routine được gán nghĩa và đối chiếu | Chưa xác định. |",
        "| Đánh/lọc quái | Hai JSON nguyên bản; chưa nối native consumer | Chưa chứng minh allow/deny semantics, thứ tự lọc hay chọn mục tiêu. |",
        "| Kỹ năng | Chưa có dispatcher/skill routine xác minh | Chưa xác định. |",
        "| Bán đồ/mua vật phẩm | Hai JSON chứa nhãn nhóm/vật phẩm; chưa nối consumer | Chưa chứng minh quy tắc bán/mua/giữ hay điều kiện về thành. |",
        "| IPC từ PC/phản hồi Tầng 3 | Socket imports; activation body có connect/send/recv-helper | Chưa phục hồi framing/schema/command state machine và đường nối PC. |",
        "| Lua/native interaction | Lua token strings, Gum/Frida footprint, JNI table | Chưa xác định game Lua state hoặc game hook cụ thể. |",
        "",
        "Tên tệp `item_sell.json` không đủ để kết luận mọi phần tử đều phải bán. "
        "`tp_store.json` cũng chưa chứng minh store mua, kho hay danh sách giữ. "
        "Báo cáo không gán ý nghĩa nghiệp vụ vượt quá dữ liệu quan sát.",
        "",
        "## Cấu hình nguyên văn",
        "",
        "Các bản sao trong `configs/` giữ nguyên byte/SHA-256. Dưới đây là nội dung tệp gốc, không chuẩn hóa tên, "
        "dấu tiếng Việt hay thứ tự phần tử.",
        "",
    ]
    for cfg in configs:
        lines += [f"### {cfg['name']} (Entry {cfg['entry']})", "",
                  f"SHA-256 `{cfg['sha256']}`; {len(cfg['value'])} phần tử.", "",
                  "```json", cfg["raw_text"], "```", ""]
    lines += [
        "## Công cụ và tọa độ",
        "",
        "Tool `wa_get_server_info` trả WinArch-MCP `2.1.0`. "
        "`wa_ghidra_export_c` đã được gọi trực tiếp, nhưng server gắn `dist/workspace` từ chối output ngoài workspace cấu hình. "
        "Adapter `prepare_section_scope` dùng PE parser và chỉ hỗ trợ scoped seed PE32, không ELF. "
        "Không sửa cấu hình dùng chung hoặc `src/` để vượt qua lỗi.",
        "",
        "Fallback dùng chính adapter Headless của WinArch qua `scripts/export_android_agent_c.py`, "
        "với AppConfig chỉ tồn tại trong process, ghi vào workspace riêng; selector là `functions/extra_entries`. "
        "Đây là local adapter fallback, không phải khẳng định MCP call ban đầu thành công.",
        "",
        "Ghidra import ELF với image base `0x10000`: Ghidra address = ELF VA + `0x10000` trong các run này. "
        "Hai seed đúng là `003f0507` và `006b10af`. Run đầu chọn `006a10af` bị sai hệ tọa độ "
        "và đã đánh dấu `decompiled/hotgirl/INVALID_SELECTORS.md`; tuyệt đối không dùng mã giả đó làm "
        "bằng chứng `hg_activate_ghost`.",
        "",
        "Hai run hotgirl hợp lệ xuất đủ 2/2 symbol và 9/9 callback/helper đã chọn, nhưng auto-analysis "
        "chạm ngân sách 180/60 giây. `complete_for_selected_inventory=true` chỉ nói tập hàm đã chọn; "
        "`auto_analysis_completed=false` và `business_recovery_established=false` vẫn được giữ nguyên. "
        "Các run loader có receipt riêng. Không tuyên bố whole-program analysis hoặc source equivalence.",
        "",
        "## Danh mục bằng chứng",
        "",
        "| Tệp/thư mục | Nội dung |",
        "| --- | --- |",
        "| `static_analysis.json` | APK ZIP/manifest, DEX metadata, ELF sections/symbols/strings, configs. |",
        "| `dex_analysis.json` | DEX inventory, MUTF-8, Dalvik instructions/call references/validation. |",
        "| `native_analysis.json` | Hotgirl symbols/sections/entropy, 2 body Capstone, JNI layout, tìm kiếm Lua/config. |",
        "| `configs_verbatim.json`, `configs/` | Nội dung và bytes nguyên bản bốn JSON. |",
        "| `integrity_verification.json` | 16 hash nguồn đối chiếu manifest. |",
        "| `validation.json` | 45 kiểm tra hash, DEX, symbol extent, selector, output boundary và cú pháp script. |",
        "| `reports/DEX_JAVA.md` | Phân tích Java/login/hook evidence. |",
        "| `reports/LOADER_CHAIN.md` | Entry 01/ghost lifecycle và archive helpers. |",
        "| `reports/MCP_TOOL_ATTEMPT.json` | MCP failure và fallback được dùng. |",
        "| `decompiled/hotgirl_corrected/` | 2 hàm chính, C approximation, logs/receipt/index. |",
        "| `decompiled/jni_callbacks/` | 6 callback JNI và 3 helper, C approximation/logs. |",
        "| `decompiled/entry01_main/`, `entry01_archive/`, `entry01_fileops/`, `ghost_corrected/` | Các export loader đúng tọa độ. |",
        "| `decompiled/*.asm` | Capstone tuyến tính, địa chỉ ELF gốc. |",
        "| `embedded_lua/README.md` | Phạm vi tìm kiếm, không có Lua artifact đã xác minh. |",
        "",
        "## Các điểm còn mở",
        "",
        "Cần thêm bằng chứng tĩnh về caller/initializer để nối executable ghostengine, ghost library, APK và hotgirl; "
        "call site thực tới RegisterNatives; decoder và provenance của dữ liệu làm rối; "
        "data-flow từ command parser tới task handlers; consumer của bốn JSON và enum/state nghiệp vụ game. "
        "Các nội dung này chưa được giải quyết chỉ bằng symbol/string hoặc C đã xuất.",
        "",
        "Giới hạn hiện tại là phân tích tĩnh trước obfuscation và ngân sách auto-analysis. Không chạy target để "
        "lấp khoảng trống, không trình bày quy trình injection/hook hay lệnh replay IPC vào game. "
        "Báo cáo hoàn tất việc ghi nhận bằng chứng hiện có, chưa đáp ứng tuyên bố khôi phục toàn bộ nghiệp vụ A–Z.",
        "",
    ]
    (OUT / "LAYER4_ANDROID_AGENT.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({
        "report": str(OUT / "LAYER4_ANDROID_AGENT.md"),
        "integrity_all_match": integrity["all_match"],
        "report_status": "partial_business_logic_recovery",
        "related_ghostengine_sha256": hashlib.sha256(related_bytes).hexdigest(),
    }, indent=2))


if __name__ == "__main__":
    main()
