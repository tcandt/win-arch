"""Build the requested reports from static evidence, without target execution."""
import json
import sys

sys.dont_write_bytecode = True
from inventory_layer4_mpk import ROOT, OUT, EV, load, sha

FINAL = EV / "final_static"


def md_table(headers, rows):
    def cell(value):
        return str(value).replace("|", r"\|").replace("\n", " ")
    return "\n".join("| " + " | ".join(map(cell, row)) + " |"
                     for row in [headers, ["---"]*len(headers), *rows])


def location(record):
    names = ", ".join(record.get("resource_names", [])) or "resource chưa có tên"
    proto = record.get("prototype", record.get("prototype_offset", "?"))
    return f"`{names}`; record ELF `{record.get('record_elf_va')}`; `{proto}`, offset `{record['offset']}`"


def main():
    inv = load(EV / "mpk_inventory.json")
    resources = load(FINAL / "resource_contracts.json")["by_key"]
    dispatch = load(EV / "l4_activity_dispatch.json")["rows"]
    manifest = load(FINAL / "decompile_manifest.json")
    sections = []
    sections.append("""# Layer 4: Android Agent, IPC và hợp đồng với PC

Ngày: 2026-12-02. Đây là đặc tả **bằng chứng tĩnh đã thu được**, không phải
tuyên bố khôi phục toàn bộ gameplay hoặc mã nguồn tương đương.

## 1. Phạm vi, cách đọc và bảo toàn

Chỉ đọc payload của `Mobot.mpk`, ELF/APK/DEX, C/ASM và manifest cũ.
Không chạy target, không load ELF, không emulate, không dispatch Lua/MVMP,
không ADB/mạng, hook, patch hoặc bypass trong đợt đối chiếu này.
Các kiểm chứng Unicorn được nhắc trong tài liệu cũ là lịch sử, **không chạy lại**.
Không ghi `targets/`, `src/` hoặc bất kỳ tệp nào trong `workspace/AutoKHT-analysis/`.
Script phân tích mới nằm trong `scripts/` theo yêu cầu; kết quả nằm riêng ở Layer 4.

Địa chỉ native dưới đây là **ELF VA ở load bias 0**. Với ET_DYN này, offset
tương đối ảnh tại bias 0 bằng ELF VA; không gọi đó là địa chỉ tiến trình sống.
Riêng Ghidra hotgirl: **Ghidra VA = ELF VA + 0x10000**. PC dùng ImageBase
`0x00400000`, RVA = VA - `0x00400000`. Offset resource là offset trong byte
stream giải mã, không cộng thẳng vào ELF VA ciphertext.

`VERIFIED_MATCH` chỉ áp dụng mệnh đề đã đối chiếu cả hai phía.
`UNVERIFIED_OBFUSCATED` nghĩa là chưa nối opcode/operand/CFG hoặc data-flow
cần thiết. Có literal hoặc cùng prototype **không chứng minh** consumer,
handler, kiểu JSON, đơn vị hay thứ tự thực thi. Không dùng chuỗi để gán API
cho thunk/IAT được bảo vệ.

Nguồn chính, tính từ thư mục báo cáo:

| Ký hiệu | Artifact |
|---|---|
| I | `layer4_evidence/mpk_inventory.json`; `elf/entry_XX.json`; `apk/entry_06.json` |
| C | `layer4_evidence/final_static/decompile_manifest.json`: path, hash, ELF/Ghidra VA và warning của 10 C |
| A | `layer4_evidence/final_static/asm/entry_XX_<ELFVA>.json` và `.asm`: bytes/FDE/callsite |
| K | `layer4_evidence/final_static/resource_contracts.json`: 96 key, exact constant/prototype/offset |
| T | `layer4_evidence/l4_activity_dispatch.json`; `resource_numeric_contracts.json` |
| P | `layer4_evidence/final_static/pc_frame_comparison.json`: bytes PC đối chiếu |
| R | `deep_static/hotgirl_resource_name_map.json`; `hotgirl_mvmp_analysis.json`; `hotgirl_mpk_chunks.json` |
| V | `layer4_evidence/l4_validation.json`: hash trước/sau và giới hạn kiểm chứng |

Tài liệu L3 chỉ đọc: `../AutoKHT-analysis/DEVICE_AND_TASKS_SPEC_L3.md` và
`../AutoKHT-analysis/LAYER3_DEPLOYMENT_AND_IPC_SPEC.md`.
Không sao chép khóa giải mã hoặc literal xác thực từ artifact lịch sử vào báo cáo này.

## 2. Kiểm kê đủ 16 entry

Đã độc lập đọc lại cả 16 stored payload từ MPK: biến đổi theo metadata đã có,
giải nén zlib như dữ liệu, kiểm Adler-32/EOF, không có trailing stream, size và
SHA-256 khớp manifest. Tái sử dụng tệp bung cũ đã kiểm hash; không thực thi chúng.
""")
    sections.append(f"SHA-256 MPK: `{inv['package_sha256']}`.\n")
    sections.append(md_table(
        ["Entry", "Tên đã khớp", "MPK offset", "Stored byte", "Output byte", "Định dạng"],
        [[r["entry_index"], ", ".join(r["names"]) or "chưa biết tên", hex(r["MPK_offset"]),
          r["stored_size"], r["output_size"], r["format"]] for r in inv["entries"]]))
    sections.append("""
Entry 4/7 và 5/8 là hai cặp trùng bytes/hash. Giữ riêng mọi occurrence;
không suy rằng cả hai duplicate đều được triển khai. Không có ARM/ARM64 trong
16 payload này. `patchelf-x86` là ELF32; không có DT_NEEDED trong inventory,
phù hợp static linkage nhưng không dựa riêng tên để suy ABI.

### ELF và APK

Mỗi JSON `elf/entry_XX.json` giữ **toàn bộ** section/file offset/VA/entropy,
symbol nhập/xuất, relocation REL/RELA, DT_NEEDED, SONAME, RPATH/RUNPATH nếu có,
và các slot init/fini với relocation. Không đồng nhất raw pointer trong
`.init_array` với hàm đã thực thi.
""")
    elf_rows = []
    for i in (0, 1, 2, 3, 4, 5, 7, 8, 13, 15):
        info = load(EV / f"elf/entry_{i:02d}.json")
        elf_rows.append([i, info["entry_elf_va"], len(info["initializers"][".init_array"]),
                         ", ".join(info["dynamic"].get("needed", [])) or "không khai báo",
                         info["dynamic"].get("DT_SONAME", "không khai báo"),
                         ", ".join(info["obfuscation_observations"]["high_entropy_sections"]) or "không có >7.2"])
    sections.append(md_table(["Entry", "e_entry", "Init slots", "DT_NEEDED", "SONAME", "Entropy >7.2"], elf_rows))
    sections.append("""
Hotgirl: `.text` bắt đầu ELF `0x3df000`, 11.075.290 byte theo section inventory;
`.data` ELF `0xea8d80`, 3.477.409 byte, entropy gần 7.997. Entropy cao ở `.data`
không phải lý do bỏ toàn bộ resource: parser dữ liệu cũ đã xác thực lớp ngoài.
ELF comment chứa GCC 4.9.x/Android clang ở các module; tên/phiên bản packer
không được suy chỉ từ entropy. Hotgirl có FNV/atomic string helpers và C
flattened/PIC; không có căn cứ gán VMProtect PE cho ELF.

`login.apk`: package `com.mobot.robot.ttl`, minSdk 19, targetSdk 29,
version 1/1.0. AXML không khai báo permission hay activity/service/receiver/
provider. ZIP không có `assets/` hoặc `lib/*/*.so`. `classes.dex`: 408 class,
5.369 method ID, 3.615 string; header/hash/checksum DEX đã kiểm.
Đó không phải APK có manifest launcher được chứng minh.

`proxy_sh` 94 byte là shell text: gọi redsocks với cờ `-c` và đường dẫn config
`/data/local/tmp/proxy/redsocks.conf`, sau đó `sleep 2`. Toàn văn không chứa
credential, lưu trong I entry 14. Không chạy script; không suy ra IP/port/
user/pass hoặc iptables từ script này. Bốn JSON 9–12 lần lượt là mảng 24,
10, 12, 7 **chuỗi UTF-8**, không phải mảng object. Nội dung không tự xác định
predicate bán/mua/lọc.

## 3. Bootstrap và ranh giới binary

| Thành phần | Điểm vào/nguồn | Vai trò được chứng minh; giới hạn |
|---|---|---|
| Entry 1 | `e_entry 0xb80`; `reports/LOADER_CHAIN.md`, C entry01 | Startup chuyển main vào libc; main dùng argv[1], helper duyệt/copy bằng sendfile và ZIP; chưa nối archive cụ thể hoặc stage L3; không gán injector |
| ghostengine | Entry 2 `0x2c030`; entry 3 `0x7d020` | Executable x86/x64, footprint Frida injector/source paths; chưa khép call graph tới mọi library/game |
| libghost32 | `mobot_main 0xe740`, `mobot_unload 0xe350`, `ghostengine_init 0x10a30` | Symbol + C quản lý hai nhóm trạng thái và phân giải symbol; chưa chứng minh toàn thứ tự bootstrap |
| libghost64 | `mobot_main 0x13fd0`, `mobot_unload 0x13d30`, `ghostengine_init 0x15e10` | Export xác định; không tự áp C 32-bit cho body 64-bit |
| libhotgirl | `JNI_OnLoad 0x3e0507`; `hg_activate_ghost 0x6a10af` | JNI_OnLoad giữ JavaVM, trả 0x10006; activation dùng Unix stream socket, khác listener nhiệm vụ TCP |
| login.apk | `com.mobot.robot.ttl.PreloadJava.init(String,String)`; DEX trong `dex_analysis.json` | Reflection bổ sung dexElements; StartLogin/Handler/main Looper đọc JNI getters, GameSDK và Cocos fallback; không chứng minh Java load hotgirl |
| AutoAI bridge | `0x527cac` | Nạp logical no_inspect.lua/AutoAI.lua, giữ AutoAI, platform AND, ctor, đăng ký callback |

DEX có `com.lib.tplsdk.utils.GameSDK`, fallback
`org.cocos2dx.cpp.AppActivity.getInstance`, namespace Whale/Xposed.
Sự có mặt thư viện không chứng minh hook method game cụ thể. Sáu khai báo JNI
khớp bảng ba pointer native; RegisterNatives/runtime binding còn chưa khép kín.

Layer 3 state 1 truyền file bằng ADB sync; state 3 dựng môi trường; state 4 mở
game; state 5 gọi handshake. Tệp ZIP đổi tên từ APK và DT_NEEDED patch xuất hiện
ở L3, nhưng **không đủ** chứng minh đầy đủ cạnh activation libghost → hotgirl →
Java init. Hợp đồng #15 vì vậy vẫn `UNVERIFIED_OBFUSCATED`.

## 4. Listener, port và hai kênh riêng

### Listener nhiệm vụ hotgirl

Caller `0x5277ca` có:

```text
0x5278c8 c7442404901f0000  mov [esp+4],0x1f90
0x5278d0 e805230800        call 0x5a9bda
0x5278d5 897e30            mov [esi+0x30],edi
0x527905 e8f64e0800        call 0x5ac800
```

Constructor `0x5a9bda` lưu port vào object `+0x10`, cờ yêu cầu auth tại `+0x0d`;
đăng ký `CONN → 0x5aaaea`, `AUTH → 0x5aacd4`.
`0x5ac800` chuyển thread entry `0x5ac308` tới import pthread_create
(PLT `0xe6ef90`, relocation trong `native/entry_00_xref.json`).

`0x5ac308` gọi socket(2,1,0), bind/listen/accept qua PLT đã có relocation;
sockaddr.family=2, address DWORD `0x0100007f` (bytes `7f 00 00 01`,
**127.0.0.1**), htons từ port object `+0x10`, backlog=3.
Đường constructor này chọn **8080**, không phải 8000.
Hai callback được đăng ký ở `+8/+4` qua setter `0x5ac2f4/0x5ac2e0`;
PIC LEA tại `0x5278d8/0x5278ed` tính đúng `0x5279a6/0x527b24`.
`0x527b24` còn kiểm field client `+0x38 == 0x8ce` trước nhánh sao chép frame.
Không bỏ qua gate này khi nối receiver tới AutoAI.

**Đính chính tài liệu L3, không sửa artifact L3:** bytes PC tại
VA `0x00b0fb86`, RVA `0x0070fb86`:
`c783c8200000901f0000` = ghi adapter `+0x20c8 = 0x1f90 = 8080`.
C gốc `layer3_device_tasks_decompiled/AutoKHT.exe-0ddf1760-owxsj84e/source/seeded_logic/
00b0fa80_wa_seed_70fa80_00b0fa80.c:68` cũng ghi `0x1f90`.
Do đó “8000” tại đoạn adapter này trong báo cáo L3 là lỗi diễn giải tài liệu,
**không phải** bằng chứng PC và Android dùng hai port khác nhau.
Các adapter dẫn xuất port khác vẫn cần đối chiếu riêng.

### Listener phụ và namespace

Cùng caller `0x5277ca`, `0x527922` truyền `0x1f87 = 8071` tới `0x5148a0`;
constructor lưu tham số đó tại object `+0`, rồi gọi start `0x5148d4`.
C `0x516078` có nhánh socket/bind/listen/accept và port lấy từ `*param_1`,
loopback cùng dạng. Đây là kênh riêng, không đổi nhãn thành giao thức ACTI.
Body flattened dài; chưa khép toàn CFG hoặc protocol.
Libghost còn có listener candidate ELF32 `0x57c10`, ELF64 `0x5fe20`
(A entry 04/05); chưa được gán làm cổng 8080 hay dispatcher nhiệm vụ.

Bind loopback được xác minh. **Network namespace riêng từng emulator chưa được
chứng minh** bởi socket/bind; không có quan sát runtime, setns/unshare hay cấu
hình namespace được nối đủ trong phạm vi này.

## 5. Wire framing hai phía

| Offset wire | Rộng | Kiểu/endian | Bằng chứng và nghĩa |
|---|---:|---|---|
| 0x00 | 4 | FourCC, DWORD LE trên x86 | PC tag; Android dispatcher `0x5295fa`; CONN/AUTH registration `0x5a9bda` |
| 0x04 | 4 | uint32 LE | PC tăng request counter; Android generic reply `0x5acc45` ghi accepted socket value từ object+0x14; AUTH/OKAY cũng dùng value đó |
| 0x08 | 4 | uint32 LE | PC context từ OKAY.header+4; Android generic reply ghi 0 tại `0x5acc49`; chưa chứng minh Android echo request ID tại đây |
| 0x0c | 4 | uint32 LE | N = payload bytes, loại header; Android reader `0x5ac6f8` và writer `0x5acdce` |
| 0x10 | N | byte payload | Nội bộ frame+0x10 giữ pointer, **pointer không nằm trên wire** |

PC `0x65ae20/0x65afc0` và Android `0x5accd4/0x5ac5f6` đều có vòng lặp
header 16 byte rồi payload N byte. Partial recv/send tiến offset khi kết quả >0.
Android writer gọi send PLT `0xe6f140` tại `0x5acd95/0x5ace5a`;
reader gọi recv PLT `0xe6f120`, cấp phát theo +0x0c.
Boundary là **16+N**, không dựa NUL JSON hoặc số lần recv.
Không có field flags/version/CRC riêng trong header quan sát này.

ASM chứa arithmetic với global. Sáu DWORD qua GOT slot `0xea633c`–`0xea6350`
đều có cùng giá trị trong overlay initializer đã có (chi tiết/hash ở
`final_static/frame_arithmetic_constants.json`). Với K bằng nhau, đẳng thức
`(n|K)+(n&K)-K = n` và các XOR K từng cặp rút các biểu thức remaining/offset
về phép cộng/trừ thông thường theo modulo 2^32. Đây là đối chiếu đại số trên
hằng đã lưu, không emulate target. Writer sau init/rebase vẫn là giới hạn.

Android generic builder `0x5acc08` kiểm fd>0 và byte authorized `+0x0e==1`,
copy nguyên buffer trước khi gửi; không biến đổi payload trong builder/framer
được quan sát. `0x52a71c` chuyển JSON qua helper rồi malloc/memcpy tới builder.
Parser `LOGI 0x591cca` nhận buffer/length rồi JSON reader.
Các đoạn này phù hợp payload JSON trực tiếp; chưa xác minh toàn converter
PC `0x81bafe/0x81ba6e` qua thunk được bảo vệ, nên không khẳng định tuyệt đối
mọi tag không nén/mã hóa. Không áp schema JSON cho LICE/TIKE hoặc handshake.
Không thấy giới hạn N độc lập được khép kín trong đoạn read đã đọc;
không suy diễn thành khai thác hoặc kết luận runtime an toàn/không an toàn.

### Tag và chiều bằng chứng

“PC→Agent” dưới đây có nhánh so sánh/registration Android; không tự chứng minh
PC đã gửi tag đó trong phiên. “Agent→PC” cần builder producer cụ thể.

| Tag | PC→Agent | Agent→PC | Anchor Android; giới hạn |
|---|---|---|---|
| CONN | Có, registration | Chưa thấy producer | `0x5a9bda → 0x5aaaea` |
| AUTH | Có, registration | Có challenge | `0x5aacd4`; `0x5aaaea` |
| OKAY | Chưa thấy consumer | Có | `0x5aacd4`, DWORD 0x59414b4f |
| FAIL | Chưa thấy consumer | Có | `0x5aacd4`, DWORD 0x4c494146; thêm vào inventory Android |
| LOGI | Có | Chưa thấy producer riêng | `0x5295fa`, `0x591cca` |
| ACTI | Có | Có phản hồi trạng thái activity | `0x5295fa → 0x57d6a8`; producer `0x573f5e` dựng id/status |
| UTIL | Có | Chưa thấy producer riêng | `0x5295fa`, native `0x529be4` |
| CHEK | Có | Chưa xác minh | So “true”, đổi flag/timestamp; `0x5295fa` |
| BEAT | Có | Chưa xác minh | `0x5295fa` cập nhật timestamp |
| LICE, TIKE | Có | Chưa xác minh producer tại L4 | `0x5295fa → 0x42d7e6`; dữ liệu auth được che |
| LANG | Có | Chưa xác minh | So DWORD 0x474e414c tại `0x5295fa`, helper `0xd22598` |
| RESP | Có consumer | Chỉ thấy bridge tổng quát; producer từng key chưa nối | `0x5295fa → 0x529f44`, callback SendBroadcastJson `0x5281ac` |
| REQU | Có | Chưa xác minh producer | `0x5295fa → 0x529eca` |
| STTS | Chưa thấy consumer | Có | `0x529512`, `0x528476`, tag 0x53545453 |
| AGOL | Chưa thấy consumer | Có | `0x528262`, tag 0x4c4f4741, key log |
| TREQ, TRES, DUMP | Chưa nối handler L4 | Chưa nối producer L4 | L3 quan sát; không nâng immediate/constant thành nhánh đã hiểu |

Danh sách này đầy đủ đối với các nhánh trực tiếp đã đọc của dispatcher
`0x5295fa` và constructor handshake; **không phải** chứng minh đầy đủ tag ở
mọi computed call hoặc MVMP runtime.

### Handshake, heartbeat và watchdog

PC `0x65a860` gửi CONN trước (payload 8 byte theo L3). Android
`0x5aaaea` copy min(payloadLength,8) vào server+0x34/+0x38, dựng AUTH challenge;
`0x5aacd4` kiểm response và phát OKAY/FAIL, length=0; OKAY.header+4 là accepted
socket value phía Android và PC lưu làm context. Literal xác thực được che,
không cung cấp công thức tạo response hoặc replay.

Constructor callsite đặt auth flag=1. Listener còn có nhánh gate AUTH/CONN
trước callback thường; C `0x5ac308` bị merge sang reader. Chi tiết bypass-auth
ở cấu hình khác không được suy ra từ tên hàm hoặc một state.

BEAT và CHEK cập nhật đồng hồ ở `0x5295fa`; native update `0x5292ea` có
gate thời gian (60.000 ms/context) và gọi AutoAI.Update. Watchdog PC 120.000 ms
tại model+0xb0d0 theo L3 là phía PC, không chứng minh heartbeat cadence hoặc
timeout Android bằng 120 giây. Chưa xác minh tần suất gửi BEAT và mọi predicate
reset của Android.

## 6. ACTI và scheduler: điều đã nối

Native dispatcher `0x5295fa` rẽ ACTI tới object/helper `0x57d6a8`; khi AutoAI
tồn tại còn dựng `{id: <numeric FourCC>, data: <payload byte string>}` và gọi
`AutoAI.HandleMessage`. Wrapper native này **khác** record activity
`{id,check,config}` bên trong JSON ACTI.

`0x527cac` đăng ký `SendBroadcastJson → 0x5281ac`,
`SendActivityLog → 0x528262`, `SendGameStatus → 0x528476`,
`SetTargetNPCIdx → 0x52850e`, gọi ctor trên AutoAI. `0x5292ea` nối update bridge.
Các resource có taskQueue/InsertTaskQueue/UpdateTaskQueue; chưa nối được opcode
để xác minh thứ tự mảng là ưu tiên, predicate chuyển/hoàn tất/pause, hoặc
`check=false` là bỏ qua/xóa/tạm dừng. Không dựng FSM từ các tên lifecycle.

### Đủ 20 + 2 ID và bốn lỗ

T chứa 26 row: 2000–2024 và 2100. Các số 2000–2024 là typed integer thật trong
`mpk/ActivityDefine.mpk`, không phải decimal substring. Nhãn ở cột dưới là
**string đứng ngay trước integer trong constant pool**, chưa chứng minh câu
gán enum hoặc dispatch. Mọi handler/activation/order hiện vẫn null.
""")
    activity_rows = []
    for r in dispatch:
        e = r["numeric_evidence"]
        if e:
            first = e[0]
            const = first["constant"]
            label = (const.get("preceding_string_candidate") or {}).get("value", "?")
            anchor = (f'record {first["record_elf_va"]}; proto {first["prototype_offset"]}; '
                      f'constant {const["offset"]}')
        else:
            label, anchor = "chưa thấy trong 23 chunk đã parse", "không chứng minh vắng toàn binary"
        activity_rows.append([r["ID"], r["PC_classification"], label, anchor, "UNVERIFIED_OBFUSCATED"])
    sections.append(md_table(["ID", "Phân loại PC", "Enum label candidate Android", "Anchor", "Handler"], activity_rows))
    sections.append("""
**2018** đứng cạnh `act_farmthienmontran`: chưa đồng nhất nó với key PC `nItem`
hoặc xác minh activation. **2013/2019/2020/2021** có integer/label trong Android,
nên không được gọi là “lỗ trống toàn nền tảng”. **2100** chưa thấy trong typed
constants của 23 chunk đã parse; có `SwitchAccGoal`/switchAcc vocabulary nhưng
chưa có bằng chứng numeric ID2100 → handler.

## 7. Hợp đồng nghiệp vụ #3–#10

K ghi exact resource, record ELF VA, prototype và offset cho từng key.
Tất cả câu hỏi về đường JSON, element schema, đơn vị và predicate trong bảng
dưới vẫn `UNVERIFIED_OBFUSCATED` khi chỉ có constant pool.

| Nhóm | Dữ kiện mới phía Android | Còn chưa khép |
|---|---|---|
| #3 Train 2000 | TrainGoal record 0x116aa68, root.2: nSitTime@0x698a, TrainPos@0x6996, nTimeLimit@0x6a29, radius@0x6b76; iRestart@0x6690 | Giây/phút; shape position; đọc teamTab/sellTab/switchTab; radius từ config hay PluginTab.iRadius |
| #4 Sư Môn 2002 | NhiemVuSuMonGoal record 0x1113638: bSMLK/bSMLT root.1@0x6854/0x685d; mList root.2@0xea86 và root.34@0x21e6c | mapPos→mList consumption, boolean semantics, nType/nRevive/nPoint/nSwitch; bốn JSON từ PC |
| #5 Cây 2003 | BuildTreeGoal record 0x104c653 có mapPos/root.1@0x2f92; Tree/GoalCommon còn setter keys | Element shape, index, iDelayTime units, iNumItem, water/random predicate; tên map 108/301 |
| #6 2005/2006/2007 | NhiemVuPhuGoal record 0x10e470a, qList root.1@0x24a4; vocab goal tương ứng | Element list/qList/lstMonster là ID/name/object; consumer 10 item hctn_monster chưa nối |
| #7 2010/2011 | TradeRevGoal record 0x115b7c2: nSliver root.0@0x1cd9, nSliverCount@0x1cbb, lstTrade@0x1d4f; TradeSendGoal record 0x1163acf, root.2@0x2197 | Spelling khớp; đơn vị tiền, nhánh szEmulator, đồng bộ 2 máy, bThienMonTran/bStop, khác biệt UTIL chưa khép |
| #8 2017 | TreeCollectGoal record 0x1173aa0: nRadius root.20@0x1192b | Có key Android nhưng chưa chứng minh được read hay unit; nStep/nPlayer/PK/revive/mapPos vẫn chưa giải |
| #9 2023/2024/2015 | UpgradeSkillGoal record 0x11a0feb: lstSkill root.6@0x43b2; GiftCodeGoal record 0x107c0a3: lstCode root.0@0xfb0 | Required element key/type của mapPos.list/lstSkill/lstCode; empty-array semantics |
| #10 UTIL/LOGI | TriggerUtil record 0x11cc65d root.14: TPStoreTab@0xdd74, iRadius@0xe05c, lstSkill@0xe230, PluginTab@0xe266, attribute@0xe344 | Constant membership chưa xác định wire tag/path, thứ tự attribute, HP/Mana/time hoặc schema reward/buy lists |

Native UTIL `0x529be4` đọc optimize, ultraMode, interuptMode, interuptTime,
FPSLimit, FPSValue qua FNV đã kiểm checksum; có ghi globals và fallback
0x1e/0x14. Đây là parser native có bằng chứng C; chưa suy đơn vị hoặc
thuật toán giới hạn FPS toàn cục.

Native LOGI `0x591cca` so tag LOGI, parse buffer/length, đọc key
`type/user/pass/fakeserver/zone/player`, copy vào object fields +0x54,
+0x40/+0x44/+0x48/+0x50 và cờ phụ. Chỉ nêu tên field, không nêu giá trị.
Tên key chứng minh consumer login, chưa chứng minh toàn PluginTab nằm trong LOGI.
PluginTab/TPStoreTab hiện chỉ nối tới TriggerUtil constant; SellItemTab là tên PC,
Android có sellTab; listFriend không exact-match trong K, có get_list_friend.

Bốn filename JSON 9–12 không exact-match trong K ở 56 MVMP + 23 MPK chunk.
Archive nhúng 82 record không có bốn filename này trong 81 tên đã khớp.
Còn một record chưa biết tên và computed resource access, nên **không kết luận**
Agent không có bản sao/nội dung tương đương. Chưa chứng minh bốn buffer được gửi
nguyên vẹn hoặc luôn dùng nội bộ PC.

## 8. Producer RESP/STTS và vòng đời

SendBroadcastJson `0x5281ac`, SendGameStatus `0x528476` là native bridges.
STTS `0x529512` dựng object chứa key `status`, rồi gửi tag STTS qua `0x52a71c`.
Nó không tự dựng toàn HP/MP/map/character schema. `0x573f5e` xuất ACTI có
`id/status`; không nhầm với schema input ACTI `id/check/config`.
AGOL `0x528262` có key log. C và ASM đối chiếu giữ trong A và C.

11 key RESP tìm được như sau; đây là **candidate prototype**, chưa phải
producer được chứng minh với JSON element schema.
""")
    response_keys = """train_getpos tree_getpos tree_getAroundpos tree_setpos tree_setAroundpos
hatgiong_getpos collect_getpos bag_getlist get_list_friend get_skill get_faction_skill""".split()
    sections.append(md_table(["Key", "Exact constant / anchor", "Kết luận producer"], [
        [key, "; ".join(location(r) for r in resources[key]), "UNVERIFIED_OBFUSCATED"]
        for key in response_keys]))
    sections.append("""
Không suy `collect_getpos` thuộc 2017 chỉ từ tên gần nhau.
`tree_setpos/tree_setAroundpos` hiện có constant ở GoalCommon/BuildTreeGoal;
getter đa số nằm AutoAI root.61. Nesting, element type, empty-array predicate
và chiều tag thực tế vẫn cần operand/call edge.
""")
    lifecycle = "NextSwitchAcc ResetSwitchAcc switchAcc restart disconect disconect_one quit updatewinpos".split()
    sections.append(md_table(["Key vòng đời", "Constant phía Android", "Absent so với false"], [
        [key, "; ".join(location(r) for r in resources[key]) or "chưa thấy trong K; không chứng minh vắng",
         "UNVERIFIED_OBFUSCATED"] for key in lifecycle]))
    sections.append("""
Đúng spelling `disconect` và `disconect_one` đã thấy trong TriggerLogin.
PC nhiều nhánh kiểm tồn tại key tại `0x006d22e4`; chưa chứng minh Android chỉ
emit khi kích hoạt hoặc có nhánh emit false. Không tạo schema giả cho
NextSwitchAcc/ResetSwitchAcc/restart/quit.

## 9. Resource runtime và giao tiếp game

Đã tái sử dụng hash/parser: 82 resource nhúng, 81 tên khớp; 23 chunk
patched-Lua-shaped; 56/56 MVMP v3 consumed exactly, 1.095 prototype,
16.715 string constants. Đây là phục hồi **dữ liệu**; opcode mapping vẫn chưa có.
Bảng `0xea78f0` thuộc typed-value reader, không gọi nó là VM instruction dispatcher.

Native resource path đã nối: `0x77a46c` fallback logical lua/→mpk/,
`0x6d996c → 0x6d8185/0x6e0254 → 0x6dfede`, local archive
`[0xebe208,0x11f9d21)`. C parser/relocation/hash được giữ trong
`LAYER4_RESOURCE_AND_GAMEAPI_REPORT.md` và provenance JSON; không sao chép
khóa/literal nhạy cảm từ báo cáo lịch sử.

| Nhóm interface | Bằng chứng kiến trúc | Giới hạn |
|---|---|---|
| Nhân vật / trạng thái | GameAPI resource record 0xedb265: KPlayer_GetNpcObject, KCoreShell_GetPlayerData/GetGameData; callback SendGameStatus | Chỉ identifier candidate; chưa resolve VA game hoặc struct HP/MP |
| NPC / map / di chuyển | AddNpc native 0x3e9445, SetTargetNPCIdx 0x52850e; GameAPI KNpc_SendCommand, KAutoMove_AutoMoveStart, KPathFinder_InitFindPath | Callback registration được nối; pathfinding/game operand chưa giải |
| Túi / item / cửa hàng | GameAPI KItemList_Use, KItem_QuerySellPrice/QueryBuyPrice, KCoreShell_ItemOperation | Không chứng minh rule bán/mua hoặc currency units |
| Kỹ năng / nhóm / nhiệm vụ | KSkillManager_GetSkill, KSkill_Cast, KPlayerTeam_GetMemberInfo, KPlayer_GetTaskValue | Identifier-only, không tự gán chữ ký/C type |
| Runtime / UI login | Lua/FFI/CJSON/native bridges; Java GameSDK, org.cocos2dx.cpp.AppActivity | Cocos clue ở DEX; không chứng minh Unity/IL2CPP hoặc game Lua state cụ thể |

`reports/GAMEAPI_VERIFIED_BINDINGS.md` và
`deep_static/hotgirl_gameapi_bindings_verified.json` có 241 candidate root
identifier nhưng **0 verified name/type/pattern tuple**. Host `libMyGame.so`
không nằm trong artifact được chọn. Native import dlopen/dlsym/Gum/Frida không
tự chứng minh một call game đã xảy ra.

Ranh giới hiện có: PC quản lý emulator, deployment/model/UI/serialization;
Android chứa listener, auth gate, native message/update bridge và resource
task/game vocabulary. Logic scheduler/goal nằm sau MVMP chưa nối opcode.
Không đủ bằng chứng chốt toàn bot là memory bot, image matcher hay OCR,
và không suy engine từ kích thước payload.

## 10. Sơ đồ vòng đời

Nét đứt biểu thị liên hệ còn thiếu call/data-flow; không biểu thị hành vi runtime
đã quan sát.

```mermaid
sequenceDiagram
    participant PC as Layer 3 PC
    participant Boot as ghostengine / libghost
    participant Java as login.apk DEX
    participant H as libhotgirl native
    participant VM as AutoAI / MVMP resources
    participant Game as Game runtime chưa có ảnh
    PC->>Boot: State 1 / 3 triển khai và chuẩn bị (bằng chứng L3)
    Boot-->>H: Activation chain chưa khép kín
    Boot-->>Java: Java init caller chưa khép kín
    Java->>Java: Reflection GameSDK / Cocos fallback
    H->>H: Constructor 5277ca, listener loopback 8080
    PC->>H: CONN (PC gửi trước)
    H->>PC: AUTH challenge
    PC->>H: AUTH response (literal đã che)
    H->>PC: OKAY hoặc FAIL
    H->>VM: 527cac load logical AutoAI, callback registration
    PC->>H: LOGI / ACTI / UTIL
    H->>VM: HandleMessage(id,data), Update bridge
    VM-->>VM: Scheduler/goal transitions UNVERIFIED_OBFUSCATED
    VM-->>Game: GameAPI candidates, host VA chưa xác minh
    VM->>H: Callback trạng thái/log; producer từng RESP chưa nối
    H->>PC: STTS(status), AGOL(log), ACTI(id/status)
```

## 11. Export, cảnh báo và giới hạn

WinArch-MCP xác nhận 2.1.0. Direct `wa_ghidra_export_c` bị chặn bởi output
workspace của server (`dist/workspace`); scoped-section adapter là PE-only.
Không sửa src/config. Fallback dùng nguyên Headless adapter với AppConfig
chỉ trong process và output Layer4; selector ELF+0x10000, analysis 5 giây,
decompile 10 giây/hàm, selected .text. **Không tuyên bố entropy filter PE đã
được áp thành công cho ELF**.

Batch listener_handshake xuất 10/10 C, failed=0, index kết thúc
inventory_exhausted; **outer adapter timeout 180 giây** trong auto-analysis
sau export. Source-equivalence và business-recovery vẫn unknown/false.
Không chạy lại batch chỉ vì receipt timeout. Một seed 0x573f5e đã có C từ trước,
được ghi rõ duplicate; 10 file xuất không đồng nghĩa 10 function mới duy nhất.
""")
    sections.append(md_table(["ELF VA", "Ghidra VA", "C gốc", "Warnings/extraout"], [
        [r["elf_va"], r["Ghidra_va"], f'`{r["source"]}`', len(r["warning_lines"])]
        for r in manifest["functions"]]))
    sections.append("""
`0x5ac308` có 28 dòng warning/extraout, Ghidra merge body reader `0x5ac5f6`
vào listener và loại nhiều block là unreachable. ASM exact FDE là nguồn chính
cho framing/listener. `0x5a9bda/0x5aaaea/0x5aacd4` có extraout trên unwind
tail; không dùng unwind tail làm nghiệp vụ. `0x516078/0x574722` còn flattened
dù không in WARNING. “Không warning” không chứng minh toàn CFG đã giải.

Phần còn mở:

- Opcode/operand MVMP, scheduler order, check=false, handlers của toàn bộ 26 ID.
- Element schema bắt buộc/đơn vị thời gian, HP/Mana/tiền; map 108/301; bán/mua/lọc.
- 11 RESP producer cụ thể, STTS chi tiết ngoài status; absent-key so với false.
- Namespace emulator, mọi adapter port, activation chain và vai trò Entry 1 trong L3.
- API game VA/type/pattern và mọi computed call ngoài bằng chứng đã chọn.

Đã hoàn thành artifact kiểm kê/đối chiếu và ghi rõ unknown, **chưa hoàn tất
phục hồi semantic toàn Agent**. Ma trận 15 hợp đồng là cổng ngăn việc biến
constant-only thành VERIFIED_MATCH. Không có runtime evidence để lấp các mục này.

## 12. SHA-256 từng entry
""")
    sections.append(md_table(["Entry", "SHA-256 output"], [
        [r["entry_index"], f'`{r["sha256"]}`'] for r in inv["entries"]]))
    sections.append("""
V lưu từng hash trước/sau của MPK, 8 tệp Apps65, toàn bộ src và toàn bộ L3,
cùng artifact Layer4 cũ; V cũng giữ manifest C mới, ASM bytes/source checks và
phạm vi kiểm tra literal nhạy cảm. Khẳng định “không chạy target/ADB/network”
là nhật ký phương pháp/call của đợt này, không phải chứng nhận mọi tiến trình
khác trên máy hoặc lịch sử trước đợt này.
""")
    report = OUT / "LAYER4_ANDROID_AGENT_SPEC.md"
    if report.exists():
        raise ValueError("Report already exists; review before replacing")
    report.write_text("\n\n".join(sections) + "\n", encoding="utf-8")

    rows = [
        (1, "ACTI / scheduler", "004ef590 → 00436eb0; 004f4be0",
         "5295fa → 57d6a8; 527cac; AutoAI record ebeb05",
         "UNVERIFIED_OBFUSCATED", "Native wrapper id/data khớp; chưa giải input array id/check/config, ưu tiên hoặc predicate chuyển task."),
        (2, "20 + 2 ID và 4 lỗ", "00436eb0 serializer/table theo L3; 00430f43/0043be54 (2018); 0043a9f4 (2100)",
         "ActivityDefine resource: T giữ record/prototype/constant offset; số 2000–2024",
         "UNVERIFIED_OBFUSCATED", "25 numeric constants và enum-label candidate, chưa handler/activation; 2100 chưa thấy trong 23 chunk."),
        (3, "Train 2000", "00436eb0 task2000, 00439fff/0043a113 enrich; 004f2ac0 RESP",
         "TrainGoal record 116aa68 root.2, 698a/6996/6a29/6b76",
         "UNVERIFIED_OBFUSCATED", "TrainPos/nSitTime/nTimeLimit/radius có literal; unit, schema, JSON path còn thiếu."),
        (4, "Sư Môn 2002", "00436eb0 case2002; 004aade0/004aae10 resource PC",
         "NhiemVuSuMonGoal record 1113638 root.1/2/34",
         "UNVERIFIED_OBFUSCATED", "mList/bSMLK/bSMLT xác định constant; predicate và nội dung list chưa nối."),
        (5, "Cây 2003", "00436eb0 case2003; 004f2ac0 mapId108/301",
         "BuildTreeGoal record 104c653; GoalCommon 107f5ef",
         "UNVERIFIED_OBFUSCATED", "Vị trí/setter vocabulary; chưa element schema, index, time hoặc tên map."),
        (6, "2005 / 2006 / 2007", "00436eb0; 004aae40 hctn array10",
         "NhiemVuPhuGoal record 10e470a root.1/7 qList",
         "UNVERIFIED_OBFUSCATED", "Chưa chứng minh kiểu list/qList/lstMonster hoặc consumer hctn."),
        (7, "Giao dịch 2010 / 2011", "00436eb0 cases2010/2011; UTIL sender 004f0480",
         "TradeRevGoal 115b7c2 root.0; TradeSendGoal 1163acf",
         "UNVERIFIED_OBFUSCATED", "nSliver/nSliverCount spelling khớp; currency, szEmulator và stop predicate chưa giải."),
        (8, "Thu túi 2017", "00436eb0 writer nRadius; reader không thấy cùng key",
         "TreeCollectGoal 1173aa0 root.20 @1192b",
         "UNVERIFIED_OBFUSCATED", "Android có nRadius constant, chưa chứng minh đọc/đơn vị hoặc các cờ."),
        (9, "2023 / 2024 / 2015", "00436eb0 cases; Accounts array rỗng",
         "UpgradeSkillGoal 11a0feb; GiftCodeGoal 107c0a3; TrongHatGiongGoal trong K",
         "UNVERIFIED_OBFUSCATED", "lstSkill/lstCode/mapPos vocabulary; required element key/type chưa biết."),
        (10, "UTIL / LOGI / cấu hình", "004f0480, 004ef9f0; schema 00436eb0",
         "529be4 optimize; 591cca LOGI; TriggerUtil 11cc65d root.14",
         "UNVERIFIED_OBFUSCATED", "Parser native optimize và login được nối; toàn PluginTab/TPStoreTab/attribute/units chưa khép."),
        (11, "11 RESP producers", "004f2ac0", "5281ac bridge; AutoAI ebeb05 root.61; GoalCommon/BuildTreeGoal",
         "UNVERIFIED_OBFUSCATED", "11 literal đã định vị; chưa chứng minh producer, nesting, type, empty-array predicate."),
        (12, "Lifecycle / STTS", "006d22e4 key-existence; 004f0f40 receive",
         "529512/528476 STTS(status); TriggerLogin 11b4d85; SwitchAccGoal 11357df",
         "UNVERIFIED_OBFUSCATED", "Native STTS tag/status xác minh; full schema và absent vs false còn thiếu."),
        (13, "Port / thiết bị", "00b0fb86 RVA0070fb86 bytes c783c8200000901f0000; 0065a860",
         "5278c8 port1f90 → 5a9bda → 5ac308 loopback; listener phụ8071",
         "CONTRACT_MISMATCH", "Mismatch với diễn giải tài liệu L3 '8000'; bytes cả hai phía là8080 cho nhánh này. Không chứng minh lỗi kết nối hay namespace."),
        (14, "Wire framing", "0065ae20/0065afc0, 0065a860",
         "5ac5f6/5accd4; 5acc08; 5aaaea/5aacd4",
         "VERIFIED_MATCH", "Chỉ subclaim: header16 + payloadN, tag+0/length+12, pointer+16 không truyền. Fields+4/+8 khác vai trò theo chiều; mọi payload/schema/cadence không nằm trong verdict này."),
        (15, "Deployment / bootstrap", "00be75d0 state0–6; 00c7658e sync SEND",
         "ghost/libghost e_entry/exports; hotgirl JNI_OnLoad3e0507, activation6a10af; PreloadJava.init",
         "UNVERIFIED_OBFUSCATED", "Inventory/endpoint roles rõ; chuỗi caller xuyên module, Entry1, namespace và activation order chưa khép."),
    ]
    matrix = """# Ma trận hợp đồng Layer 3 ↔ Layer 4

Ngày 2026-12-02. Chính xác 15 dòng hợp đồng, không coi literal-only là handler.
PC VA có ImageBase 0x00400000 (RVA=VA−0x00400000); Android là ELF VA bias0,
Ghidra hotgirl cộng 0x10000. Resource offsets không phải native addresses.

Nguồn và hash: `layer4_evidence/final_static/`, K/T/P/A/C trong
`LAYER4_ANDROID_AGENT_SPEC.md`, L3 chỉ đọc ở `../AutoKHT-analysis/`.
L3 enum initializer được mô tả trong DEVICE_AND_TASKS_SPEC_L3; không đổi ID
UI thành task ID. Các địa chỉ resource trong bảng dùng hex dù bỏ tiền tố 0x.

"""
    matrix += md_table(["#", "Hợp đồng", "Anchor PC VA / resource", "Anchor Android ELF VA / resource",
                        "Trạng thái", "Mệnh đề được xét / giới hạn"], rows)
    matrix += """

## Cách hiểu verdict

- **#14 VERIFIED_MATCH** áp dụng duy nhất cấu trúc frame 16+N đã có bytes hai phía.
  Không xác nhận toàn nội dung task, mọi byte conversion, semantic sequence/context
  đối xứng hay heartbeat. Android response+4 chứa accepted socket value và +8=0
  ở builder đã đọc; PC request+4 là counter, +8 là context.
- **#13 CONTRACT_MISMATCH** là đính chính con số trong tài liệu L3, không phải
  mismatch binary: 0x1f90 = 8080 xuất hiện ở cả hai ảnh. Không sửa tệp L3.
- 13 dòng còn lại giữ **UNVERIFIED_OBFUSCATED** vì contract rộng hơn native bridge
  hoặc constant inventory hiện có. Không đánh nhãn PC_ONLY/ANDROID_ONLY chỉ vì
  một lần tìm không thấy; cần chứng minh absence/ownership đầy đủ hơn.
- Quan sát Android bổ sung: LANG receiver, FAIL producer, task label candidates
  của 2013/2019/2020/2021. Không coi chúng là hợp đồng mới thứ16 hoặc chứng minh
  PC không bao giờ dùng.

## Điều kiện còn thiếu để đóng các dòng chưa xác minh

1. Operand/call graph MVMP từ ACTI/UTIL/LOGI tới parser và scheduler/Goal cụ thể;
   record typed enum chưa đủ.
2. Data-flow xác nhận type/path/units và producer emission/empty-array/absent-key.
3. Call chain xuyên module, adapter port khác và namespace, cùng host game image
   được cấp trong phạm vi phân tích riêng. Không có yêu cầu chạy target từ báo cáo.

Việc xuất đủ bảng và ghi rõ unknown là hoàn tất tài liệu đối chiếu; không có
tuyên bố 15/15 hợp đồng đã được chứng minh semantic hoặc gameplay A–Z.
"""
    matrix_path = OUT / "L3_L4_CONTRACT_MATRIX.md"
    if matrix_path.exists():
        raise ValueError("Matrix already exists; review before replacing")
    matrix_path.write_text(matrix, encoding="utf-8")
    print(json.dumps({"reports": [str(report.relative_to(ROOT)), str(matrix_path.relative_to(ROOT))],
                      "contracts": len(rows), "verified_scope_limited": 1,
                      "document_mismatch": 1, "unverified": 13}))


if __name__ == "__main__":
    main()
