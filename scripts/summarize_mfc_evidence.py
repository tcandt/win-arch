"""Build a source-linked report from the selected static MFC export."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/360Auto-full-src"
CUSTOM = ("CVIEButton", "CVIEChildDlg", "CVIEDialog", "CVIELabel",
          "CVIETextBox", "CStyleButton", "CStyleDialog")


def load(path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf8")


def link(path, label=None):
    return f"[{label or path.name}](<{path.resolve().as_posix()}>)"


def main():
    result = load(OUT / "validation/mfc/export.json")
    assert result["ok"] and result["explicit_seed_count"] == 30
    source = Path(result["output_dir"])
    index = load(source / "index.json")
    receipt = load(source.parent / "analysis-options.json")
    assert receipt["completed"]
    assert index["emitted"] == index["attempted"] == 30 and index["failed"] == 0
    assert all(b["name"] in (".text", ".rdata", ".data")
               for b in receipt["blocks"] if b["allowed"])
    ui = load(OUT / "mfc_ui_map.json")
    rtti = load(OUT / "mfc_rtti_58.json")
    review = load(OUT / "mfc_rejected_seed_review.json")
    seeds = load(OUT / "mfc_business_seeds.json")
    integrity = load(OUT / "validation/mfc/source-integrity.json")
    assert integrity["unchanged"]
    target = OUT / "360Auto_iat_rebuilt.dll"
    assert hashlib.sha256(target.read_bytes()).hexdigest() == ui["sha256"]
    pe = pefile.PE(str(target))
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    methods = []
    for row in index["functions"]:
        file = source / row["file"]
        body = file.read_text(encoding="utf8")
        address = int(row["address"], 16)
        warnings = re.findall(r"/\* WARNING:.*?\*/", body, re.S)
        hazards = dict(
            bad_instruction="halt_baddata" in body,
            overlapping_instructions=any("overlap" in w.lower() for w in warnings),
            stack_warning=any("stack" in w.lower() for w in warnings),
            software_interrupt="swi(" in body,
            port_io=bool(re.search(r"\b(?:in|out)\(", body)),
        )
        methods.append(dict(
            address=hex(address), name=row["name"], class_name=row["seed"]["class_name"],
            file=str(file), sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
            status=row["status"], evidence=row["seed"]["evidence"],
            warnings=warnings, quality_flags=hazards,
            first_instructions=[dict(address=hex(i.address), bytes=i.bytes.hex(),
                                     mnemonic=i.mnemonic, operands=i.op_str)
                                for i in md.disasm(
                                    pe.get_data(address-pe.OPTIONAL_HEADER.ImageBase, 48), address)],
            complete_semantics_established=False))
    assert {m["address"] for m in methods} == {s["address"] for s in seeds["seeds"]}
    counts = Counter(k for m in methods for k, v in m["quality_flags"].items() if v)
    class_counts = Counter(m["class_name"] for m in methods)
    save(OUT / "mfc_method_source_map.json", dict(
        target_sha256=ui["sha256"], selected_count=30, emitted_count=30,
        quality_flag_counts=dict(counts), methods=methods,
        limitations=["Flags describe observed decompiler output, not verified runtime behavior.",
                     "A C file without these flags can still have wrong types, arguments or boundaries."]))
    classes = {c["name"]: c for c in ui["runtime"]["classes"] if c["name"] in CUSTOM}
    lines = [
        "# Báo cáo MFC/UI của 360Auto",
        "",
        "Ngày phân tích: 2026-12-01. Phạm vi: đọc PE, RTTI, CRuntimeClass, tài nguyên và "
        "decompile tĩnh đúng DLL đã chọn; không chạy target. Chỉ tạo script phân tích và "
        "đầu ra trong dự án; không sửa `src/`, không chạy `build_exe.bat`.",
        "",
        f"Target: {link(target)}. ImageBase `0x73630000`.",
        f"SHA-256: `{ui['sha256']}`.",
        "",
        "## Kết quả chính",
        "",
        "- `.rsrc` của PE này không khai báo dialog/menu/string table. Danh sách màn hình, "
        "tiêu đề dialog, Control ID/nhãn nút và menu đọc được từ ba loại tài nguyên này đều rỗng.",
        "- Phát hiện 7 tên class UI ngoài danh sách RTTI C++; base chain tĩnh nối được về "
        "`CObject`. Có 47 entry message-map riêng của 7 class này.",
        "- Xuất 30/30 method thành C, không có selector thất bại. Chỉ một phần logic UI "
        "đọc được đáng tin; nhiều hàm còn instruction hỏng, trap hoặc callee chưa giải được.",
        "- Chưa xác lập màn hình/tính năng sản phẩm, tài khoản, cấu hình hay endpoint mạng "
        "từ tập bằng chứng này. Các class CVIE/Style có thể thuộc thư viện UI dùng chung.",
        "",
        "## 1. Kết nối MCP",
        "",
        "Tool gắn sẵn trong phiên Codex báo WinArch-MCP 2.0.0 nhưng schema "
        "`wa_ghidra_export_c` còn cũ, thiếu ba tham số yêu cầu. Phiên stdio mới khởi chạy "
        "từ **executable hiện có** xác nhận 14 tools và đủ `allowed_sections`, "
        "`skip_high_entropy_sections`, `seed_addresses`; lượt export dùng phiên này.",
        f"Bằng chứng: {link(OUT/'validation/mfc/catalog.json')}. "
        "14 là số MCP tools đăng ký, không phải khẳng định mọi backend tùy chọn đều cài đủ.",
        "",
        "## 2. Toàn bộ 58 RTTI type và 59 seed bị loại",
        "",
        f"Danh sách đầy đủ 58 type, tên demangle, từng vftable VA, số slot `.text` và "
        f"base descriptors CHD: {link(OUT/'MFC_RTTI_58.md')}; "
        f"dữ liệu có đầy đủ địa chỉ từng method: {link(OUT/'mfc_rtti_58.json')}.",
        "",
        "Tên type và cây base chủ yếu gợi các nhóm MFC control, docking/ribbon, helper và COM. "
        "`COutlookOptionsDlg` tại vftable `0x73ecd114` có 99 slot và base "
        "`CDialog → CWnd → CCmdTarget → CObject`; tên này chưa chứng minh là dialog nghiệp vụ "
        "do 360Auto tự viết. Trong 58 type không có base `CDialogEx`, `CWinApp` hoặc `CWinThread` "
        "được ghi nhận. `CCellObj` có 3 slot, chưa có bằng chứng xử lý tính năng sản phẩm.",
        "",
        "| Nhóm 59 ứng viên | Số hàm | Kết luận sau rà soát |",
        "| --- | ---: | --- |",
        "| Đường dẫn source ATLMFC/MFC | 8 | Framework; không lấy làm tính năng sản phẩm |",
        "| Wrapper DLL hệ thống/MFC | 35 | Tên DLL/API nạp thư viện chưa chỉ ra nghiệp vụ |",
        "| Kết thúc tiến trình CRT | 2 | Không phục hồi làm seed nghiệp vụ |",
        "| Nhãn UI tổng quát | 5 | Giữ làm ngữ cảnh UI, chưa gắn với class riêng |",
        "| SSL/crypto hoặc chuỗi không đặc thù | 9 | Chưa có endpoint/account/config riêng |",
        "",
        "Năm nhãn UI là `tooltips_class32`, `Execute`, `Caption Bar`, `Other Tasks Pane`, "
        "`Button`. `Execute` đơn lẻ chưa chứng minh tính năng chạy script. "
        "Đường dẫn `C:\\Program Files (x86)\\Common Files\\SSL` thuộc ngữ cảnh SSL; "
        "các chuỗi `extension` ở đây có ngữ cảnh X.509, chưa phải nạp 360AutoExt.dll. "
        "Không phục hồi ứng viên nào trong 59 thành seed tính năng sản phẩm.",
        f"Toàn bộ địa chỉ/chuỗi/lý do cho từng ứng viên: {link(OUT/'mfc_rejected_seed_review.json')}.",
        "",
        "## 3. Tài nguyên và CRuntimeClass",
        "",
        "| Loại tài nguyên | Số leaf | ID |",
        "| --- | ---: | --- |",
        "| RT_DIALOG / RT_MENU / RT_STRING | 0 / 0 / 0 | Không có |",
        "| RT_ICON | 9 | 1–9 |",
        "| RT_GROUP_ICON | 4 | 128, 146, 147, 151 |",
        "| RT_VERSION | 1 | 1 |",
        "| RT_MANIFEST | 1 | 2 |",
        "",
        "Tổng 15 leaf, language 1033; parser không báo lỗi tài nguyên. Đây là kết quả của "
        "resource tree được khai báo trong **PE này**, chưa phải kết luận UI runtime không tồn tại. "
        "Không suy tên màn hình từ icon ID.",
        "",
        "Quét `.rdata`/`.data` tìm được 255 cấu trúc CRuntimeClass có chuỗi base tĩnh hợp lệ "
        "tới CObject; 48 candidate hình dạng tương tự không qua kiểm chứng chuỗi base, "
        "không tính là class. Có 31 tên trong 255 không có trong RTTI C++; 24 tên còn lại "
        "mang dạng MFC như CFormView/CWinAppEx/CDocument, 7 tên dưới đây là ưu tiên UI tùy biến.",
        "",
        "| Class | CRuntimeClass VA | Size | Base trực tiếp | vftable ứng viên | Slot | Entry message map | C xuất |",
        "| --- | --- | ---: | --- | --- | ---: | ---: | ---: |",
    ]
    for name in CUSTOM:
        c = classes[name]
        v, m = c["vftable_candidate"], c["message_map_candidate"]
        lines.append(f"| {name} | `{c['va']}` | {c['object_size']} | "
                     f"{c['base_chain'][1]['name']} | `{v['va']}` | {len(v['methods'])} | "
                     f"{len(m['entries'])} | {class_counts[name]} |")
    lines += [
        "",
        "Vftable được gắn bằng vị trí lân cận CRuntimeClass và độ giống slot với bảng lớp cha; "
        "đây là association tĩnh có hỗ trợ, chưa phải symbol/type gốc được phục hồi. "
        "Message map được lấy từ **getter slot 10 trả về đúng địa chỉ map**, "
        "rồi kiểm tra mảng entry 24 byte và zero terminator. Không dùng map đứng sau "
        "vftable vì có thể thuộc class kế tiếp. Tất cả ID/last-ID trong 47 entry này đều 0; "
        "chưa thiết lập binding tới Control ID nghiệp vụ.",
        "",
        "Các map chứa mouse move/hover/leave; focus, set-text, timer của textbox; "
        "size/control-color của child dialog; non-client hit-test, caption, paint của dialog. "
        "`CStyleButton` có own message map rỗng và kế thừa CVIEButton.",
        f"Dữ liệu đầy đủ: {link(OUT/'mfc_ui_map.json')}. Script: {link(ROOT/'scripts/inspect_mfc_ui.py')}.",
        "",
        "## 4. Logic thực tế đọc được từ C",
        "",
        "| Phân hệ | Method VA tiêu biểu | Phần quan sát được và giới hạn |",
        "| --- | --- | --- |",
        "| CVIEChildDlg: layout | `0x7365b4d0` (WM_SIZE) | Duyệt hai dãy record stride 0x18/0x20; "
        "cập nhật rect theo delta kích thước và bit anchor 1/2/4/8; gọi helper bố trí "
        "0x73d19158; lưu kích thước tại +0xcc/+0xd0. Đây là logic co giãn control rõ nhất. |",
        "| CVIEChildDlg: màu | `0x7365b470` (WM_CTLCOLOR) | Chọn loại control bằng mask 0x58, "
        "dùng field màu +0xc4 và cache handle +0xc8; tên API/callee chưa giải hết. |",
        "| CVIEButton: hover | `0x73658280`, `0x736582e0`, `0x73658310` | "
        "Khởi tạo record 16 byte khi chưa theo dõi; hover đặt +0x80=1; leave xóa +0x80/+0x84. "
        "Phần sau lời gọi ở leave có port-I/O/trap đáng ngờ, không dùng để mô tả hành vi runtime. |",
        "| CVIEDialog: khung cửa sổ | `0x7365f790`, `0x7365fa10`, `0x7365fff0` | "
        "So tọa độ chuột với biên/caption, ghi trạng thái +0x184/+0x188, dùng hằng cursor "
        "0x7f82–0x7f85; click duyệt record stride 0x1c và rect 0x18×0x18. "
        "WM_SETTEXT có nhánh dựa trên cờ +0x166 trước khi chuyển tiếp. Callee bảo vệ chưa rõ. |",
        "| Dialog: xử lý message | `0x736607a0`, `0x736c5a30` (slot 67) | "
        "Nhận diện message 0x200/0x100; kiểm tra phím 0x1b/0x0d; "
        "chuyển message 0x407 tới đối tượng phụ nếu tồn tại. Suy luận vai trò pre-translation "
        "từ nhánh MSG; không tự đổi tên thành symbol MFC gốc. |",
        "| CVIELabel: text/click | `0x73662370`, `0x736621c0` | "
        "SETTEXT kiểm tra text mới, xử lý chuỗi rỗng và reference count. Click đọc field chuỗi "
        "+0x90 và gọi các helper so khớp; callee và hậu đoạn bị nhiễu, chưa chứng minh mở URL "
        "hoặc ShellExecute. Hàm vẽ slot 90 có switch/record layout nhưng stack và CFG lỗi. |",
        "| CVIETextBox: focus/timer | `0x73666980`, `0x736669c0`, `0x73666de0` | "
        "Focus so các field +0x88/+0x8c và +0x98/+0x9c. Timer chỉ xử lý riêng ID 100, "
        "so một giá trị helper với giới hạn +0xc0/+0xc4, đổi/khôi phục field +0x8c, "
        "phát message 0xb1/0xb7. Vai trò kiểm tra khoảng giá trị là suy luận; "
        "chưa rõ dữ liệu đầu vào và toàn bộ đường chạy. |",
        "| CVIETextBox: text | `0x73666ee0` | So text hiện tại với text mới, trả 1 nếu bằng, "
        "còn lại chuyển cho helper chung; quản lý reference count chuỗi. |",
        "| CStyleDialog/CStyleButton | `0x736c5510`, `0x736c5b80`, `0x736c5260`, `0x736c47f0` | "
        "Slot 94 gọi helper lớp cha rồi helper có hằng 0x27; slot 24 dọn đối tượng +0xdc, "
        "gọi virtual cleanup/delete và xóa con trỏ. Paint/Draw có code bị cắt; "
        "chỉ thấy nhánh trạng thái và field màu, chưa có pipeline render đầy đủ. |",
        "",
        "Không đổi tên slot 20/94 thành DoDataExchange/OnInitDialog khi chưa có symbol "
        "hoặc đối chiếu signature đủ mạnh. Method `CVIEChildDlg::slot20` tại 0x7365b780 "
        "chỉ return, được giữ trong 30 seed để thể hiện đúng kết quả lựa chọn.",
        "",
        "### Chất lượng và phạm vi export",
        "",
        "Đã gọi `wa_ghidra_export_c` bằng stdio với allowed_sections "
        "`[.text, .rdata, .data]`, `skip_high_entropy_sections=true`, 30 seed cụ thể, "
        "`max_functions=30`, `timeout_seconds=5`, `analysis_timeout_seconds=3`.",
        "PreScript hoàn tất scope và tạo hàm ở 30/30 seed. Auto-analysis kết thúc theo "
        "ngân sách ngắn (`auto_analysis_completed=false`); exporter vẫn xuất đủ 30 hàm. "
        "Không chờ phân tích toàn bộ `.text` 180 giây.",
        "",
        "Các block ngoài scope được chuyển thành uninitialized trong Program tạm của Ghidra; "
        "không thay byte file trên đĩa. Trong đó có các vùng bảo vệ, `.rsrc`, `.reloc`, "
        "và `.wa_iat`; vì vậy nhiều callee/kiểu/API trong C vẫn chưa giải. "
        "Các lời gọi `FUN_74...`, indirect global hoặc đoạn `swi`/`in` không được tự "
        "gán tên Win32 API hay coi là hành vi sản phẩm.",
        "",
        f"Chỉ số chất lượng (các nhóm có thể chồng nhau): `{dict(counts)}`. "
        "Không có cờ lỗi cũng chưa chứng minh ngữ nghĩa đầy đủ. "
        "30 file được xuất thành công khác với 30 hàm được phục hồi hoàn chỉnh.",
        f"Manifest: {link(source/'index.json')}; biên nhận scope: "
        f"{link(source.parent/'analysis-options.json')}; "
        f"bản đồ method → C, SHA và warning: {link(OUT/'mfc_method_source_map.json')}.",
        "",
        "## 5. Kiểm chứng và giới hạn còn lại",
        "",
        "Fixture tự tạo cho dialog chuẩn/mở rộng, menu chuẩn/mở rộng, resource bị cắt và "
        "CRuntimeClass base chain trực tiếp/accessor đều đạt. 48 candidate không hợp lệ "
        "vẫn được giữ riêng để kiểm tra, không trộn vào kết luận.",
        "",
        "Lượt Ghidra đầu bị AccessDenied khi Java đọc JAR và không áp dụng được PreScript; "
        "lượt chạy lại bằng cùng frozen executable với quyền đọc cần thiết thành công. "
        "Không có mã nguồn WinArch-MCP hoặc build script nào được sửa để xử lý lỗi này.",
        f"Hash trước/sau của toàn bộ Python/Java trong src, build script, executable và "
        f"các PE đầu vào giữ nguyên: {link(OUT/'validation/mfc/source-integrity.json')}.",
        "",
        "Phần chưa giải: tên/chức năng màn hình sản phẩm, control label và command nghiệp vụ, "
        "ownership các lớp CVIE/Style, callee ở vùng loại khỏi scope, "
        "và ngữ nghĩa sau các instruction/CFG lỗi. Báo cáo không xác lập source equivalence, "
        "unpack hoàn chỉnh hoặc UI runtime chỉ từ việc xuất được C.",
    ]
    (OUT / "MFC_BUSINESS_REPORT.md").write_text("\n".join(lines)+"\n", encoding="utf8")
    pe.close()
    print(json.dumps(dict(exported=len(methods), quality_flags=dict(counts),
                          report=str(OUT / "MFC_BUSINESS_REPORT.md")), ensure_ascii=False))


if __name__ == "__main__":
    main()
