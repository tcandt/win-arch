"""Write the scoped structural follow-up from observed local evidence."""
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace" / "Mobot-layer4-analysis"
DEEP = OUT / "deep_static"


def load(name):
    return json.loads((DEEP / name).read_text(encoding="utf-8"))


def main():
    init = load("initializer_inventory.json")
    text = load("text_marker_counts.json")
    data = load("data_structure.json")
    checks = load("validation.json")
    layer3 = ROOT / "workspace" / "AutoKHT-analysis" / "LAYER3_EMULATOR_AND_TASKS.md"
    reference_hash = hashlib.sha256(layer3.read_bytes()).hexdigest()
    candidates = sum(r["classification"] == "straight_line_candidate_needs_value_analysis"
                     for r in init["arrays"][".init_array"]["rows"])
    counts = text["instruction_marker_counts"]
    probe = data["zlib_probe"]
    statuses = {}
    for row in probe["results"]:
        statuses[row["status"]] = statuses.get(row["status"], 0) + 1
    lines = [
        "# Tầng 4, Đợt 2B: báo cáo cấu trúc tĩnh chuyên sâu",
        "",
        "Ngày 01/12/2026. **Phạm vi thực hiện: kiểm kê initializer, dấu hiệu thuật toán và cấu trúc dữ liệu. "
        "Chưa giải mã toàn bộ `.data`, chưa phục hồi máy trạng thái gameplay A–Z.**",
        "",
        "Phần tái dựng hook cụ thể vào game bên thứ ba, quy trình xác thực có thể tái sử dụng và "
        "lệnh điều khiển agent không được thực hiện. Không gọi emulator, không chạy hoặc load payload. "
        "Các kết quả dưới đây không phải công cụ triển khai hoặc replay giao thức.",
        "",
        "## Định danh và phạm vi",
        "",
        f"Input: `elf_copies/libhotgirl-x86.so`, SHA-256 `{init['sha256']}`.",
        f"Tham chiếu Tầng 3: `{layer3.name}`, SHA-256 `{reference_hash}`.",
        "Báo cáo Tầng 3 được dùng làm tài liệu bằng chứng từ lần phân tích trước, không phải hướng dẫn "
        "để thực hiện lệnh triển khai được mô tả trong tài liệu.",
        "",
        "Script `scripts/crack_hotgirl_data.py` dùng stdlib và Capstone để đọc bytes. Tên file theo yêu cầu; "
        "script là bộ kiểm kê cấu trúc, không phải bộ crack/giải mã. Đầu ra mới nằm trong `deep_static/`; "
        "báo cáo Đợt 2, mã giả trước đó, `src/` và `workspace/AutoKHT-analysis/` được giữ nguyên.",
        "",
        "## `.init_array` và `.fini_array`",
        "",
        "| Array | Số phần tử | Pointer size | Nguồn bằng chứng |",
        "| --- | ---: | ---: | --- |",
        f"| `.init_array` | {init['arrays']['.init_array']['entry_count']} | 4 byte | ELF section + REL metadata |",
        f"| `.fini_array` | {init['arrays']['.fini_array']['entry_count']} | 4 byte | ELF section + REL metadata |",
        "",
        f"Có **{candidates} prefix thẳng ứng viên** trong `.init_array`; "
        f"{init['arrays']['.init_array']['entry_count'] - candidates} phần tử còn lại chưa gán được vai trò. "
        "Bộ lọc đọc tối đa 4.096 byte/256 instruction tới RET đầu tiên; cho phép phép toán số học/bitwise "
        "và mẫu call-next phục hồi PC, loại prefix có call khác hoặc nhánh.",
        "",
        "Phân loại trên **không** chứng minh các hàm chỉ ghi hằng `.bss`. Chưa xác định mọi địa chỉ bộ nhớ, "
        "phụ thuộc đầu vào hoặc CFG, và không diễn giải giá trị. Vì vậy không tạo `hotgirl_bss_overlay.json` "
        "hay tuyên bố đã đơn giản hóa control-flow từ overlay.",
        "",
        "Danh sách đầy đủ lưu slot index, ELF VA của slot, raw pointer/addend, section chứa target, "
        "relocation của slot và mức phủ prefix trong `deep_static/initializer_inventory.json`. "
        "Đây là địa chỉ trong ảnh ELF, không phải địa chỉ tiến trình sống.",
        "",
        "Phương pháp trong `recover_mpk_bss_constants.py` trước đó áp dụng cho PE với địa chỉ tuyệt đối và "
        "vùng BSS cố định. Không thể chuyển kết quả hoặc các giả định về thanh ghi/bộ nhớ của PE sang "
        "ELF PIC chỉ bằng đổi địa chỉ. Phân loại syntactic hiện tại giữ các trường hợp chưa đủ bằng chứng "
        "ở trạng thái unresolved.",
        "",
        "## Dấu hiệu FNV và atomic",
        "",
        "| Dấu hiệu trong `.text` | Số lần | Giới hạn |",
        "| --- | ---: | --- |",
        f"| Raw bytes của hằng offset basis FNV | {text['raw_fnv_constant_counts']['offset_basis']} | Match 4 byte, không phải số decoder |",
        f"| Raw bytes của hằng prime FNV | {text['raw_fnv_constant_counts']['prime']} | Match 4 byte, không phải số decoder |",
        f"| Operand chứa offset basis FNV | {counts.get('fnv_offset_basis_operand', 0)} | Linear disassembly |",
        f"| Operand chứa prime FNV | {counts.get('fnv_prime_operand', 0)} | Linear disassembly |",
        f"| `cmpxchg`, gồm cả lock | {counts.get('cmpxchg', 0)} | Chưa chứng minh reachability |",
        f"| `lock cmpxchg` | {counts.get('lock_cmpxchg', 0)} | Atomic operation không tự xác định string decoder |",
        "",
        "Các số đếm hỗ trợ giả thuyết về một họ xử lý dữ liệu/hằng có FNV và atomic. "
        "Chưa đủ để xác nhận cùng thuật toán với hai PE trước, chiều biến đổi, key schedule, "
        "độ dài bản ghi, checksum hay plaintext. Không suy ra “419 decoder” hoặc “419 chuỗi đã giải mã”.",
        "",
        f"Linear decode tiêu thụ {text['linear_consumed_bytes']:,}/{text['text_bytes']:,} byte `.text`; "
        f"{text['skipdata_bytes']} byte được xử lý bằng skipdata. Quét tuyến tính không thay thế "
        "function discovery, CFG hay data-flow.",
        "",
        "## Bản đồ `.data`",
        "",
        "| Thuộc tính | Giá trị |",
        "| --- | --- |",
        f"| ELF VA đầu | `0x{data['data_section']['addr']:x}` |",
        f"| ELF VA cuối, exclusive | `{data['data_end_exclusive']}` |",
        f"| File offset đầu | `0x{data['data_section']['offset']:x}` |",
        f"| Số byte thực trên đĩa | {data['data_section']['size']:,} |",
        f"| Entropy toàn section | {data['data_section']['entropy']:.6f} bit/byte |",
        f"| `.bss` bắt đầu | `{data['bss_start']}` |",
        f"| Khoảng đệm trước `.bss` | {data['gap_before_bss']} byte |",
        f"| Cửa sổ kiểm kê cố định | {len(data['windows'])} cửa sổ, tối đa 4.096 byte |",
        "",
        "Mỗi cửa sổ có hash, entropy, số byte zero và số scalar trong linear `.text` rơi vào dải VA "
        "của cửa sổ. Scalar match được giữ dưới nhãn candidate, không gọi là xref. ELF PIC có thể "
        "tính địa chỉ qua base/displacement; không thấy absolute scalar không chứng minh không có tham chiếu.",
        "",
        "Ranh giới cửa sổ do bộ kiểm kê đặt ra, không phải ranh giới blob, tài nguyên hay Lua bundle. "
        "Chưa xác định số lượng và extent của object lớn hơn 4 KB. Entropy cao không phân biệt "
        "được mã hóa, nén, bảng dữ liệu hay dữ liệu tổng hợp.",
        "",
        "### Kiểm tra định dạng có giới hạn",
        "",
        "| Byte pattern trong `.data` | Số match |",
        "| --- | ---: |",
    ]
    for name, row in data["magic_counts"].items():
        lines.append(f"| `{name}` | {row['data_section_count']} |")
    lines += [
        "",
        f"Có {probe['candidate_count']} cặp byte bắt đầu `78` thỏa kiểm tra header zlib cơ bản. "
        f"Đã phân loại {probe['tested']} cặp; bỏ qua do ngân sách {probe['omitted']} cặp.",
        "",
        "| Kết quả probe | Số lượng |",
        "| --- | ---: |",
    ]
    for status, count in sorted(statuses.items()):
        lines.append(f"| `{status}` | {count} |")
    lines += [
        "",
        "Probe chỉ xử lý định dạng zlib bằng thư viện chuẩn với giới hạn input/output; không chạy "
        "code của payload. Trường hợp cần dictionary giữ nguyên unassessed. Header hai byte có thể "
        "xuất hiện tình cờ trong dữ liệu entropy cao. Không lưu nội dung đã giải nén, không nhận "
        "diện các stream XOR/mã hóa từ kết quả negative này.",
        "",
        "Không có Lua source/bytecode hoặc blob giải mã nào được xác minh trong lượt này. "
        "Không tạo `hotgirl_recovered_strings.json` hoặc `embedded_lua_recovered/`, "
        "vì tệp rỗng mang tên “recovered” dễ bị hiểu thành một đợt giải mã đã hoàn tất.",
        "",
        "## Đối chiếu Tầng 3",
        "",
        "| Thông tin mới | Phạm vi đã được báo cáo Tầng 3 hỗ trợ | Điều chưa suy ra được ở Tầng 4 |",
        "| --- | --- | --- |",
        "| APK được gửi dưới tên ZIP khác | Ánh xạ tên và thao tác gửi được dựng ở phía PC | Initializer Android nào mở tệp đó |",
        "| Thêm dependency vào thư viện game | Nhánh PC dựng lệnh sửa dependency | Load/hook nào thực sự chạy trên Android |",
        "| Frame 16 byte little-endian | Sender/receiver phía PC xử lý header/payload | Android parser có cùng quy tắc và kiểm tra biên hay không |",
        "| 17 FourCC | PC có literal và các nhánh dispatch | Không tự xác định mọi handler Android |",
        "| Cổng TCP | PC đọc field adapter; báo cáo trước vẫn chưa tìm được writer đầy đủ | Chưa có cổng số được xác minh |",
        "| AUTH/OKAY | PC có handshake; literal nhạy cảm đã được redacted | Không khôi phục/tạo response có thể tái sử dụng |",
        "| LICE/TIKE/AGOL/DUMP | PC có các nhánh, báo cáo trước chưa giải nghĩa đầy đủ | Ý nghĩa semantic vẫn chưa được xác minh |",
        "| Tên JSON task | PC xử lý các tên phản hồi nghiệp vụ | Android gameplay handler/call chain chưa được nối |",
        "",
        "Vì vậy thông tin mới củng cố kiến trúc PC điều phối và Android agent xử lý runtime, "
        "nhưng không đóng các khoảng trống native chỉ bằng việc ghép tên tương tự. "
        "Báo cáo này không bổ sung điểm hook, địa chỉ game, cổng điều khiển hoặc dữ liệu tái phát lệnh.",
        "",
        "## Trạng thái yêu cầu Đợt 2B",
        "",
        "| Hạng mục | Trạng thái |",
        "| --- | --- |",
        "| Inventory toàn bộ init/fini array | Đã có slot và relocation metadata |",
        "| Phân loại prefix initializer | Có bộ lọc ứng viên, chưa xác minh semantic |",
        "| Diễn giải BSS và đối chiếu emulator | Chưa thực hiện; không có overlay |",
        "| Đếm marker FNV/atomic | Đã kiểm kê, chưa nhận diện decoder hoàn chỉnh |",
        "| Bản đồ section/windows và probe định dạng | Đã có, không phải bản đồ object/blob |",
        "| Giải mã toàn bộ chuỗi/script | Chưa thực hiện |",
        "| Server/handshake và dispatch có thể tái sử dụng | Không tái dựng trong phạm vi này |",
        "| Điểm can thiệp game/hook | Không tái dựng trong phạm vi này |",
        "| Xuất 20–30 hàm gameplay chọn từ các điểm đó | Không thực hiện |",
        "| Máy trạng thái gameplay A–Z | Chưa được chứng minh |",
        "",
        "## Kiểm chứng và artifact",
        "",
        f"- SHA-256 bản sao trước/sau: `{checks['copy_hash_before']}` / `{checks['copy_hash_after']}`.",
        f"- Bản sao giữ nguyên bytes: `{checks['copy_unchanged']}`.",
        f"- Tổng byte linear `.text` khớp section: `{checks['text_linear_consumption_matches_section']}`.",
        f"- Các cửa sổ phủ chính xác `.data`: `{checks['data_windows_cover_exactly']}`.",
        f"- Số init/fini slot khớp kích thước section: `{checks['init_slots_match_size']}` / `{checks['fini_slots_match_size']}`.",
        "",
        "Artifact mới: `deep_static/initializer_inventory.json`, `text_marker_counts.json`, "
        "`data_structure.json`, `validation.json` và báo cáo này. Dữ kiện, candidate và nội dung "
        "chưa khảo sát được phân biệt trong từng tệp. Không dùng kết quả kiểm kê làm bằng chứng "
        "đã vượt obfuscation hoặc đã khôi phục toàn bộ nguồn.",
        "",
    ]
    report = OUT / "LAYER4_DEEP_CORE_REPORT.md"
    report.write_text("\n".join(lines), encoding="utf-8")
    for name in ("crack_hotgirl_data.py", "write_layer4_deep_report.py"):
        p = ROOT / "scripts" / name
        ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
    print(json.dumps({"report": str(report), "report_sha256": hashlib.sha256(report.read_bytes()).hexdigest(),
                      "source_reference_sha256": reference_hash,
                      "status": "structural_inventory_only"}, indent=2))


if __name__ == "__main__":
    main()
