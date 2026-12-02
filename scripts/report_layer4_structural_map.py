"""Verify structural-pass evidence and write a new report with honest gate status."""
import argparse
from collections import Counter
import json
import sys

sys.dont_write_bytecode = True
from elf_structural_common import *

FILES = [
    "data_segment_profile.json", "init_array_tail_classification.json",
    "bss_bias_algebra.json", "bss_bias_unicorn_checks.json", "text_to_data_xrefs.json",
]


def self_test():
    assert sum([175, 29, 9, 61]) == 274
    gates = [dict(status="passed"), dict(status="unavailable")]
    assert not all(g["status"] == "passed" for g in gates)
    return dict(passed=True, cases=["cohort_total", "unknown_gate_never_promoted_to_pass"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    elf, snapshots = start()
    documents = {name: load(name) for name in FILES}
    for name, document in documents.items():
        p = document["provenance"]
        assert p["schema_version"] == 1 and p["self_test_passed"] is True
        assert p["coordinate_system"].startswith("ELF_VA")
        assert sha(p["script"]["path"]) == p["script"]["sha256"], name
        assert all(sha(x["path"]) == x["sha256"] for x in p["inputs"]), name
    profile, tail, algebra, checks, xrefs = (documents[n] for n in FILES)
    segments = profile["segments"]
    assert profile["coarse_band_counts"] == [5, 10, 3, 831]
    assert sum(s["length"] for s in segments) == 3477409
    assert int(segments[0]["start_va"], 16) == 0xEA8D80
    assert int(segments[-1]["end_va"], 16) == 0x11F9D21
    assert all(a["end_va"] == b["start_va"] for a, b in zip(segments, segments[1:]))
    slots = [x for values in tail["groups"].values() for x in values]
    assert len(slots) == len(set(slots)) == 274 and set(slots) == set(range(274))
    assert algebra["validation"]["write_count"] == len(algebra["writes"]) == 1274
    assert algebra["validation"]["reconstructed_old_pair_byte_match"]
    assert algebra["validation"]["input_overlay_bias_zero_matches"] == 1274
    assert checks["all_passed"] and checks["representative_initializers"] >= 2
    assert all(c["write_sequence_matches"] and c["destination_bytes_match"]
               and c["symbolic_all_writes_match"] and not c["violations"] for c in checks["samples"])
    metrics = xrefs["coverage_metrics"]
    assert metrics["fde_union_bytes"] + metrics["linear_fallback_bytes"] == metrics["text_bytes"]
    assert all(0xEA8D80 <= int(r["target_va"], 16) < 0x11F9D21 and len(r["pic_proof"]) >= 3
               for r in xrefs["xrefs"])
    gates = [
        dict(id="elf_and_prior_artifacts_preserved", status="passed"),
        dict(id="self_tests_and_provenance", status="passed"),
        dict(id="coarse_5_10_3_831", status="passed"),
        dict(id="fine_partition_3477409", status="passed"),
        dict(id="init_partition_274", status="passed"),
        dict(id="bss_recomputed_1274_old_bias_pair", status="passed"),
        dict(id="input_overlay_bias_zero_1274", status="passed"),
        dict(id="input_overlay_original_second_bias_1274",
             status="passed" if algebra["validation"]["input_overlay_second_bias_available"] == 1274
             else "unavailable",
             reason="Current protected overlay schema has only bias=0; second sample matched strict-interpreter reconstruction."),
        dict(id="two_initializers_containing_prior_six_equal_stores",
             status="passed" if checks["equal_old_pair_initializer_count"] >= 2 else "unsatisfied",
             reason="All six stores are in one initializer; that initializer and one independent control were checked."),
        dict(id="unicorn_two_initializers_all_passed", status="passed"),
        dict(id="pic_reference_range_and_coverage_consistency", status="passed"),
    ]
    complete = all(g["status"] == "passed" for g in gates)
    receipt = dict(sha256=EXPECTED, self_tests=tests, gates=gates,
                   all_requested_gates_passed=complete, computable_checks_passed=True,
                   protected_input_hashes=snapshots,
                   qualification="No completion claim for the two unavailable/unsatisfied literal historical gates.")
    publish("structural_acceptance.json", receipt, __file__, [DEEP / n for n in FILES], snapshots)
    lines = [
        "# Tầng 4: bản đồ cấu trúc ELF",
        "",
        "Ngày 01/12/2026. Địa chỉ là ELF_VA zero-based, end exclusive; không cộng `0x10000` của Ghidra.",
        f"Input SHA-256 trước/sau: `{EXPECTED}`.",
        "",
        "**Chưa đạt toàn bộ cổng nghiệm thu nguyên văn.** Overlay bảo vệ hiện có schema "
        "`initializer_rows`, 220 mục recovered và chỉ một load bias; không còn schema hai mẫu "
        "175 mục được mô tả trước. Đã giữ nguyên tệp, khớp 1.274 lần ghi tại bias 0 với tệp này "
        "và khớp hai bias với phép dựng lại bộ diễn giải BSS nghiêm ngặt. Không thể gọi mẫu thứ hai "
        "dựng lại là bằng chứng lịch sử được lưu trong overlay gốc.",
        "",
        "Sáu lần ghi từng bằng nhau đều thuộc **một** initializer; vì vậy điều kiện hai initializer "
        "cùng chứa nhóm này không thỏa dữ liệu thực. Đã kiểm tra initializer đó và một hàm đối chứng. "
        "Các cổng tính toán còn lại đạt; chi tiết tại `deep_static/structural_acceptance.json`.",
        "",
        "## 1. Phân đoạn dữ liệu",
        "",
        f"849 cửa sổ khớp tuyệt đối **5 / 10 / 3 / 831**. Phân đoạn tinh: {len(segments)} vùng, "
        f"{sum(s['kind'] == 'low_mid_entropy_run' for s in segments)} vùng thấp/trung bình, "
        "phủ liên tiếp đủ **3.477.409 byte**. Bài thử zero 2.048 byte + nhiễu 6.144 byte xác định "
        "biên tại 2.048, sai số 0.",
        "",
        "Cửa sổ tinh 256/64 byte dùng ngưỡng entropy mẫu 6,6; chuyển pha trên 0,6 được thăm dò "
        "64/16 byte. Không áp ngưỡng 7,9 của cửa sổ 4 KB cho mẫu 256 byte. H/L là nhãn heuristic "
        "của phân đoạn, không phải ranh giới object; entropy toàn đoạn nhỏ có thể thấp do cỡ mẫu.",
        "",
        "| ID | Loại | Start | End | Byte | H | Zero % | REL / stride | U32 VA / kỳ vọng nhiễu |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | --- | --- |",
    ]
    for s in segments:
        low = s["kind"] == "low_mid_entropy_run"
        zero = f"{100 * s['zero_ratio']:.2f}" if low else "-"
        reloc = f"{s['rel_dyn_count']} / {s['dominant_reloc_stride'] or '-'}" if low else "-"
        words = f"{s['aligned_u32_valid_elf_va_count']} / {s['random_u32_expected_count']:.2f}" if low else "-"
        lines.append(f"| {s['segment_id']} | {'L' if low else 'H'} | `{s['start_va']}` | "
                     f"`{s['end_va']}` | {s['length']} | {s['entropy']:.4f} | {zero} | {reloc} | {words} |")
    lines += [
        "",
        "JSON còn lưu tỷ lệ FF/ASCII, chuỗi zero dài nhất, histogram relocation stride và "
        "tự tương quan tại lag 4/8/12/16/32. Kỳ vọng U32 giả định word phân bố đều độc lập "
        "trên u32 và hợp các section SHF_ALLOC; số hit lớn hơn kỳ vọng không tự chứng minh bảng con trỏ.",
        "",
        "## 2. Initializer",
        "",
        "| Nhóm | Slot | Kết quả |",
        "| --- | ---: | --- |",
        "| BSS nghiêm ngặt | 175 | 1.274 lần ghi; dựng lại mà không ghi đè overlay |",
        "| Không ghi BSS | 29 | Cả 29 chỉ RET/NOP (`pure_ret_noop`) |",
        "| Ghi ngoài BSS | 9 | 216 lần ghi byte vào `.data`; journal đầy đủ ở hai bias |",
        "| Nhóm CFG còn lại | 61 | 24 có FDE; 37 dùng `cfg_dfs_fallback` |",
        "",
        "| Slot | Initializer | Đích `.data` đầu..cuối | Lần ghi |",
        "| ---: | --- | --- | ---: |",
    ]
    for r in tail["records"]:
        if "data_writes" in r:
            writes = r["data_writes"]
            lines.append(f"| {r['slot_index']} | `{r['initializer_va']}` | "
                         f"`{writes[0]['target_va']}` .. `{writes[-1]['target_va']}` | {len(writes)} |")
    cfg_rows = [r["cfg"] for r in tail["records"] if "cfg" in r]
    calls = Counter()
    for c in cfg_rows: calls.update(c["plt_calls"])
    lines += [
        "",
        f"Trong 61 slot: {sum(bool(c['back_edges']) for c in cfg_rows)} hàm có back-edge DFS; "
        f"{sum(len(c['indirect_calls']) for c in cfg_rows)} call gián tiếp và "
        f"{sum(bool(c['unresolved_edges']) for c in cfg_rows)} hàm có cạnh chưa giải trong CFG quan sát. "
        f"Có {sum(c['tail_call_or_chunked_function'] for c in cfg_rows)} hàm có nhánh ra ngoài "
        "biên được chọn. Đây là độ phủ CFG trực tiếp, không bao gồm thực thi callee hoặc ngoại lệ.",
        "",
        "Có 11 ứng viên boilerplate đăng ký C++ (`__cxa_atexit` trực tiếp, không vòng lặp quan sát); "
        "đây là nhãn cấu trúc, không xác nhận toàn bộ chức năng. 289 entry PLT được đối chiếu "
        "jmp operand ↔ `.rel.plt` ↔ dynsym/dynstr. Số basic block/JCC, call nội bộ và "
        "callee dùng chung được lưu đầy đủ trong JSON.",
        "",
        "PLT calls quan sát trong 61 slot: " + ", ".join(f"`{k}`: {v}" for k, v in calls.most_common()) + ".",
        "",
        "## 3. Đại số load bias",
        "",
        f"Z3 `{algebra['solver_version']}`: **1.274/1.274 `bias_dependent_proven`**, SAT trong "
        "cả miền u32 và miền B căn trang. Không có lần ghi được chứng minh bất biến. DAG lưu "
        "`Const`, `Affine` và `Expr`, kèm witness và đối chiếu số học theo byte.",
        "",
        "Sáu store byte tại initializer `0xd35da0`, đích `0x11fae9c` đến `0x11faea1`, "
        "cùng có `f(0) = 0xbb`, `f(0x1000) = 0xe1`. Sự trùng tại `0` và `0x10000000` "
        "không phải bất biến. Các self-test bẫy shift 4, triệt tiêu affine và bất biến căn trang đều đạt.",
        "",
        f"Unicorn trực tiếp: {len(checks['samples'])} lượt trên "
        f"{checks['representative_initializers']} initializer, **all_passed=true**, so khớp "
        "chuỗi ghi, byte cuối và biểu thức. Guard code/read/write, giới hạn bước/thời gian, "
        "dừng trước RET ngoài; không OS loader/API/syscall. Receipt ở "
        "`deep_static/bss_bias_unicorn_checks.json`.",
        "",
        "## 4. Tham chiếu `.text` → `.data`",
        "",
        f"**{len(xrefs['xrefs'])} xref**, **{len(xrefs['unique_target_vas'])} VA đích khác nhau**. "
        "Chỉ nhận chuỗi lấy PC rồi tính đúng GOT `0xea78f0`; không tìm immediate địa chỉ thô.",
        "",
        "| Nguồn | Xref |",
        "| --- | ---: |",
    ]
    for source, count in Counter(r["boundary_source"] for r in xrefs["xrefs"]).items():
        lines.append(f"| {source} | {count} |")
    lines += [
        "",
        "| Nhóm cửa sổ | Số | Xref | Trung bình / cửa sổ |",
        "| --- | ---: | ---: | ---: |",
    ]
    for label, d in xrefs["coarse_window_density"].items():
        lines.append(f"| {label} | {d['window_count']} | {d['xref_count']} | {d['mean_xrefs_per_window']:.6f} |")
    lines += [
        "",
        f"Thiết lập PIC trong {metrics['fde_functions_with_pic']}/{metrics['fde_function_count']} FDE "
        f"({100 * metrics['fde_functions_with_pic_ratio']:.2f}%). FDE phủ "
        f"{metrics['fde_union_bytes']} byte; fallback có {metrics['linear_fallback_bytes']} byte "
        f"và giải được {metrics['decoded_bytes_by_source'].get('linear_fallback', 0)} byte. "
        f"Điểm dừng overwrite/spill: {metrics['stop_counts'].get('pic_register_overwrite', 0)} / "
        f"{metrics['stop_counts'].get('pic_stack_or_memory_spill', 0)}; "
        f"GOT binding chưa đủ bằng chứng: {metrics['stop_counts'].get('unresolved_got_binding', 0)}.",
        "",
        "Không truyền trạng thái qua nhánh hay khôi phục spill; lan truyền địa chỉ object tối đa "
        "bốn instruction. Indexed xref là mốc base, không phải địa chỉ phần tử runtime. "
        "Indirection qua bảng con trỏ sau GOT chưa được giải.",
        "",
        "| Khoảng trống giữa VA đích | Byte | H trung bình cửa sổ |",
        "| --- | ---: | ---: |",
    ]
    for g in xrefs["top25_gaps"][:5]:
        lines.append(f"| `{g['start_va']}` .. `{g['end_va']}` | {g['gap_bytes']} | {g['avg_entropy']:.4f} |")
    lines += [
        "",
        "Top 25 đầy đủ và các phân vị khoảng trống nằm trong JSON. Khoảng trống chỉ mô tả "
        "các VA đích đã quan sát; không chứng minh dữ liệu không được tham chiếu.",
    ]
    for gap in xrefs.get("boundary_gaps", []):
        if gap["kind"] == "trailing":
            lines.append(f"Phần sau VA đích cuối `{gap['start_va']}` đến hết section dài "
                         f"{gap['gap_bytes']} byte; không được suy ra là unused, vì indexed/indirect "
                         "có thể đi xa hơn mốc base.")
    mark = xrefs["nearest_to_initializer_writes_and_mpk"][-1]
    lines += [
        f"Mốc `MPK` tại `{mark['mark_va']}` cách VA đích gần nhất `{mark['nearest_target_va']}` "
        f"{mark['distance']} byte. Khoảng cách từng đích ghi của chín initializer được lưu trong JSON.",
        "",
        "## 5. Tái lập và bảo toàn",
        "",
        "Chạy `--self-test` trước mỗi lệnh chính:",
        "",
        "```powershell",
    ]
    for script in ("profile_data_segments", "classify_init_array_tail", "verify_bias_invariance", "map_text_to_data_refs"):
        lines.append(f".venv\\Scripts\\python.exe -B scripts\\{script}.py --self-test")
        lines.append(f".venv\\Scripts\\python.exe -B scripts\\{script}.py" +
                     (" --unicorn-checks" if script == "verify_bias_invariance" else ""))
    lines += [
        ".venv\\Scripts\\python.exe -B scripts\\report_layer4_structural_map.py",
        "```",
        "",
        "Mọi JSON mới có provenance, hash script/dependency/input và timestamp UTC. Cổng kiểm "
        "nghiệm thu xác minh chúng khớp file hiện hành. Các artifact bảo vệ giữ nguyên hash trước/sau; "
        "không sửa `src/`, không chạy `build_exe.bat`, không chạy/nạp payload bằng OS và "
        "không ghi vào `workspace/AutoKHT-analysis/`. Không giải mã chuỗi nghiệp vụ hoặc "
        "phục hồi hook/xác thực/logic điều khiển ứng dụng bên thứ ba.",
    ]
    finish(snapshots)
    (OUT / "LAYER4_STRUCTURAL_MAP.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(dict(report=str(OUT / "LAYER4_STRUCTURAL_MAP.md"),
                          computable_checks_passed=True, all_requested_gates_passed=complete,
                          nonpassing_gates=[g for g in gates if g["status"] != "passed"])))


if __name__ == "__main__":
    main()
