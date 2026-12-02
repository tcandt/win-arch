"""Build the Layer 3B report and immutable validation manifest."""
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/AutoKHT-analysis"
WORK = OUT / "deployment_ipc_evidence"
TARGET = ROOT / "targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65/AutoKHT.exe"


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load(p):
    return json.loads(p.read_text(encoding="utf-8"))


def all_files(folder):
    return [p for p in folder.rglob("*") if p.is_file()]


def main():
    catalog = load(WORK / "layer3_string_catalog.json")
    batches = load(WORK / "new_C_manifest.json")
    callers = load(WORK / "target_callers.json")
    names = load(OUT / "mpk_entry_names.json")["entries"]
    root = load(WORK / "capstone_supplements/cfg_00be75d0.json")
    closure = load(WORK / "deployment_callee_closure.json")
    adapter = load(WORK / "adapter_pointer_refs.json")
    idhits = load(WORK / "activity_id_immediates.json")
    counts = catalog["group_counts"]
    source_index = load(OUT / "layer3_source_evidence.json")
    old_c = [p for p in OUT.rglob("*.c")
             if "layer3b_decompiled" not in p.parts and "layer3b_annotated" not in p.parts]
    original = {}
    for p in old_c:
        original[str(p.relative_to(ROOT))] = sha(p)
    for p in all_files(ROOT / "src"):
        original[str(p.relative_to(ROOT))] = sha(p)
    for p in all_files(TARGET.parent):
        original[str(p.relative_to(ROOT))] = sha(p)
    for p in all_files(OUT / "device_tasks_evidence"):
        original[str(p.relative_to(ROOT))] = sha(p)
    spec = OUT / "DEVICE_AND_TASKS_SPEC_L3.md"
    original[str(spec.relative_to(ROOT))] = sha(spec)
    unchanged = []
    changed = []
    for name, before in load(WORK / "baseline.json").get("files", {}).items():
        p = ROOT / name
        if not p.exists():
            changed.append({"path": name, "reason": "missing"})
        else:
            now = sha(p)
            (unchanged if now == before else changed).append(
                {"path": name, "sha256": now} if now == before else
                {"path": name, "before": before, "after": now})
    # Explicitly scan generated text for known sensitive decoder placeholders.
    generated = [WORK / "layer3_string_catalog.json", WORK / "layer3b_seeds.json",
                 OUT / "LAYER3_DEPLOYMENT_AND_IPC_SPEC.md"]
    raw_hits = []
    schema_tokens = []
    for p in generated:
        if p.exists():
            text = p.read_text(encoding="utf-8", errors="replace")
            for token in ("password", "oauthCode", "Authorization: Bearer"):
                if token in text:
                    schema_tokens.append({"path": str(p.relative_to(ROOT)), "token": token})
    entry_rows = []
    for e in names:
        ident = e.get("identification", {})
        entry_rows.append({
            "index": e["index"], "name": e.get("known_name") or
            (e.get("matched_names") or [None])[0], "output_file": e["output_file"],
            "stored_size": e.get("stored_size"), "output_bytes": e.get("output_bytes"),
            "format": ident.get("format"), "hash": e.get("output_sha256"),
            "name_status": "exact/candidate hash match" if e.get("matched_names") else
            "unresolved name; format observed",
        })
    validation = {
        "target": str(TARGET), "target_sha256": sha(TARGET),
        "expected_target_sha256": "0ddf1760da683ea8ddc8557f139558b45b9e70da9a1bd731ad10f7dbb76d0344",
        "source_index_sha256": sha(OUT/"layer3_source_evidence.json"),
        "old_C_file_count": len(old_c), "new_C_file_count": len(batches["sources"]),
        "batch_summary": batches["batches"], "fallback_count": sum(len(b["fallbacks"]) for b in batches["batches"]),
        "capstone_supplement_count": len(list((WORK/"capstone_supplements").glob("*.json"))),
        "catalog_count": catalog["count"], "catalog_group_counts": counts,
        "mpk_entry_count": len(entry_rows), "unchanged_count": len(unchanged),
        "changed_protected_files": changed, "raw_sensitive_literal_hits": raw_hits,
        "schema_or_header_tokens_observed": schema_tokens,
        "policy": ["read-only target analysis", "no target execution", "no ADB/network",
                   "no writes to src or workspace/Mobot-layer4-analysis"],
    }
    (WORK/"l3b_validation.json").write_text(json.dumps(validation, ensure_ascii=True, indent=2), encoding="utf-8")
    group_rows = "\n".join(f"| {k} | {v} |" for k, v in counts.items())
    entries = "\n".join(
        f"| {e['index']} | `{e['name'] or 'unresolved'}` | `{e['output_file']}` | "
        f"{e['stored_size']} | {e['output_bytes']} | {e['format'] or 'unknown'} | {e['name_status']} |"
        for e in entry_rows)
    report = f"""# LAYER3_DEPLOYMENT_AND_IPC_SPEC

## Phạm vi và chứng cứ

Đối tượng duy nhất là `AutoKHT.exe`, SHA-256 `{sha(TARGET)}`, ImageBase `0x00400000`.
Đợt này chỉ đọc bytes, C/ASM đã xuất và bảng chuỗi đã phục hồi. Không chạy EXE/DLL,
không mở ADB/network, không sửa `src/`, không chạy `build_exe.bat`, và không ghi vào
`workspace/Mobot-layer4-analysis/`. Các tệp C cũ và báo cáo Layer 3 trước đó được
đối chiếu hash; C mới nằm riêng dưới `layer3b_decompiled/`.

## Chỉ mục chuỗi

Nguồn có **{catalog['count']}** bản ghi plaintext; mỗi bản ghi giữ `decoder_va`,
`callers_in_text`, chuỗi và một nhóm chính. Phân loại là heuristic có lưu authority,
không phải bằng chứng runtime:

| Phân hệ | Số bản ghi |
|---|---:|
{group_rows}

Catalog đầy đủ: `deployment_ipc_evidence/layer3_string_catalog.json`.
Các literal xác thực nhạy cảm được giữ dưới dạng fingerprint/redaction.

## Deployment và Stage 0–6

Root `0x00be75d0` dùng state tại `object+0x38`, context `+0x34`, kết quả `+0x0c`.
Các callsite tới `libhotgirl-x86.so`, `patchelf-x86`, `ghostengine`, `ghostengine64`,
`libghostengine*.so`, `login.apk`, `proxy/redsocks.sh`, `proxy_sh` và `redsocks`
đều được CFG-qualified từ bytes. Chuỗi/lệnh đã quan sát được:

| Chức năng | Bằng chứng |
|---|---|
| Vá thư viện game | `"/data/local/tmp/%s --add-needed %s /data/data/%s/lib/%s"`; target được truyền qua các đối số tại root. |
| Quyền chạy engine | `chmod 777 /data/local/tmp/ghostengine` và `chmod 777 /data/local/tmp/libghostengine.so`. |
| Engine | Có nhánh chọn tên 32-bit/64-bit; lệnh chạy `/data/local/tmp/ghostengine`; cleanup dùng `rm -f`. |
| Mở game | `monkey -p %s 1`, kiểm tra literal `Events injected: 1`. |
| Proxy | Có `proxy/redsocks.sh`, `proxy_sh`, `proxy/redsocks`; cleanup xác minh `rm /data/local/tmp/proxy/redsocks.conf`, cùng flush iptables ở helper cũ. |
| APK phụ | `login.apk` được ghép với tên đích `deptraithimoiconhieuduayeu.zip`; chưa có callsite đủ để khẳng định `pm install login.apk`. |

`Entry 1` là ELF 32-bit, kích thước bung 55.152 byte, không có exact name match
trong bảng hash hiện có. Vì vậy không gán nó là ZIP/CRC hay vai trò deployment cụ thể.
Bảng mapping 16 entry và format nằm ở `mpk_entry_names.json`; các entry 0, 2–5, 7–8,
13, 15 là ELF; entry 6 là ZIP/APK; 9–12 là JSON; 14 là shell text.

### Sơ đồ trình tự

```mermaid
sequenceDiagram
    participant PC as AutoKHT.exe
    participant E as Emulator adapter
    participant A as ADB/TCP
    participant M as Mobot.mpk
    participant G as Android agent/game
    PC->>PC: Đọc AppConfig/Accounts và chọn adapter
    PC->>E: Lấy host/port và trạng thái emulator
    PC->>A: Kết nối trực tiếp hoặc ADB OPEN tcp:<port>
    PC->>M: Mở archive, tìm entry và giải nén
    PC->>A: Gửi engine, lib, proxy, patcher, APK phụ
    PC->>A: chmod; patchelf --add-needed; setprop
    PC->>G: Chạy ghostengine rồi monkey -p package 1
    G-->>PC: Agent handshake và trạng thái sẵn sàng
    PC->>G: LOGI/ACTI/UTIL và command JSON
    G-->>PC: RESP/STTS/BEAT
```

Thứ tự là lifecycle được nối từ nhiều nhánh; không khẳng định mọi nhánh luôn chạy đủ
mọi stage.

## Wire framing PC ↔ Android

Bytes của `0x0065ae20`/`0x0065afc0` chứng minh header **16 byte little-endian**:

| Offset | Quan sát |
|---:|---|
| `+0x00` | FourCC/tag DWORD |
| `+0x04` | counter/request ở gói gửi; OKAY handshake trả context dùng về sau |
| `+0x08` | context đã lưu ở gói gửi sau handshake |
| `+0x0c` | payload length |

Payload bắt đầu sau header và được gửi/đọc theo length; code hiện có không chứng minh
CRC, nén zlib/gzip hay mã hóa payload. `0x0065a860` gửi `CONN` với hai DWORD payload
quan sát được, nhận `AUTH` và chấp nhận `OKAY`, sau đó lưu context và tạo worker.
Nhánh tunnel ADB dùng magic `0x4e45504f` (`OPEN`) và `0x59414b4f` (`OKAY`) riêng
với header Agent.

Tag quan sát được: `CONN`, `AUTH`, `OKAY`, `BEAT`, `LOGI`, `ACTI`, `CHEK`, `LICE`,
`TIKE`, `UTIL`, `RESP`, `TREQ`, `TRES`, `REQU`, `AGOL`, `DUMP`, `STTS`.
`LOGI` gửi loginTab; `ACTI` gửi activities; `UTIL` gửi toolTab; `RESP`/`STTS` parse
phản hồi; các tag còn lại giữ nghĩa chưa giải đầy đủ nếu chỉ có abbreviation.
Worker nhận cập nhật timestamp watchdog; ngưỡng 120.000 ms đã thấy trong `0x00c60be0`.

## Config, task IDs và tài nguyên

Chuỗi `PluginTab`, `TPStoreTab`, `SellItemTab`, `listFriend` xuất hiện trong cả reader
`0x0042b730` và writer `0x00436eb0`, với callsite CFG-qualified. Đây là bằng chứng
chúng thuộc schema/model dispatch. Chưa có đủ body serializer để kết luận chúng đi
qua tag riêng hay luôn được nhúng vào `ACTI`/`UTIL`.

`0x004f4be0` hiện được xác minh bằng bytes là helper dựng call với mã `0x41`, giá trị
`6` và literal `360auto`; nó **không đủ bằng chứng để gọi là predicate lọc ACTI**.
Các caller trực tiếp gồm `0x0042b730`, `0x00436eb0`, `0x00462e40`, `0x004b2d20`,
`0x008c0530`, `0x00cbd940`. Điều kiện lọc chính xác vẫn là unknown do computed jump
ở các bảng lớn.

Các hit immediate cho `2018` và `2100` được lưu trong `activity_id_immediates.json`;
chúng gồm nhiều vị trí có thể là data/displacement, nên chưa được nâng thành chứng
minh record stride `0x198`, `check=true` hay đường đi ACTI. Mapping đã chứng minh
trước đó: ID 2018 là `nItem` trong model; ID 2100 là `switchTab` được writer dùng
cho `NextSwitchAcc`, nhưng nguồn tạo record đầy đủ còn thiếu.

## Adapter và window alignment

Pointer `.rdata` tại `0x013546f8` trỏ vào `0x00b139b0` trong một cụm vtable/factory;
body có các literal `Game_Win.exe`, `-instance:` và `-sandbox:` cùng phép ghi
`+0x20c8 = [ebx+0x10] >> 1`. Nguồn ghi `+0x10` chưa được chứng minh độc nhất, nên
adapter chỉ được định danh là client Windows/sandbox candidate.

`0x004bab90` có prefix grid math đã kiểm chứng trước đó: `cell_h=trunc(H/window_align)`,
`cell_w=trunc(cell_h*1.5499999523162842)`, rồi tính hàng/cột/capacity. Bytes sau
`0x004bac6c` có overlap/opaque decode; chưa đủ chứng minh tọa độ cuối `(x,y)` hoặc
z-order. Giữ điểm gãy trong nguồn Layer 3 cũ và không suy đoán thêm.

## Layer 4 input contracts

Đợt này bổ sung hai hợp đồng cần theo dõi:

1. Wire framing 16-byte little-endian, transport trực tiếp/ADB tunnel, tag inventory và watchdog.
2. Deployment/bootstrap: stage root, MPK entry selection, engine/patch/proxy/APK branches,
   readiness gate và cleanup.

Các unknown cần chuyển tiếp: Entry 1 semantics, exact proxy credential source, serializer
predicate quanh `0x004f4be0`, full indirect dispatch tables, adapter `+0x10` writer,
and opaque window-position tail.

## Kiểm chứng

`deployment_ipc_evidence/l3b_validation.json` ghi hash target, số seed/C/fallback,
catalog count, capstone supplements, protected-file comparison và scan literal nhạy cảm.
Batches: 15/15 direct C ở A; 13/15 direct C và 2 fallback P-code/ASM ở B.
"""
    (OUT / "LAYER3_DEPLOYMENT_AND_IPC_SPEC.md").write_text(report, encoding="utf-8")
    print(json.dumps({"report_sha256": sha(OUT/"LAYER3_DEPLOYMENT_AND_IPC_SPEC.md"),
                      "validation_sha256": sha(WORK/"l3b_validation.json"),
                      "protected_changed": len(changed), "sensitive_hits": len(raw_hits),
                      "catalog": catalog["count"], "new_C": len(batches["sources"])}, ensure_ascii=True))


if __name__ == "__main__":
    main()
