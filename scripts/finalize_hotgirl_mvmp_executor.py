"""Build the evidence-linked Layer4 report without executing target code."""
from __future__ import annotations
import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from disasm_hotgirl_mvmp import build_gameapi_bindings, build_fsm
from resolve_hotgirl_pic import BASE, EXPECTED, save

DEEP = BASE / "deep_static"
REPORT = BASE / "LAYER4_MVMP_AND_FSM_REPORT.md"
REQUESTED_MODULES = [
    "AutoAI", "ActivityManager", "GoalComposite", "TriggerManager",
    "PlayerHandler", "BaggageHandler", "ItemHandler", "MoveController", "MapHandler",
    "TriggerLogin", "TriggerMonitor", "TriggerException", "TriggerUtil", "Timer",
    "TrainGoal", "BuildTreeGoal", "TreeCollectGoal", "TreePosGoal", "TreeSearchGoal",
    "TrongHatGiongGoal", "UpgradeSkillGoal", "MainTaskGoal", "NhiemVuSuMonGoal",
    "NhiemVuPhuGoal", "MoveToGoal", "SwitchAccGoal",
]
LIFECYCLE = {
    "CheckExecution", "Activate", "Process", "Update", "Suspend", "Awake",
    "Terminate", "TaskCompleted", "TaskError", "HandleMessage", "TimerUpdate",
    "UpdateTaskQueue", "InsertTaskQueue", "GetActiveGoal", "GetCurrentGoal",
}
COMMANDS = ["train_getpos", "tree_getpos", "tree_getAroundpos", "hatgiong_getpos",
            "bag_getlist", "collect_getpos", "activityTab", "toolTab"]


def read(name):
    return json.loads((DEEP / name).read_text(encoding="utf8"))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def core_projection(core):
    """Project direct MPK facts without converting symbolic calls into runtime targets."""
    calls, writes, effects, methods = [], [], [], []
    for module in core["modules"]:
        bindings = {b["target_prototype_offset"]: b for b in module["method_bindings"]}
        for binding in module["method_bindings"]:
            methods.append({"module": module["module"], **binding})
        for proto in module["prototypes"]:
            binding = bindings.get(proto["offset"])
            context = {
                "module": module["module"], "resource": module["name_hash_u64"],
                "prototype": proto["offset"], "methods": proto.get("bound_methods", []),
                "status": "proven_bytecode_expression", "host_elf_va": None,
            }
            for event in proto["analysis"]["events"]:
                proof = {**context, "evidence": event}
                if binding:
                    proof["method_binding_evidence"] = binding["evidence"]
                if event["kind"] in ("call", "iterator_call"):
                    calls.append({**proof, "callee_expression": event["callee"],
                                  "runtime_target": None})
                if event["kind"] == "field_write":
                    writes.append({**proof, "field": event["key_literal"],
                                   "value_expression": event["value"]})
                    if (module["module"].endswith("/Goal.mpk")
                            and proto.get("bound_methods")
                            and proto["bound_methods"][0] in ("Activate", "Process", "Suspend", "Awake")
                            and event["table"] == "arg0" and event["key_literal"] == "Status"):
                        effects.append({
                            **proof, "edge_kind": "method_entry_to_state_assignment",
                            "from_method": proto["bound_methods"][0],
                            "to_expression": event["value"], "source_state": None,
                            "limitation": "method effect; no predecessor state or runtime invocation inferred",
                        })
    return {
        "evidence_path": "deep_static/hotgirl_mpk_core_fsm.json",
        "sha256": digest(DEEP / "hotgirl_mpk_core_fsm.json"),
        "method_bindings": methods, "symbolic_calls": calls, "field_writes": writes,
        "method_state_effects": effects,
        "counts": {
            "modules": len(core["modules"]),
            "prototypes": sum(len(m["prototypes"]) for m in core["modules"]),
            "method_bindings": len(methods), "symbolic_calls": len(calls),
            "field_writes": len(writes), "method_state_effects": len(effects),
            "cfg_edges": sum(len(p["analysis"]["cfg_edges"])
                             for m in core["modules"] for p in m["prototypes"]),
        },
    }


def main():
    analysis = read("hotgirl_mvmp_analysis.json")
    native = read("hotgirl_mvmp_executor_static.json")
    manifest = read("mvmp_executor_decompile_manifest.json")
    structures = read("hotgirl_structures_and_data.json")
    mpk = read("hotgirl_mpk_native_disassembly.json")
    core = read("hotgirl_mpk_core_fsm.json")
    core_facts = core_projection(core)
    mpk_chunks = {r["name_hash_u64"]: r for r in read("hotgirl_mpk_chunks.json")["chunks"]}
    name_map = read("hotgirl_resource_name_map.json")["mappings"]
    instruction_path = DEEP / "hotgirl_mvmp_instruction_evidence.json"
    instructions = read(instruction_path.name) if instruction_path.exists() else None
    streams = [json.loads(p.read_text(encoding="utf8"))
               for p in sorted((BASE / "resource_disasm").glob("*.json"))
               if not p.name.endswith(".mpk.json")]
    bindings = build_gameapi_bindings(analysis, streams)
    for candidate in bindings["candidate_identifiers"]:
        candidate["resolver_method"] = None
        candidate["calling_convention"] = None
    game_source = next(r for r in analysis["resources"]
                       if r["name_hash_u64"] == "0x6d579bbbf6a4b235")
    literal_catalog = []
    pattern_rx = re.compile(r"(?:[0-9A-Fa-f?]{2})(?:\s+[0-9A-Fa-f?]{2})+")
    for s in game_source["strings"]:
        text = s.get("text") or ""
        kind = ("masked_x86_pattern" if pattern_rx.fullmatch(text.strip()) else
                "c_function_pointer_type" if re.search(r"\(\s*\*\s*\)\s*\(", text) else None)
        if kind:
            literal_catalog.append({"kind": kind, "literal": text, "prototype": s["prototype"],
                                    "string_index": s["string_index"], "mvmp_offset": s["offset"],
                                    "decoded_sha256": s["decoded_sha256"], "host_elf_va": None,
                                    "identifier_association": None})
    bindings["independent_literal_catalog"] = literal_catalog
    bindings["independent_literal_counts"] = {
        kind: sum(r["kind"] == kind for r in literal_catalog)
        for kind in ("masked_x86_pattern", "c_function_pointer_type")}
    bindings["host_scope"] = {
        "selected_input": "elf_copies/libhotgirl-x86.so",
        "host_selected_for_analysis": False,
        "workspace_filename_discovery": [
            "targets/360Auto/Apk/KiemHiepTinh2Mobile-release_10384_1.0.432/lib/x86/libMyGame.so",
            "targets/360Auto/Apk/KHT2M-Research/static-research-v5/copies/x86/libMyGame.so"],
        "discovery_limitation": "filename observations outside selected Layer4 artifact set; not opened, hashed or paired",
        "host_va_policy": "null as explicitly requested; no host address resolution performed"}
    registrations = read("hotgirl_lua_bindings.json")["registrations"]
    bindings["native_callbacks_proven_in_libhotgirl"] = [
        {**r, "host_elf_va": None} for r in registrations]
    bindings["native_callback_count"] = len(registrations)
    bindings["executor_evidence"] = {
        "path": "deep_static/hotgirl_mvmp_executor_static.json", "sha256": digest(DEEP / "hotgirl_mvmp_executor_static.json"),
        "executor_elf_va": "0xd6c930", "opcode_table_elf_va": "0x9624c"}
    if instructions:
        game_proto = next(p for p in instructions["prototypes"]
                          if p["name_hash_u64"] == "0x6d579bbbf6a4b235" and p["prototype"] == "root")
        walk = game_proto["boundary_walk"]
        bindings["instruction_frontier"] = {
            "resource": game_proto["name_hash_u64"], "prototype": "root",
            "status": walk["status"], "stop_pc": walk["stop_pc"],
            "admitted_instruction_count": sum("proven_operation" in i for i in walk["instructions"]),
            "stop_header": walk["instructions"][-1],
            "evidence": {"path": "deep_static/hotgirl_mvmp_instruction_evidence.json",
                         "sha256": digest(instruction_path)},
        }
    bindings["limitations"] = [
        "The executor and numeric dispatch are proven; full instruction dataflow is still incomplete.",
        "Do not associate identifier, C signature and pattern by constant-pool proximity.",
        "The fourteen local native callback registrations are separate from libMyGame.so targets.",
        "No host image was selected or paired in this analysis; host_elf_va remains null as requested.",
    ]
    save(DEEP / "hotgirl_gameapi_bindings_verified.json", bindings)
    fsm = build_fsm(analysis)
    modules = []
    for module in REQUESTED_MODULES:
        matches = [r for r in analysis["resources"]
                   if any(Path(n).stem == module for n in r.get("resource_names", []))]
        found = []
        for resource in matches:
            labels = [{k: s[k] for k in ("prototype", "string_index", "offset", "text")}
                      for s in resource["strings"] if s.get("text") in LIFECYCLE]
            primitives = [{k: s[k] for k in ("prototype", "string_index", "offset", "text")}
                          for s in resource["strings"]
                          if s.get("text") in ("GameAPI", "Structures") or
                          re.match(r"^(KNpc_|KPlayer_|KSkill_|KItemList_|KAutoMove_)", s.get("text") or "")]
            found.append({"resource_hash": resource["name_hash_u64"], "format": "MVMP3",
                          "resource_names": resource["resource_names"],
                          "prototype_count": resource["prototype_count"],
                          "lifecycle_literals": labels, "primitive_literals": primitives})
        for mapped in name_map:
            if not any(Path(n).stem == module for n in mapped["resource_names"]):
                continue
            resource = mpk_chunks.get(mapped["name_hash_u64"])
            if resource is None:
                continue
            labels = [{"prototype": s["prototype_offset"], "string_index": s["constant_index"],
                       "offset": int(s["offset"], 16), "text": s["text"]}
                      for s in resource["string_constants"] if s.get("text") in LIFECYCLE]
            found.append({"resource_hash": resource["name_hash_u64"], "format": "MPK",
                          "resource_names": mapped["resource_names"],
                          "prototype_count": len(resource["prototypes"]),
                          "lifecycle_literals": labels, "primitive_literals": []})
        core_calls = [c for c in core_facts["symbolic_calls"] if Path(c["module"]).stem == module]
        modules.append({"module": module, "resources": found,
                        "status": "literal_inventory_only" if found else "not_a_named_resource",
                        "proven_call_edges": core_calls, "proven_transition_edges": [],
                        "unresolved": ["method-to-child binding", "branch condition", "priority/pause/resume routing"]})
        if core_calls:
            modules[-1]["status"] = "partial_proven_ordinary_mpk_dataflow"
            modules[-1]["unresolved"] = ["runtime property-call target",
                                        "MVMP AutoAI and concrete Goal/Trigger integration"]
    alignment = []
    for command in COMMANDS:
        occurrences = []
        for r in analysis["resources"]:
            for s in r["strings"]:
                if s.get("text") == command:
                    occurrences.append({"resource": r["name_hash_u64"], "resource_names": r["resource_names"],
                                        "format": "MVMP3",
                                        **{k: s[k] for k in ("prototype", "string_index", "offset", "text")}})
        for mapped in name_map:
            r = mpk_chunks.get(mapped["name_hash_u64"])
            if r is None:
                continue
            for s in r["string_constants"]:
                if s.get("text") == command:
                    occurrences.append({"resource": r["name_hash_u64"], "resource_names": mapped["resource_names"],
                                        "format": "MPK", "prototype": s["prototype_offset"],
                                        "string_index": s["constant_index"], "offset": int(s["offset"], 16),
                                        "text": command})
        alignment.append({"command": command, "literal_occurrences": occurrences,
                          "binding_edge_status": "unresolved", "one_to_one_alignment_proven": False})
    fsm["requested_modules"] = modules
    fsm["ordinary_mpk_core"] = core_facts
    fsm["transition_edges"] = core_facts["method_state_effects"]
    fsm["layer3_alignment_status"] = "requested_concept_groups_only_not_instruction_edges"
    fsm["layer3_command_evidence"] = alignment
    fsm["dispatcher"]["vm_executor_elf_va"] = "0xd6c930"
    fsm["structures"] = {
        "status": "all_prototype_literal_layout_inventory",
        "evidence_path": "deep_static/hotgirl_structures_and_data.json",
        "sha256": digest(DEEP / "hotgirl_structures_and_data.json"),
        "summary": structures["structures_summary"]}
    fsm["limitations"] = [
        "Every requested module and Layer3 command has an explicit inventory row, including missing literal matches.",
        "Literal membership does not establish a call or transition; all unproven edges remain unresolved.",
        "Native loader-to-executor edges are separate from script-level Goal and Trigger FSM edges.",
        "Core method-state edges describe entry-to-assignment effects, not predecessor-to-successor state transitions.",
        "Core call expressions have bytecode evidence; dynamic runtime targets remain unknown.",
    ]
    save(DEEP / "hotgirl_fsm_static.json", fsm)

    claims, lines = [], []

    def add(text=""):
        lines.append(text)

    def claim(path, pointer, expected, text):
        cid = f"C{len(claims)+1:04d}"
        token = text + f" <!-- {cid} -->"
        claims.append({"id": cid, "path": path, "pointer": pointer, "expected": expected,
                       "report_token": token})
        add(token)

    add("# Tầng 4: MVMP v3, Native Executor và AutoAI FSM")
    add()
    add("Ngày 2026-12-02. Phân tích tĩnh ELF32 x86; không chạy payload, Lua, MVMP/MPK hay nạp thư viện.")
    add("Địa chỉ là ELF VA load bias 0; Ghidra VA = ELF VA + `0x10000`.")
    claim("deep_static/hotgirl_mvmp_executor_static.json", "/artifact_sha256", EXPECTED,
          f"SHA-256 ELF: `{EXPECTED}`.")
    add()
    add("## Kết quả và phần còn mở")
    add()
    add("Đã tìm được executor thật và đường hook; kết luận cũ dừng ở loader đã được thay thế.")
    add("Phần đọc cấu trúc, bảng dispatch và layout native đã có bằng chứng. Phân tích ngữ nghĩa toàn bộ MVMP, "
        "ghép GameAPI và đồ thị chuyển trạng thái AutoAI vẫn còn thiếu. Báo cáo này không coi các phần đó là đã hoàn tất.")
    claim("deep_static/mvmp_executor_decompile_manifest.json", "/export_budget/total_unique", len(manifest["functions"]),
          f"- C export mới: **{len(manifest['functions'])}/20**; mọi đường dẫn và SHA-256 ở manifest.")
    claim("deep_static/hotgirl_mvmp_analysis.json", "/resource_count", analysis["resource_count"],
          f"- MVMP: **{analysis['resource_count']} stream** đã tái xuất JSON và text.")
    total_protos = sum(s["prototype_count"] for s in streams)
    claim("deep_static/hotgirl_structures_and_data.json", "/coverage/prototype_count", total_protos,
          f"- Tổng prototype MVMP: **{total_protos}**; raw tagged slots được giữ đầy đủ.")
    claim("deep_static/hotgirl_mpk_native_disassembly.json", "/chunk_count", mpk["chunk_count"],
          f"- MPK: **{mpk['chunk_count']} chunk** có word disassembly riêng trong `resource_disasm/mpk_chunks/`.")
    claim("deep_static/hotgirl_gameapi_bindings_verified.json", "/verified_binding_count", bindings["verified_binding_count"],
          f"- Tuple GameAPI name/type/pattern đã chứng minh: **{bindings['verified_binding_count']}**.")
    claim("deep_static/hotgirl_fsm_static.json", "/transition_edges", fsm["transition_edges"],
          f"- Cạnh entry phương thức → phép ghi trạng thái Goal cơ sở: **{len(fsm['transition_edges'])}**; trạng thái nguồn chưa xác minh.")
    for key, value in core_facts["counts"].items():
        claim("deep_static/hotgirl_fsm_static.json", "/ordinary_mpk_core/counts/"+key, value,
              f"- Core MPK `{key}`: **{value}**.")
    add()
    add("## Đường thực thi native")
    add()
    add("```mermaid")
    add("flowchart TD")
    add('  W["Wrapper: _fn = mvm.run_vm[_compressed](bytes)"] --> L["0xd673bd: parse0xd6985d"]')
    add('  L --> P["LClosure0xd45d36 + Proto0xd45eda; marker+4c, userdata+50"]')
    add('  L --> I["0xd682db ->0xd5152f: install hook0x11ff960"]')
    add('  P --> C["lua_pcall0xd427a6 ->callback0xd428b6 ->call helpers"]')
    add('  C --> V["Ordinary Lua executor0xd527bc"]')
    add('  I --> H["hook target0xd6c930"]')
    add('  V -->|"Proto+4c nonzero and hook set"| H')
    add('  V -->|"ordinary code path"| S["46-way table0x95df0"]')
    add('  H --> T["28-way MVMP table0x9624c"]')
    add("```")
    add()
    add("`0xd673bd` không đẩy một CClosure trực tiếp làm `_fn`: `0xd678c6` gọi allocator LClosure, "
        "`0xd678ea` gọi allocator Proto; `0xd678d8` ghi TValue tag `0x41`. "
        "`0xd67968` ghi marker `Proto+0x4c`, `0xd6796f` gắn userdata tại `Proto+0x50`. "
        "Stub code có hai word `0x00800026` (`0xd679f8..0xd67a07`).")
    add("Tại `0xd684cb`, PIC LEA `GOT-0x13afc0` tạo địa chỉ callback `0xd6c930`; "
        "`0xd684d6` chuyển nó vào setter `0xd5152f`, và `0xd51544` ghi vào `GOT+0x358070 = 0x11ff960`. "
        "Lua executor đọc marker và con trỏ hook ở `0xd54b95..0xd54ba7`, gọi gián tiếp tại `0xd54bbd`.")
    add("MPK có định dạng word Lua53-shaped và 46 handler của nhánh ordinary đã được trích. "
        f"Phân tích core đã chứng minh {len(core['native_semantics'])} opcode qua byte x86; "
        "SETTABUP=8, RETURN=38, CLOSURE=44 là ba anchor đầu tiên. "
        "Việc cả 23 chunk thực sự được gọi trong phiên runtime không được kiểm tra.")
    add()
    add("## Struct Prototype MVMP trong userdata")
    add()
    add("Không đồng nhất userdata MVMP với `Proto` Lua. Userdata được cấp `0xa8` byte; "
        "nó được gắn vào `Proto+0x50`. Offset dưới đây thuộc userdata.")
    add()
    add("| Offset | Bytes | Trường tuần tự | Vai trò quan sát |")
    add("|---|---:|---|---|")
    for n, row in enumerate(native["prototype_layout"]):
        text = f"| `{row['offset']}` | {row['bytes']} | `{row['serialized_field']}` | {row['observed_use']} |"
        claim("deep_static/hotgirl_mvmp_executor_static.json", f"/prototype_layout/{n}", row, text)
    add()
    add("Debug strings được đọc rồi free; reserved phải bằng 0. Extension M phải vắng; "
        "O là trailer 96 byte ở root, không có trường userdata riêng. "
        "`pairs` được giải thành bảng chỉ mục, không phải mặc định bảng upvalue Lua53. "
        "`flags&8` đảo numeric values/tags/strings/lines tại parser. "
        "Bằng chứng C của từng phép ghi và site đọc nằm trong `prototype_layout`.")
    add()
    add("## Opcode và toán hạng")
    add()
    claim("deep_static/hotgirl_mvmp_executor_static.json", "/got_elf_va", "0xea78f0",
          "GOT_VA = `0xea78f0` (`.got.plt`).")
    add("Typed-value reader dùng **`0x96124`**, selector `u8(tag-1)` trong 0..10. "
        "Bảng này khác cả bảng opcode MVMP và bảng opcode ordinary Lua.")
    add("MVMP fetch một giá trị nguyên từ mảng slot; opcode được trừ `state % modulus`, "
        "modulus là 28 khi flags bit6 được đặt, ngược lại 24. "
        "Độ rộng lệnh là số slot biến thiên, được đọc từ bảng `0x97aed`; không dùng phỏng đoán A/B/C của Lua53.")
    add()
    add("| Opcode | Handler ELF VA | Số slot | Ngữ nghĩa |")
    add("|---:|---|---|---|")
    semantic_rows = {r["opcode"]: r for r in (instructions or {}).get("native_facts", {}).get("handler_semantics", [])}
    for n, row in enumerate(native["dispatch_tables"][0]["entries"]):
        arity = str(native["instruction_shape"]["base_slot_counts"][n])
        if n == 13:
            arity = "3 + ((flags>>4)&1)"
        elif n == 23:
            arity = "2 \\| ((flags>>5)&1)"
        semantics = semantic_rows[n]["status"] if n in semantic_rows else "unresolved"
        text = f"| {n} | `{row['handler_elf_va']}` | {arity} | {semantics} |"
        claim("deep_static/hotgirl_mvmp_executor_static.json", f"/dispatch_tables/0/entries/{n}", row, text)
    if semantic_rows:
        add()
        add("### Nhánh handler đã chứng minh")
        add()
        for index, row in enumerate(instructions["native_facts"]["handler_semantics"]):
            text = f"- Opcode **{row['opcode']}**: {row['semantics']}; trạng thái `{row['status']}`."
            claim("deep_static/hotgirl_mvmp_instruction_evidence.json",
                  f"/native_facts/handler_semantics/{index}", row, text)
        add("Các nhánh copy/literal chỉ được đi tiếp khi guard operand/type đã chứng minh thỏa về cấu trúc. "
            "Pseudo-slot còn lại, nhánh lỗi và handler chưa biết sẽ dừng; không mô phỏng hành vi game.")
    add()
    add("K có tối đa 8 phép biến đổi u32: tag0 ADD, tag1 XOR, tag2 ROL32, tag3 ROR32, "
        "tag4 NOT. Với operand thứ j (j=1..5), khi có K bắt đầu từ `state+0x1eef*j`; "
        "khi K vắng dùng `(j+1)*state+0x1eef*j`; mask cuối là `0xfffff`. "
        "Salt theo vị trí là `0x1eef`, `0x3dde`, `0x5ccd`, `0x7bbc`, `0x9aab`.")
    add("Type bytes và pair map dùng `field_74` cũ để giải XOR trước N. "
        "N biến đổi seed bằng bốn word và các rotate 7/11/17/23; state khởi đầu dùng seed đã biến đổi. "
        "Công thức, byte anchors và giới hạn decoder ở `hotgirl_mvmp_instruction_evidence.json`.")
    if instructions:
        for key, value in instructions["coverage"].items():
            if isinstance(value, (int, str)):
                claim("deep_static/hotgirl_mvmp_instruction_evidence.json", "/coverage/"+key, value,
                      f"- Instruction decoder coverage `{key}`: **{value}**.")
    add("Ranh giới còn mở nằm trong cùng hàm `[0xd6c930,0xd8eb4b)`: "
        "Ghidra kết thúc C tại computed jump `0xd6e4fc`, và các nhánh biến đổi như `0xd6e448`/`0xd701be`. "
        "Assembly đầy đủ được lưu, nên đây là thiếu phục hồi CFG/ngữ nghĩa, không phải thiếu executor. "
        "Decoder chỉ gắn ngữ nghĩa đã chứng minh và không tiến state qua handler chưa giải.")
    add()
    add("## GameAPI và ranh giới host")
    add()
    claim("deep_static/hotgirl_gameapi_bindings_verified.json", "/candidate_identifier_count", bindings["candidate_identifier_count"],
          f"Constant pool root có **{bindings['candidate_identifier_count']} literal identifier ứng viên**, gồm cả helper; đây không phải số hàm export.")
    add("Tên, C prototype và masked pattern được giữ riêng khi chưa có cạnh LOAD/SET/CALL đã chứng minh. "
        "Không ghép theo thứ tự hay lân cận string. `offset_adjustment` và `resolver_method` chưa được xác minh. "
        "Mọi `host_elf_va` đều `null`, do không có image `libMyGame.so` trong tập artifact được chọn.")
    add("Lưu ý phạm vi: có filename `libMyGame.so` dưới `targets/360Auto/Apk/`, gồm bản x8610384. "
        "Những bản ngoài thư mục Tầng4 chưa được mở, hash, chọn hay ghép với payload này. "
        "Không khẳng định rằng toàn workspace thiếu host image.")
    if instructions:
        frontier = bindings["instruction_frontier"]
        header = frontier["stop_header"]
        operands = [op["numeric_transform"] for op in header["operands"]]
        claim("deep_static/hotgirl_gameapi_bindings_verified.json", "/instruction_frontier", frontier,
              f"GameAPI root đi qua **{frontier['admitted_instruction_count']}** lệnh đã admit rồi dừng tại "
              f"PC slot **{frontier['stop_pc']}**, opcode **{header['opcode']}**, handler "
              f"`{header['handler']}`, operand đã giải số `{operands}`. "
              "State update và vai trò toán hạng của handler này còn unresolved.")
        add("Đoạn x86 bắt đầu `0xd6ecd2` kiểm tra `[esp+0x16c]`, rẽ tới `0xd701dc`, "
            "và đi qua cache/giải operand tại `0xd700c0` trước nhánh `0xd700f1`; "
            "toàn bộ văn bản instruction được giữ nguyên trong "
            "`deep_static/mvmp_executor_native/00d6c930.asm`. "
            "Đây là vị trí cần phục hồi tiếp trước khi ghép identifier/type/pattern.")
    for kind, count in bindings["independent_literal_counts"].items():
        claim("deep_static/hotgirl_gameapi_bindings_verified.json", "/independent_literal_counts/"+kind, count,
              f"- Literal độc lập `{kind}`: **{count}**; chưa ghép identifier.")
    add()
    add("| Namespace | Callback native | Handler ELF VA |")
    add("|---|---|---|")
    for n, row in enumerate(bindings["native_callbacks_proven_in_libhotgirl"]):
        text = f"| `{row['namespace']}` | `{row['name']}` | `{row['handler_elf_va']}` |"
        claim("deep_static/hotgirl_gameapi_bindings_verified.json",
              f"/native_callbacks_proven_in_libhotgirl/{n}/handler_elf_va", row["handler_elf_va"], text)
    add("C và byte materialization của 14 registration pair được giữ ở `hotgirl_lua_bindings.json`. "
        "Chúng là callback cục bộ; không thay thế địa chỉ hàm game trong `libMyGame.so`.")
    add()
    add("## AutoAI, Goal, Trigger và Tầng 3")
    add()
    add("Sơ đồ dưới là **bản đồ module/literal**, không biểu diễn call edge hay transition edge đã chứng minh.")
    add()
    add("```mermaid")
    add("flowchart LR")
    add('  A["AutoAI: HandleMessage, Update, TimerUpdate, queue labels"]')
    add('  M["ActivityManager / GoalComposite / TriggerManager"]')
    add('  G["Train / Tree / TrongHatGiong / UpgradeSkill / quest / MoveTo / SwitchAcc"]')
    add('  T["TriggerLogin / Monitor / Exception / Util / Timer"]')
    add('  H["Player / Baggage / Item / MoveController / Map handlers"]')
    add("```")
    add()
    add("| Module yêu cầu | Format / resource / prototype | Lifecycle literals | Trạng thái cạnh |")
    add("|---|---|---|---|")
    for n, row in enumerate(modules):
        counts = "; ".join(f"{r['format']}:{r['resource_hash']}:{r['prototype_count']}" for r in row["resources"]) or "không có resource riêng"
        vocabulary = sorted({s["text"] for r in row["resources"] for s in r["lifecycle_literals"]})
        state = (f"{len(row['proven_call_edges'])} symbolic call expressions"
                 if row["proven_call_edges"] else "unresolved")
        text = f"| `{row['module']}` | {counts} | {', '.join(vocabulary) or 'không thấy exact literal'} | {state} |"
        claim("deep_static/hotgirl_fsm_static.json", f"/requested_modules/{n}", row, text)
    add()
    add("### Core MPK có bằng chứng lệnh")
    add()
    add("`reports/MPK_CORE_FSM.md` chứa toàn bộ method binding, phép ghi, lời gọi, predicate và CFG. "
        "Phương thức được gắn vào child prototype bằng CLOSURE → SETTABLE thực tế. "
        "Biểu thức property-call được giữ nguyên, không khẳng định đối tượng đích tại runtime. "
        "Các comparison helper giữ tên và địa chỉ native; không tự gán EQ/LT/LE.")
    add()
    add("| Module | Prototype | Method binding | Calls | CFG edges | Opcode chưa admit |")
    add("|---|---:|---:|---:|---:|---|")
    for mi, module in enumerate(core["modules"]):
        call_count = sum(e["kind"] in ("call", "iterator_call")
                         for p in module["prototypes"] for e in p["analysis"]["events"])
        cfg_count = sum(len(p["analysis"]["cfg_edges"]) for p in module["prototypes"])
        text = (f"| `{module['module']}` | {len(module['prototypes'])} | "
                f"{len(module['method_bindings'])} | {call_count} | {cfg_count} | "
                f"{module['unproven_opcodes']} |")
        claim("deep_static/hotgirl_mpk_core_fsm.json", f"/modules/{mi}", module, text)
    add()
    add("Các cạnh trong sơ đồ sau là hiệu ứng phương thức Goal cơ sở. "
        "Mỗi cạnh có witness SETTABLE, không suy trạng thái trước khi gọi.")
    add()
    add("```mermaid")
    add("flowchart LR")
    for effect in core_facts["method_state_effects"]:
        method = effect["from_method"]
        state = re.search(r'\["(\w+)"\]', effect["to_expression"])
        assert state is not None
        add(f'  {method}["Goal.{method}"] --> S{state[1]}["Status = self.{state[1]}"]')
    add("```")
    add()
    for ei, effect in enumerate(core_facts["method_state_effects"]):
        e = effect["evidence"]
        claim("deep_static/hotgirl_fsm_static.json", f"/ordinary_mpk_core/method_state_effects/{ei}",
              effect, f"- `{effect['from_method']}` → `{effect['to_expression']}`: "
              f"prototype `{effect['prototype']}`, PC `{e['pc']}`, word offset `{e['instruction_file_offset']:#x}`, "
              f"handler `{e['handler_elf_va']}`.")
    add()
    add("ActivityManager.Update gọi `ActivateIfInactive`, `AwakeIfSuspended`, `IsActive`, "
        "`Process`, `IsComplete`, `HasFailed`, `Terminate`. ChangeGoal có phép ghi "
        "`PreviousGoal = CurrentGoal`, lời gọi `CurrentGoal.Suspend`, rồi ghi `CurrentGoal = arg1`; "
        "CFG/predicate riêng quyết định nhánh nào được đi. GetActivity đọc priority, inviolable level "
        "và kết quả CheckExecution; thứ tự so sánh chính xác được giữ bằng tên comparison helper trong phụ lục.")
    add("GoalComposite.Process ghi Status từ kết quả ProcessSubGoals. TriggerManager có method binding "
        "và lời gọi handler trong phụ lục, nhưng chưa chứng minh nối chúng với TriggerLogin/Monitor/Exception MVMP. "
        "Goal.HandleMessage có phép ghi `config = arg1.data`; chưa chứng minh cạnh từ các lệnh Tầng3 cụ thể tới phép ghi đó.")
    add()
    add("| Lệnh Tầng 3 | Exact literal trong bytecode | Liên kết 1-1 |")
    add("|---|---|---|")
    for n, row in enumerate(alignment):
        found = ", ".join(sorted({x["resource"] for x in row["literal_occurrences"]})) or "không tìm thấy exact literal"
        text = f"| `{row['command']}` | {found} | unresolved |"
        claim("deep_static/hotgirl_fsm_static.json", f"/layer3_command_evidence/{n}", row, text)
    add("Với AutoAI và sáu nhóm Goal/Trigger MVMP cụ thể, chưa có đủ bằng chứng để khẳng định "
        "điều kiện CheckExecution, enum state, ưu tiên queue hay primitive GameAPI/Structures của từng nhánh. "
        "Các hiệu ứng core MPK đã chứng minh ở trên không được tự áp vào lớp con MVMP. "
        "Bảng Tầng3 là exact literal inventory; chưa có liên kết 1–1 hoàn chỉnh.")
    add()
    add("## Structures và dữ liệu archive")
    add()
    summary = structures["structures_summary"]
    for key in ("prototype_count", "constant_strings_scanned", "literal_blocks", "struct_declarations", "unique_struct_names"):
        claim("deep_static/hotgirl_structures_and_data.json", "/structures_summary/"+key, summary[key],
              f"- Structures `{key}`: **{summary[key]}**.")
    add("Tất cả prototype được quét. KPlayer có hai khai báo riêng: CurrentExp tại `0x48c0`; "
        "TargetNpcIdx tính từ khai báo tại `0xb9ac`. Literal comment `0xB9A8C` được giữ như mâu thuẫn, "
        "không sửa thành offset có vẻ hợp lý. Hai khai báo không được gộp thành một type.")
    add("Bảng đầy đủ 26 layout/183 field (gồm KItem/KObj bổ sung) và 12 literal gốc nằm trong "
        "`reports/STRUCTURES_AND_RESOURCE_DATA.md`. Offset sử dụng x86 ILP32, pointer4, pack1 theo literal; "
        "không xác minh với host game chưa có.")
    add()
    add("| Struct | Kích thước | Trường và offset |")
    add("|---|---|---|")
    core = {"KNpc", "KPlayer", "KUiMsgSel", "SkilInfo", "ShopItem", "ListShopItem", "Trade",
            "KUiPlayerItem", "PROTO_HEADER", "TEAM_INVITE_ADD_SYNC", "CHAT_REV", "TASK_REV", "MAP"}
    for bi, block in enumerate(structures["literal_blocks"]):
        for li, layout in enumerate(block["declarations"]):
            if layout["name"] not in core:
                continue
            fields = layout.get("fields", [])
            visible = [f"`{f['name']}@{f.get('offset_hex', hex(f['offset']))}`"
                       for f in fields if not f["name"].startswith("_pad")]
            text = f"| `{layout['name']}` | `{layout['size_hex']}` | {', '.join(visible)} |"
            claim("deep_static/hotgirl_structures_and_data.json", f"/literal_blocks/{bi}/declarations/{li}", layout, text)
    add()
    add("| Tệp | Bytes | SHA-256 | Bản ghi/vai trò |")
    add("|---|---:|---|---|")
    for n, row in enumerate(structures["data_resources"]):
        name = row.get("name", row.get("resource_name", ""))
        counts = {k: row[k] for k in ("section_count", "assignment_count", "map_id_count",
                                      "npc_entry_count", "data_row_count", "column_count",
                                      "unique_task_ids") if k in row}
        text = f"| `{name}` | {row['bytes']} | `{row['sha256']}` | {json.dumps(counts, ensure_ascii=True)}; {row['role']} |"
        claim("deep_static/hotgirl_structures_and_data.json", f"/data_resources/{n}", row, text)
    add("Chi tiết encoding legacy và các key lỗi `5pt`/`8cy` tại section508 được giữ nguyên trong phụ lục; "
        "không đổi dữ liệu nguồn. Map catalog, NPC search catalog và task text là dữ liệu tĩnh.")
    add()
    add("## Record 0xfae4cc9b905e4a15")
    add()
    unknown = structures["unknown_resource"]
    claim("deep_static/hotgirl_structures_and_data.json", "/unknown_resource/candidate_count", unknown["candidate_count"],
          f"Đã kiểm **{unknown['candidate_count']}** tên ứng viên lấy từ string/loader bằng BLAKE2b-64(lowercase(name)).")
    claim("deep_static/hotgirl_structures_and_data.json", "/unknown_resource/candidate_match_count", unknown["candidate_match_count"],
          f"Số hash khớp: **{unknown['candidate_match_count']}**; chưa gán tên.")
    add("Word disassembly của record437byte có root13 lệnh và6 child rỗng. "
        "Dữ liệu CLOSURE/SETTABUP/RETURN chứng minh sáu phép gán sau, không cần chạy bytecode:")
    add()
    add("| Khóa trong upvalue0 | Child | Offset CLOSURE / SETTABUP |")
    add("|---|---|---|")
    for n, row in enumerate(mpk["unknown_record_static_assignments"]):
        text = f"| `{row['name']}` | `{row['child_offset']}` | `{row['closure_instruction_offset']:#x}` / `{row['assignment_instruction_offset']:#x}` |"
        claim("deep_static/hotgirl_mpk_native_disassembly.json", f"/unknown_record_static_assignments/{n}", row, text)
    add("Vai trò quan sát: stub cài helper rỗng. Đây không phải tên file đã xác minh.")
    add()
    add("## Danh sách C export mới")
    add()
    add("| ELF VA | Ghidra VA | Vai trò | File C |")
    add("|---|---|---|---|")
    for n, row in enumerate(manifest["functions"]):
        text = f"| `{row['elf_va']}` | `{row['ghidra_va']}` | {row['role']} | `{row['c_path']}` |"
        claim("deep_static/mvmp_executor_decompile_manifest.json", f"/functions/{n}", row, text)
    add("20/20 selected export thành công. Cả hai lần autoanalysis đạt trần180giây, "
        "vì vậy không suy ra whole-program analysis complete. C pseudocode là approximation; "
        "warning computed jump được giữ cùng source SHA-256.")
    add()
    add("## Kiểm chứng và tái tạo")
    add()
    add("```powershell")
    add(r".\.venv\Scripts\python.exe -B scripts/disasm_hotgirl_mvmp.py --self-test")
    add(r".\.venv\Scripts\python.exe -B scripts/validate_hotgirl_mvmp_and_fsm.py")
    add("```")
    add()
    add("Validator assert từng claim trong `deep_static/hotgirl_mvmp_report_claims.json`, "
        "digest ELF/C/resource/artifact, số stream/prototype/chunk, bảng địa chỉ PIC, host VA null, "
        "và before/after snapshot khi chạy self-test. Receipt ghi từng nhóm, từng kiểm tra và digest "
        "tất cả JSON/Markdown đầu ra ở `deep_static/hotgirl_mvmp_executor_validation.json`.")
    add("Receipt tự nó không nằm trong danh sách hash của chính nó để tránh vòng phụ thuộc. "
        "Pass xác nhận tính nhất quán của bằng chứng đã khai báo; không biến phần unresolved thành kết quả đã giải.")
    validation_path = DEEP / "hotgirl_mvmp_executor_validation.json"
    if validation_path.exists():
        prior = json.loads(validation_path.read_text(encoding="utf8"))
        assert prior["passed"] is True and prior["report_claim_count"] == len(claims)
        groups = dict(prior["group_check_counts"])
        from validate_hotgirl_mvmp_and_fsm import artifact_inventory
        # The inventory validator has two set checks and four checks per file.
        groups["artifact_digest_inventory"] = 2 + 4 * len(artifact_inventory())
        groups["report_validation_summary"] = 1
        validation_summary = {
            "passed": True, "check_count": sum(groups.values()),
            "group_check_counts": groups, "report_claim_count": len(claims),
        }
        add()
        add("### Tổng kết validator")
        add()
        add("Validator kiểm tra lại bảng tổng dưới đây trong cùng lượt tạo receipt cuối. "
            "Số kiểm tra lớn gồm kiểm tra từng tên ứng viên hash và từng trường dữ liệu, "
            "không biểu thị số hành vi game hay opcode đã phục hồi.")
        add(f"<!-- VALIDATOR_SUMMARY {json.dumps(validation_summary, ensure_ascii=True, sort_keys=True)} -->")
        add(f"Tổng: **{validation_summary['check_count']}** kiểm tra; "
            f"**{len(claims)}** claim; kết quả **PASS**.")
        add()
        add("| Validation group | Checks |")
        add("|---|---:|")
        for group, count in groups.items():
            add(f"| `{group}` | {count} |")
        add(f"| **Total** | **{validation_summary['check_count']}** |")
        add(f"| Report claims | {len(claims)} |")
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf8")
    save(DEEP / "hotgirl_mvmp_report_claims.json",
         {"schema": "hotgirl-report-claims-v1", "report_path": REPORT.relative_to(BASE).as_posix(),
          "claims": claims, "native_payload_execution": False})
    appendix = [
        "# GameAPI: trạng thái binding theo bytecode", "",
        f"Verified tuples: {bindings['verified_binding_count']}. Candidate root identifiers: {bindings['candidate_identifier_count']}.",
        "Executor0xd6c930 và28numericdispatch đã tìm thấy. Semantic instruction/dataflow chưa đủ để ghép type/pattern.",
        "Tất cả host_elf_va giữ null; 14 native callbacks ở libhotgirl được liệt kê riêng trong JSON và báo cáo chính.",
        "", "| Identifier | Prototype | String index | MVMP offset | C type/pattern/resolver |",
        "|---|---|---:|---|---|",
    ]
    for r in bindings["candidate_identifiers"]:
        appendix.append(f"| `{r['name']}` | `{r['prototype']}` | {r['string_index']} | `{r['mvmp_offset']:#x}` | unresolved |")
    (BASE / "reports/GAMEAPI_VERIFIED_BINDINGS.md").write_text("\n".join(appendix) + "\n", encoding="utf8")
    print(json.dumps({"report": str(REPORT), "claims": len(claims),
                      "streams": len(streams), "prototypes": total_protos}, indent=2))


if __name__ == "__main__":
    main()
