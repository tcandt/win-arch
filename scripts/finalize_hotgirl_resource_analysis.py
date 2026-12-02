"""Validate resource evidence and publish a digest-linked local provenance index."""
import collections
import hashlib
import json
import re
import struct
import sys

sys.dont_write_bytecode = True
from cryptography.exceptions import InvalidTag
from decode_hotgirl_resource_archive import unlock, hchacha20
from inspect_hotgirl_mpk_chunks import Chunk
from map_hotgirl_resource_names import name_hash
from resolve_hotgirl_pic import BASE, ELF, save


def load(name):
    return json.loads((BASE/"deep_static"/name).read_text(encoding="utf8"))


def main():
    im = ELF(BASE/"elf_copies/libhotgirl-x86.so")
    archive = load("hotgirl_embedded_archive.json")
    names = load("hotgirl_resource_name_map.json")
    tail = load("hotgirl_tail_cfg_provenance.json")
    fnv = load("hotgirl_fnv_supplement.json")
    bindings = load("hotgirl_lua_bindings.json")
    mpk = load("hotgirl_mpk_chunks.json")
    mvmp = load("hotgirl_mvmp_analysis.json")
    gameapi = load("hotgirl_gameapi_catalog.json")
    gameapi_verified = load("hotgirl_gameapi_bindings_verified.json")
    fsm = load("hotgirl_fsm_static.json")
    checks = []
    def check(label, predicate):
        checks.append({"check": label, "passed": bool(predicate)})
        if not predicate:
            raise ValueError(label)
    for doc in (archive, names, tail, fnv, bindings, mpk, mvmp, gameapi,
                gameapi_verified, fsm):
        check("artifact identity: "+doc.get("schema", doc.get("method", "JSON")), doc["artifact_sha256"] == im.sha)
    check("82 authenticated resource records", archive["record_count"] == 82 and all(
        r["metadata_authenticated"] and r["payload_authenticated"] for r in archive["records"]))
    check("exact archive geometry", archive["archive"]["body_bytes"]+176 == archive["archive"]["bytes"] == 3390233)
    expected = 0xebe208+64
    for r in archive["records"]:
        check("record %d file digest and length" % r["index"],
              hashlib.sha256((BASE/r["path"]).read_bytes()).hexdigest() == r["sha256"]
              and (BASE/r["path"]).stat().st_size == r["decoded_bytes"])
        check("record %d contiguous range" % r["index"], int(r["record_elf_va"], 16) == expected)
        expected = int(r["payload_end_exclusive"], 16)
    check("records stop exactly before footer", expected+112 == 0x11f9d21)
    check("23 MPK chunks exact", mpk["chunk_count"] == mpk["parsed_count"] == 23)
    check("56 MVMP resources exact", mvmp["resource_count"] == mvmp["parsed_exactly_count"] == 56)
    check("1095 MVMP prototypes and 16715 strings",
          sum(r["prototype_count"] for r in mvmp["resources"]) == 1095
          and mvmp["string_count"] == 16715 and mvmp["printable_utf8_count"] == 16701)
    check("MVMP parser regression checks passed",
          mvmp["self_test"]["passed"]
          and mvmp["self_test"]["resource_exact_boundary_checks"] == 56
          and mvmp["self_test"]["version_and_truncation_rejections"] == 112)
    check("GameAPI complete literal inventories",
          gameapi["root_identifier_count"] == len(gameapi["root_identifiers"]) == 241
          and gameapi["masked_pattern_count"] == len(gameapi["masked_pattern_literals"]) == 178
          and gameapi["function_pointer_type_occurrences"] == len(gameapi["function_pointer_type_literals"]) == 85
          and len(gameapi["cooccurring_api_method_groups"]) == 47)
    game_resource = next(r for r in mvmp["resources"] if r["name_hash_u64"] == gameapi["resource"]["name_hash_u64"])
    check("GameAPI decoded resource identity",
          gameapi["resource"]["mvmp_sha256"] == game_resource["decoded_sha256"]
          and gameapi["resource"]["bytes"] == game_resource["decoded_bytes"])
    constants = {(s["prototype"], s["string_index"], s["offset"], s["decoded_sha256"], s["text"])
                 for s in game_resource["strings"]}
    check("GameAPI catalog rows match decoded constants", all(
        (r["prototype"], r["string_index"], r["offset"], r["decoded_sha256"], r["text"]) in constants
        for key in ("root_identifiers", "masked_pattern_literals", "function_pointer_type_literals")
        for r in gameapi[key]))
    check("unresolved GameAPI handler addresses remain unknown", all(
        r["host_elf_va"] is None and r["libhotgirl_handler_elf_va"] is None
        for r in gameapi["root_identifiers"]))
    disasm_files = sorted(
        p for p in (BASE/"resource_disasm").glob("*.json")
        if not p.name.endswith(".mpk.json")
    )
    disasm_rows = [json.loads(p.read_text(encoding="utf8")) for p in disasm_files]
    check("56 structural MVMP disassemblies",
          len(disasm_rows) == 56 and all(r["status"] == "parsed_exactly" for r in disasm_rows)
          and sum(r["prototype_count"] for r in disasm_rows) == 1095)
    check("GameAPI verified binding artifact is conservative",
          gameapi_verified["verified_binding_count"] == 0
          and gameapi_verified["candidate_identifier_count"] == 241
          and all(r["host_elf_va"] is None and r["libhotgirl_handler_elf_va"] is None
                  for r in gameapi_verified["candidate_identifiers"]))
    check("FSM artifact retains unknown transition edges",
          fsm["transition_edges"] == [] and fsm["artifact_sha256"] == im.sha)
    check("all 51 PIC candidates accounted", tail["candidate_count"] == len(tail["candidates"]) == 51
          and sum(tail["candidate_status_counts"].values()) == 51)
    check("25 requested init slots accounted", tail["remaining_initializer_count"] == len(tail["remaining_initializers"]) == 25)
    check("all 25739 relocations enumerated", tail["relocations"]["all_rows_enumerated"] == 25739)
    check("14 application native callbacks", len(bindings["registrations"]) == 14)
    records = {int(r["name_hash_u64"], 16): r for r in archive["records"]}
    requests = []
    for name in ("lua/AutoAI.lua", "mpk/AutoAI.mpk", "lua/preloader.lua", "mpk/preloader.mpk",
                 "lua/GameAPI.lua", "mpk/GameAPI.mpk", "mpk/goals/TrainGoal.mpk",
                 "mpk/goals/BuildTreeGoal.mpk", "mpk/goals/TreeCollectGoal.mpk",
                 "mpk/goals/UpgradeSkillGoal.mpk", "mpk/triggers/TriggerLogin.mpk"):
        h = name_hash(name)
        rec = records.get(h)
        requests.append({"logical_name": name, "hash_u64": f"0x{h:016x}", "present": rec is not None,
                         "record": rec})
    check("embedded AutoAI and GameAPI names match", all(
        r["present"] == r["logical_name"].startswith("mpk/") for r in requests))
    # Authentication must fail before any downstream parse for changed data.
    try:
        unlock(bytes(32), bytes(24), bytes(16), b"changed")
    except InvalidTag:
        check("invalid AEAD rejects", True)
    else:
        check("invalid AEAD rejects", False)
    sample = next((BASE/r["path"]).read_bytes() for r in archive["records"]
                  if (BASE/r["path"]).read_bytes().startswith(b"\x10MPK"))
    for invalid in (sample[:-1], b"BAD!"+sample[4:]):
        try:
            Chunk(invalid).parse()
        except ValueError:
            check("invalid MPK rejects", True)
        else:
            check("invalid MPK rejects", False)
    sources = []
    for folder in ("decompiled_resources", "decompiled_resources_final"):
        for p in sorted((BASE/folder).glob("*/source/core_logic/*.c")):
            text = p.read_text(encoding="utf8")
            m = re.search(r"Address:\s*([0-9a-fA-F]+)", text)
            if not m:
                raise ValueError("missing C export address")
            ghidra_va = int(m[1], 16)
            sources.append({"path": str(p.relative_to(BASE)), "ghidra_va": hex(ghidra_va),
                            "elf_va": hex(ghidra_va-0x10000),
                            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                            "evidence_lines": [{"line": n, "text": line.strip()} for n, line in
                                enumerate(text.splitlines(), 1) if any(word in line for word in (
                                "FUN_006e996c", "FUN_006efede", "FUN_006f0254", "FUN_006ecfba",
                                "FUN_006ecf80", "binary_resource", "PTR_DAT_00eb68b8", "PTR_00eb68cc",
                                "FUN_006f6852", "FUN_0077cb14", "FUN_007865d1", "FUN_00749044",
                                "FUN_00749733", "FUN_00768e14", "FUN_006edaab", "FUN_006ee874",
                                "\"1.2.7\"", "param_1[0xb] = param_2", "param_1[0xc] = param_3"))]})
    check("exactly 20 new C functions within cap", len(sources) == len({s["elf_va"] for s in sources}) == 20)
    catalog_lines = [
        "# GameAPI: Full Static Identifier Catalog", "",
        "Source: `deep_static/hotgirl_gameapi_catalog.json`, schema `" + gameapi["schema"] + "`.",
        "ELF SHA-256: `" + im.sha + "`.", "",
        "All 241 root identifier literals are listed below. Groups are inferred from name tokens.",
        "Offsets refer to the decoded MVMP stream, not ELF virtual addresses.",
        "Every host/libhotgirl handler VA remains unknown; constant-pool adjacency does not prove binding.",
        "The JSON also preserves all 178 masked patterns, 85 function-pointer type occurrences,",
        "47 same-prototype groups, per-string digests, and neighboring candidates.", "",
        "| # | Identifier | Group (inferred) | Prototype | MVMP Offset | Host ELF VA | libhotgirl Handler ELF VA |",
        "|---:|---|---|---|---:|---|---|",
    ]
    for i, r in enumerate(gameapi["root_identifiers"], 1):
        catalog_lines.append(
            f"| {i} | `{r['text']}` | `{r['functional_group']}` | `{r['prototype']}` | "
            f"`{r['offset']:#x}` | Unknown | Unknown |")
    catalog_path = BASE/"reports/GAMEAPI_CONSTANT_CATALOG.md"
    catalog_path.write_text("\n".join(catalog_lines)+"\n", encoding="utf8")
    provenance = {
        "artifact_sha256": im.sha, "coordinate_system": "ELF VA, Ghidra VA = ELF VA + 0x10000",
        "native_payload_execution": False, "Lua_execution": False, "VM_execution": False,
        "tail_partition": [
            {"start": "0xeb9e01", "end_exclusive": "0xebe208", "bytes": 17415,
             "classification": "pre-archive globals/relocation-bearing bytes; not all roles resolved"},
            {"start": "0xebe208", "end_exclusive": "0x11f9d21", "bytes": 3390233,
             "classification": "authenticated encrypted embedded archive, 82 records"}],
        "resource_requests": requests, "source_C_exports": sources,
        "resource_backing_conclusion": "The local resource path uses a linked .data buffer, not filesystem/APK I/O; undefined weak symbols may select externally linked buffers, not proven external file reads.",
        "GameAPI_host_boundary": {
            "getbase_callback_elf": "0x68c3f2", "module_name": "libMyGame.so",
            "executeScript_callback_elf": "0x68d3f0",
            "lookup_expression": "return tonumber(using('GameAPI'):GetFunctionAddress('Execute_Script'))",
            "host_function_ELF_VA": None,
            "qualification": "Do not assign GameAPI pattern targets to libhotgirl addresses"},
        "GameAPI_literal_catalog": {
            "json_path": "deep_static/hotgirl_gameapi_catalog.json",
            "table_path": "reports/GAMEAPI_CONSTANT_CATALOG.md",
            "root_identifiers": 241, "masked_patterns": 178,
            "function_pointer_type_occurrences": 85, "same_prototype_groups": 47,
            "qualification": "Complete root identifier inventory; native handler mapping unresolved"},
        "constraints_observed": ["No src edits", "No build_exe.bat", "No payload/Lua/VM execution",
                                 "No AutoKHT-analysis writes", "No wa_emulate_slice",
                                 "Pure crypto/FNV arithmetic cross-checks in private local Unicorn only"],
        "artifact_digests": {},
        "report_digests": {},
    }
    for p in sorted((BASE/"deep_static").glob("hotgirl_*.json")):
        if p.name not in ("hotgirl_resource_analysis_provenance.json", "hotgirl_resource_analysis_validation.json"):
            provenance["artifact_digests"][p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
    for p in (BASE/"LAYER4_RESOURCE_AND_GAMEAPI_REPORT.md", catalog_path,
              BASE/"LAYER4_MVMP_AND_FSM_REPORT.md",
              BASE/"reports/GAMEAPI_VERIFIED_BINDINGS.md"):
        provenance["report_digests"][str(p.relative_to(BASE))] = hashlib.sha256(p.read_bytes()).hexdigest()
    save(BASE/"deep_static/hotgirl_resource_analysis_provenance.json", provenance)
    save(BASE/"deep_static/hotgirl_resource_analysis_validation.json",
         {"artifact_sha256": im.sha, "passed": all(c["passed"] for c in checks),
          "check_count": len(checks), "checks": checks, "native_payload_execution": False})
    print(json.dumps({"passed": True, "check_count": len(checks), "new_C_exports": len(sources),
                      "mapped_resources": names["matched_count"],
                      "request_names": [{k: v for k, v in r.items() if k != "record"} for r in requests]}, indent=2))


if __name__ == "__main__":
    main()
