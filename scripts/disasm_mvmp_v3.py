"""Offline Phase 3 evidence publisher. Does not interpret or execute VM programs.

Only reviewed parser/header functions are reused. Legacy main entry points are
never invoked. Every output is create-only beneath the independent Phase 3 tree.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import decode_hotgirl_mvmp_instructions as decoder
from resolve_hotgirl_pic import ELF
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "workspace/Mobot-layer4-analysis"
OUT = BASE / "mvmp_v3_isa"
EXPECTED = decoder.ARTIFACT_SHA256
GOT = 0xEA78F0
EXTRA_NATIVE = [0x527CAC, 0x5281AC, 0x528262, 0x528476, 0x52850E,
                0x5292EA, 0x5295FA, 0x77A46C, 0x6D996C, 0x6D8185,
                0x6E0254, 0x6DFEDE, 0xD8EFBF, 0xD8F22F, 0xD8F0AC,
                0xD8F34A, 0xD551D4, 0xD40D89, 0xD41596, 0xD4FB11]
SAFE_EXTRA_KEYS = {
    "HandleMessage", "Update", "SendBroadcastJson", "SendActivityLog", "SendGameStatus",
    "taskQueue", "InsertTaskQueue", "UpdateTaskQueue", "GetActiveGoal", "config",
    "id", "check", "TrainPos", "SellItemTab", "listFriend", "switchTab",
    "mapId", "list", "login.apk", "PreloadJava.init", "hg_activate_ghost",
    "blacklist_monster", "hctn_monster", "item_sell", "tp_store",
}


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def publish(path, value):
    path = Path(path).resolve()
    if not path.is_relative_to(OUT.resolve()):
        raise ValueError("Write outside Phase 3 refused")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        if isinstance(value, str):
            stream.write(value)
        else:
            json.dump(value, stream, indent=2, ensure_ascii=True, allow_nan=False)
            stream.write("\n")


def ref(path):
    path = Path(path)
    return {"path": str(path.relative_to(ROOT)), "sha256": sha(path),
            "bytes": path.stat().st_size}


def checked_tables(image):
    if image.sha != EXPECTED:
        raise ValueError("Wrong selected target")
    dispatch = image.read_file(0x9624C, 112)
    widths = image.read_file(0x97AED, 28)
    observed = [hex((GOT + item[0]) & 0xFFFFFFFF)
                for item in struct.iter_unpack("<i", dispatch)]
    if observed != decoder.HANDLERS or list(widths) != decoder.ARITIES:
        raise ValueError("Native table comparison failed")
    return decoder.verify_native_tables()


def native_evidence(image):
    previous = read(BASE / "deep_static/mvmp_executor_decompile_manifest.json")
    old_native = read(BASE / "deep_static/hotgirl_mvmp_executor_static.json")
    with image.path.open("rb") as stream:
        entries = ELFFile(stream).get_dwarf_info().EH_CFI_entries()
    fdes = {int(e["initial_location"]): int(e["address_range"])
            for e in entries if isinstance(e, FDE)}
    requested = {int(row["elf_va"], 16) for row in previous["functions"]}
    requested.update(EXTRA_NATIVE)
    rows, missing = [], []
    for start in sorted(requested):
        if start not in fdes:
            missing.append({"elf_va": hex(start), "reason": "no exact FDE entry"})
            continue
        size = fdes[start]
        raw = image.read_file(start, size)
        insns = list(image.decoder.disasm(raw, start))
        consumed = sum(i.size for i in insns)
        text = "\n".join(
            f"{i.address:08x}  {i.bytes.hex():32} {i.mnemonic:8} {i.op_str}" for i in insns) + "\n"
        path = OUT / "asm" / f"{start:08x}.asm"
        publish(path, text)
        section = image.section(start)
        rows.append({
            "elf_va": hex(start), "ghidra_va": hex(start + 0x10000),
            "end_exclusive_elf_va": hex(start + size), "FDE_address_range": size,
            "file_offset": section["offset"] + start - section["addr"],
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "decoded_instructions": len(insns), "decoded_bytes": consumed,
            "undecoded_tail_bytes": size - consumed,
            "assembly": ref(path),
            "limitation": "Exact FDE extent; linear decode does not prove reachability.",
            "direct_calls": [{"site_elf_va": hex(i.address), "target_elf_va": hex(i.operands[0].imm)}
                             for i in insns if i.mnemonic == "call" and
                             i.operands and i.operands[0].type == 2],
        })
    reused = []
    for row in previous["functions"]:
        path = Path(row["c_path"])
        if sha(path) != row["c_sha256"]:
            raise ValueError("Prior C export digest changed")
        reused.append({
            "elf_va": row["elf_va"], "ghidra_va": row["ghidra_va"],
            "role": row["role"], "c": ref(path),
            "warnings": row.get("decompiler_warning_comments", []),
            "source_equivalence": "unknown", "reexported": False,
        })
    receipt_path = OUT / "decompiled/native_helpers/phase3_adapter_receipt.json"
    receipt = read(receipt_path)
    batch_dir = Path(receipt["adapter_result"]["report"]).parent
    selected = read(batch_dir / "source/index.json")
    new_C = []
    for row in selected["functions"]:
        if row.get("status") != "exported":
            continue
        path = batch_dir / "source" / row["file"]
        text = path.read_text(encoding="utf-8")
        new_C.append({"elf_va": hex(int(row["address"], 16) - 0x10000),
                      "ghidra_va": "0x" + row["address"],
                      "c": ref(path),
                      "warnings": re.findall(r"/\*\s*WARNING:.*?\*/", text, re.S),
                      "source_equivalence": "unknown"})
    if len(new_C) != 8:
        raise ValueError("Eight selected helper exports must be independently retained")
    batch = {
        "selected_index": ref(batch_dir / "source/index.json"),
        "selected_inventory": {k: selected[k] for k in (
            "attempted", "emitted", "failed", "unattempted", "complete_for_selected_inventory")},
        "new_C": new_C, "receipt": ref(receipt_path),
        "whole_process_timed_out": receipt["adapter_result"].get("timed_out", False),
        "autoanalysis_timeout_observed": "Analysis timed out at 5 seconds" in
            (batch_dir / "stdout.log").read_text(encoding="utf-8", errors="replace"),
        "interpretation": "Selected exports completed before post-script analysis/cleanup timeout; no whole-analysis success claim.",
        "rerun_performed": False,
    }
    publish(OUT / "evidence/new_ghidra_batch_inventory.json", batch)
    publish(OUT / "evidence/native_manifest.json",
            {"target_sha256": image.sha, "exact_fde_functions": rows,
             "missing_exact_fdes": missing, "prior_C_reused": reused,
             "new_C_batch": batch,
             "historical_export_manifest": ref(BASE / "deep_static/mvmp_executor_decompile_manifest.json"),
             "target_execution": False})
    anchors = decoder.byte_anchors()
    extra_ranges = [
        ("op13_state_prefix_not_whole_semantics", 0xD6EF0A, 35),
        ("op15_entry", 0xD6ECD2, 144),
        ("op15_decode_dest", 0xD78AEE, 284),
        ("op15_typed_subdispatch", 0xD78C0A, 63),
        ("op15_nil", 0xD78C30, 25),
        ("op15_boolean_literals", 0xD78E2F, 55),
        ("op15_float_literal", 0xD78E02, 45),
        ("op15_integer64_literal", 0xD78DAB, 87),
        ("op15_shared_exit", 0xD7BBBB, 64),
        ("op15_helper_exit", 0xD840EA, 16),
    ]
    for label, va, length in extra_ranges:
        raw = image.read_file(va, length)
        anchors.append({"id": label, "elf_va": hex(va), "ghidra_va": hex(va + 0x10000),
                        "bytes_hex": raw.hex(), "bytes": len(raw),
                        "sha256": hashlib.sha256(raw).hexdigest()})
    publish(OUT / "evidence/native_byte_anchors.json", anchors)
    subtable = GOT - 0xE10B54
    subdispatch = [{"type_id": i, "slot_elf_va": hex(subtable + 4*i),
                    "handler_elf_va": hex((GOT + disp[0]) & 0xFFFFFFFF)}
                   for i, disp in enumerate(struct.iter_unpack("<i", image.read_file(subtable, 32)))]
    publish(OUT / "evidence/opcode15_native_review.json", {
        "opcode": 15, "entry_elf_va": "0xd6ecd2",
        "type_dispatch_elf_va": "0xd78c2e", "table_elf_va": hex(subtable),
        "table_bytes_hex": image.read_file(subtable, 32).hex(), "entries": subdispatch,
        "observed_subpaths": {
            "0": "write TValue tag=0 at local slot B (nil path)",
            "1": "numeric operand conversion and further guarded paths, incomplete",
            "2": "calls 0xd8efbf with type code; reads result at Lua top into B; helper reviewed separately",
            "3": "write payload=1 and TValue tag=2",
            "4": "write payload=0 and TValue tag=2",
            "5": "numeric/cache path, unresolved source indexing/semantics",
            "6": "convert double slot A to integer64, store auxiliary high word, TValue tag=0x15",
            "7": "copy double slot A to destination B, TValue tag=5",
        },
        "state_and_pc": "normal literal paths join 0xd7bbbb; helper path stores marker15 and joins 0xd840ea",
        "helper_C": next(row for row in new_C if row["elf_va"] == "0xd8efbf"),
        "helper_observation": "Type2 reads proto+0xc pointer/length; type5 delegates numeric slot to helper 0xd90052. Do not infer string identity from numeric slot.",
        "complete_handler_semantics": False,
        "fallthrough_decoder_enabled": False,
        "reason": "String/object and cache paths plus state merge not proved for all operands.",
    })
    layout = {
        "target_sha256": image.sha, "coordinates": "ELF VA bias 0; Ghidra VA = ELF VA + 0x10000",
        "executor_elf_va": "0xd6c930", "executor_ghidra_va": "0xd7c930",
        "executor_FDE": next(r for r in rows if r["elf_va"] == "0xd6c930"),
        "deserializer_elf_va": "0xd6985d",
        "ordinary_Lua_Proto_allocator_elf_va": "0xd45eda",
        "layout_kind": "MVMP userdata; distinct from ordinary Lua Proto",
        "layout": old_native["prototype_layout"],
        "load_execute_path": old_native["proven_call_path"],
        "hook": old_native["execution_architecture"],
        "negative_anchor": {
            "0xea78f0": "GOT base, not an instruction handler table",
            "typed_value_table": "0x96124", "typed_value_dispatch": "0xd6abed",
            "MVMP_instruction_table": "0x9624c", "MVMP_dispatch": "0xd6e4fc",
            "ordinary_Lua_table": "0x95df0", "ordinary_dispatch": "0xd548db"},
        "source": ref(BASE / "deep_static/hotgirl_mvmp_executor_static.json"),
        "native_manifest": "evidence/native_manifest.json",
    }
    publish(OUT / "evidence/vm_entry_and_proto_layout.json", layout)
    return rows, reused


def build_isa(image):
    tables = checked_tables(image)
    partial = {row["opcode"]: row for row in decoder.handler_semantics()}
    rows = []
    for op, (width, handler) in enumerate(zip(decoder.ARITIES, decoder.HANDLERS)):
        semantics = partial.get(op)
        rows.append({
            "opcode_id": op, "handler_elf_va": handler,
            "handler_ghidra_va": hex(int(handler, 16) + 0x10000),
            "jump_table_slot_va": hex(0x9624C + 4*op),
            "format": "typed_slots", "base_slot_count": width,
            "slot_count_formula": ("3+((flags>>4)&1)" if op == 13 else
                                   "2|((flags>>5)&1)" if op == 23 else str(width)),
            "mnemonic": {0: "COPY_TVALUE_GUARDED", 1: "LOAD_LITERAL_GUARDED",
                         14: "COPY_LOCAL_GUARDED"}.get(op),
            "dispatch_evidence_status": "VERIFIED_ASM",
            "evidence_status": "UNVERIFIED_OBFUSCATED",
            "semantic_scope": "partial guarded paths only" if semantics else "unresolved",
            "exact_semantics": semantics,
            "complete_opcode_semantics": False,
            "partial_semantics_evidence_status": "VERIFIED_ASM" if semantics else None,
        })
    rows[13]["exact_semantics"] = {
        "prefix": "if proto[0x78] != 0: state_at_esp_1c ^= pair_map[pc]",
        "proof": ["0xd6ef0a", "0xd6ef21", "0xd6ef24"],
        "continuation": "0xd70242/0xd70246; remaining operand handling unresolved",
        "not_a_complete_NOP": True,
    }
    rows[15]["exact_semantics"] = {
        "partial_typed_literal_paths": "See evidence/opcode15_native_review.json",
        "proof": ["0xd78c2e", "0xd78c30", "0xd78e2f", "0xd78e45", "0xd78e02"],
    }
    value = {
        "schema": "mvmp-v3-typed-slot-isa-partial-v1", "target_sha256": EXPECTED,
        "instruction_word_bits": None, "OP_A_B_C_Bx_sBx_Ax_bit_positions": None,
        "RK_flag": None,
        "format_evidence": "Variable typed slot sequence, not a fixed-width Lua instruction word.",
        "pc_indexing": "1-based runtime slot PC; serialized indices and byte offsets are separate",
        "opcode_formula": "(raw_integer_slot - (effective_state % modulus)) % modulus",
        "modulus": "28 if flags&64 else 24",
        "operand_j_formula": "numeric_slot[pc+j] - (K(u32(state+0x1eef*j)) & 0xfffff)",
        "no_K_formula": "numeric_slot[pc+j] - (u32((j+1)*state+0x1eef*j) & 0xfffff)",
        "operand_formula_scope": "Numeric transforms only; not all operands are local registers/constants.",
        "type_formula": "parser_tag[pc+j] ^ ((effective_state >> (8+j)) & 255)",
        "normalization": {
            "flags8": "reverse serialized slots/strings/line arrays",
            "pair_and_type_seed": "field74 BEFORE N transform",
            "N": "sum(u32(rol32(word_i^field3c,[7,11,17,23][i])+old_field74)) mod 2^32",
        },
        "initial_state_and_operand_evidence":
            read(BASE / "deep_static/hotgirl_mvmp_instruction_evidence.json")["native_facts"]["initial_state"],
        "native_tables": tables, "opcodes": rows,
        "complete_ISA_verified": False,
        "warning": "Dispatch identity is verified for 28 slots; it is not full opcode semantic coverage.",
    }
    publish(OUT / "evidence/mvmp_v3_isa_table.json", value)
    return value


def inventory_and_disassemble(isa):
    analysis = read(BASE / "deep_static/hotgirl_mvmp_analysis.json")
    mapping = read(BASE / "deep_static/hotgirl_resource_name_map.json")["mappings"]
    names = {row["name_hash_u64"]: row for row in mapping}
    resource_data = {row["name_hash_u64"]: row for row in analysis["resources"]}
    keys = set(read(BASE / "layer4_evidence/contract_hit_index.json")["by_keyword"])
    keys.update(SAFE_EXTRA_KEYS)
    index = {key: [] for key in sorted(keys)}
    manifests, prototypes, header_hist, frontier_hist = [], [], Counter(), Counter()
    bounds, resource_totals = [], []
    total_slots = admitted_slots = headers = admitted = strings = 0
    observed_opcodes = set()
    for name_hash, path, raw in decoder.source_streams():
        source = resource_data[name_hash]
        naming = names[name_hash]
        module = naming["resource_names"][0]
        constant_map = {}
        for string in source["strings"]:
            strings += 1
            if string.get("text") in keys:
                constant_map.setdefault(string["prototype"], []).append(string)
        parsed = decoder.parse_stream(raw)
        lines = [
            f"; resource_name={module} name_hash={name_hash}",
            f"; record_elf_va={naming['record_elf_va']} stream_sha256={hashlib.sha256(raw).hexdigest()}",
            "; Partial static instruction-header listing. No VM register values are evaluated.",
            "; pc_index is ONE-BASED SLOT index; byte_offset is in the decoded stream.",
            "; A stopped frontier is not a verified semantic instruction.",
            "; Strings outside the contract-key allowlist are represented only by digests.",
        ]
        r_admitted, r_headers, r_slots = 0, 0, 0
        for proto in parsed:
            normalized = decoder.normalize_proto(proto)
            transform = decoder.decode_n_transform(normalized)
            walk = decoder.boundary_walk(normalized, transform)
            stack = int(decoder.as_number(proto["scalar_fields"][3]) or 0) & 0x7FFFFFFF
            location = {"resource_name": module, "name_hash_u64": name_hash,
                        "record_elf_va": naming["record_elf_va"], "proto_path": proto["path"]}
            lines.extend(["", f".proto {proto['path']} stream_byte_offset=0x{proto['start']:x} "
                          f"slot_count={proto['instruction_value_count']} stack_field={stack}"])
            for constant in constant_map.get(proto["path"], []):
                lines.append(f"  .string serialized_index={constant['string_index']} "
                             f"byte_offset=0x{constant['offset']:x} "
                             f"contract_key={json.dumps(constant['text'])} ; CONSTANT_ONLY")
                index[constant["text"]].append({
                    **location, "string_index": constant["string_index"],
                    "runtime_string_index_after_reversal": constant["index_after_serialized_reversal"],
                    "byte_offset": constant["offset"], "decoded_sha256": constant["decoded_sha256"],
                    "classification": "CONSTANT_ONLY_UNRESOLVED",
                    "READ_KEY": False, "WRITE_KEY": False, "DEAD_OR_CONSTANT_ONLY": None,
                    "full_instruction_coverage": False,
                    "reason": "Pool identity proved; consuming operand/handler path not proved.",
                })
            covered = 0
            for header in walk["instructions"]:
                decoder.attach_stream_sources(header, raw)
                if header["status"] != "header_decoded":
                    lines.append(f"  .frontier {json.dumps(header, ensure_ascii=True)}")
                    continue
                headers += 1
                r_headers += 1
                opcode = header["opcode"]
                header_hist[opcode] += 1
                observed_opcodes.add(opcode)
                operation = header.get("proven_operation")
                entry = {**location, "pc_index": header["pc"],
                         "byte_offset": header["raw_value_source_offset"],
                         "opcode_id": opcode, "handler_elf_va": header["handler"],
                         "header": header, "semantic_operation": operation,
                         "semantic_path_verified": operation is not None}
                prototypes.append(entry)
                if operation:
                    admitted += 1
                    r_admitted += 1
                    covered += header["arity_including_opcode"]
                    for role in ("source_slot_1based", "slot_1based"):
                        value = operation.get(role)
                        if value is not None:
                            bounds.append({**location, "pc_index": header["pc"], "role": role,
                                           "slot_1based": value, "declared_stack_field": stack,
                                           "within_declared_field": 1 <= value <= stack,
                                           "authority": "bounded path operand; native local bound may include scratch slots"})
                operands = [{k: operand.get(k) for k in ("ordinal", "decoded_type_tag", "numeric_transform")}
                            for operand in header["operands"]]
                lines.append(
                    f"  S_{header['pc']:05d}: byte_offset=0x{header['raw_value_source_offset']:x} "
                    f"OP{opcode:02d} width={header['arity_including_opcode']} "
                    f"operands={json.dumps(operands)}")
                lines.append("    ; " + (json.dumps(operation) if operation else
                                        "SEMANTICS/STATE UNRESOLVED; STOP, no inferred successor label"))
            frontier_hist[walk["status"]] += 1
            last = walk["instructions"][-1] if walk["instructions"] else {}
            lines.append(f"  .stop pc_index={walk.get('stop_pc')} reason={walk['status']} "
                         f"unresolved_elf_va={walk.get('unresolved_site', walk.get('handler'))}")
            lines.append(f"  .unresolved_slots {proto['instruction_value_count'] - covered} "
                         "; no fake instruction boundaries")
            total_slots += proto["instruction_value_count"]
            r_slots += proto["instruction_value_count"]
            admitted_slots += covered
        outpath = OUT / "disasm" / f"{name_hash[2:]}.txt"
        publish(outpath, "\n".join(lines) + "\n")
        manifests.append({**naming, "decoded_stream_sha256": hashlib.sha256(raw).hexdigest(),
                          "input": ref(path), "listing": ref(outpath),
                          "prototype_count": len(parsed), "header_count": r_headers,
                          "admitted_guarded_instructions": r_admitted, "flat_slot_count": r_slots})
        resource_totals.append({"resource_name": module, "prototype_count": len(parsed),
                                "header_count": r_headers, "admitted_guarded_instructions": r_admitted})
    if len(manifests) != 56 or sum(row["prototype_count"] for row in manifests) != 1095 or strings != 16715:
        raise ValueError("Resource/prototype/string inventory differs")
    publish(OUT / "evidence/resource_manifest.json", manifests)
    publish(OUT / "evidence/bounded_instruction_headers.json", {
        "coordinate_system": "1-based slot PC and decoded-stream byte offset",
        "VM_register_execution": False, "rows": prototypes})
    failures = [row for row in bounds if not row["within_declared_field"]]
    metrics = {
        "resource_files": 56, "prototypes": 1095, "constant_strings": strings,
        "parse_errors": [], "flat_typed_slots": total_slots,
        "decoded_boundary_headers": headers, "admitted_guarded_instructions": admitted,
        "admitted_flat_slots": admitted_slots,
        "admitted_flat_slot_fraction": admitted_slots / total_slots,
        "opcode_header_histogram": dict(sorted(header_hist.items())),
        "frontier_stop_histogram": dict(frontier_hist), "per_resource": resource_totals,
        "metrics": {
            "opcode_coverage": {
                "known_dispatch_slots": 28, "fully_verified_semantic_opcodes": 0,
                "observed_at_proven_boundaries": sorted(observed_opcodes),
                "guarded_semantic_headers": admitted, "boundary_headers": headers,
                "guarded_fraction_of_observed_headers": admitted / headers,
                "whole_corpus_instruction_count": None,
                "whole_corpus_semantic_coverage_percent": None,
                "status": "PARTIAL; unproven state prevents a total-instruction denominator"},
            "K_index_bounds": {
                "status": "NOT_EVALUATED", "checked": 0, "violations": None,
                "reason": "No verified generic LOADK/RK model; K extension is operand transform, not constant pool."},
            "register_bounds": {
                "status": "PARTIAL_MODEL_CHECK", "checked_operands": len(bounds),
                "against_declared_stack_field_failures": len(failures),
                "failures": failures,
                "whole_corpus_violations": None,
                "reason": "One-based local/pseudo slots differ from stock Lua registers; whole corpus unresolved."},
            "jump_targets": {"status": "NOT_EVALUATED", "checked": 0, "violations": None,
                             "reason": "No proven complete branch handler or relative sBx format."},
            "prototype_termination": {
                "status": "NOT_EVALUATED", "proved_terminating_prototypes": 0,
                "violations": None, "reason": "No complete RETURN/TAILCALL paths reconstructed."}},
        "ISA_acceptance_gate_passed": False,
        "not_an_execution_test": True,
    }
    publish(OUT / "evidence/isa_validation_metrics.json", metrics)
    publish(OUT / "evidence/mvmp_key_dataflow_index.json", {
        "keyword_count": len(index), "by_keyword": index,
        "verified_READ_KEY_count": 0, "verified_WRITE_KEY_count": 0,
        "dead_key_claims": 0,
        "classification": "CONSTANT_ONLY_UNRESOLVED is not DEAD; partial decoding cannot prove absence.",
        "no_contract_promotion_from_pool_matches": True})
    return metrics, manifests, index, prototypes


def self_test():
    result = decoder.self_test()
    rejected = []
    _, _, raw = decoder.source_streams()[0]
    try:
        decoder.parse_stream(raw[:-1])
    except decoder.ParseError:
        rejected.append("truncated_mvmp_stream")
    if not rejected:
        raise ValueError("Truncation negative control failed")
    image = ELF(BASE / "elf_copies/libhotgirl-x86.so")
    observed = image.read_file(0x9624C, 112)
    corrupt = bytearray(observed)
    corrupt[0] ^= 1
    wrong = [hex((GOT + x[0]) & 0xFFFFFFFF) for x in struct.iter_unpack("<i", corrupt)]
    if wrong == decoder.HANDLERS:
        raise ValueError("Dispatch mutation negative control failed")
    rejected.append("single_byte_dispatch_mutation")
    if decoder.ARITIES == [1] * 28:
        raise ValueError("Wrong arity negative control failed")
    rejected.append("uniform_width_not_native")
    return {"decoder_self_test": result, "negative_controls_rejected": rejected,
            "runtime_VM_execution": False}


def write_reports(metrics, manifests, index, headers, isa):
    original = BASE / "L3_L4_CONTRACT_MATRIX.md"
    original_rows = []
    for line in original.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 6 and cells[0].isdigit():
            original_rows.append(cells)
    if len(original_rows) != 15:
        raise ValueError("Expected fifteen original contract rows")
    matrix = [
        "# Ma trận hợp đồng L3 ↔ L4 V2",
        "",
        "Ngày 2026-12-02. PC RVA = VA - 0x00400000; Android ELF VA bias 0; "
        "Ghidra VA = ELF VA + 0x10000. Không đổi verdict chỉ nhờ pool match.",
        "",
        f"Nguồn V1: `../L3_L4_CONTRACT_MATRIX.md`, SHA-256 `{sha(original)}`.",
        "V2 bổ sung dispatcher/typed-slot ISA và frontier cụ thể; chưa có data-flow key/call "
        "đủ để nâng 13 hợp đồng semantic. #13 là mismatch tài liệu, không phải lỗi binary.",
        "",
        "| # | Hợp đồng | PC VA | Android ELF VA / resource | V1 → V2 | Bằng chứng / giới hạn |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for number, name, pc, android, status, detail in original_rows:
        matrix.append(f"| {number} | {name} | {pc} | {android} | "
                      f"{status} → {status} | {detail} |")
    matrix += [
        "", "## Bằng chứng mới và điều kiện còn thiếu", "",
        "- `evidence/vm_entry_and_proto_layout.json`: parser `0xd6985d`, executor `0xd6c930`, "
        "hook `0xd54bbd`, bảng MVMP `0x9624c`.",
        "- `evidence/mvmp_key_dataflow_index.json`: mọi keyword được kiểm kê, "
        "`READ_KEY=0`, `WRITE_KEY=0` trong miền được chứng minh; không kết luận key chết.",
        "- `evidence/bounded_instruction_headers.json`: nối resource, record ELF VA, "
        "proto_path, slot PC và byte offset của từng header đã đọc.",
        "- #1/#2: chưa có đường hoàn chỉnh HandleMessage → ACTI → scheduler/factory; "
        "không gán 2018/2100 hay bốn lỗ ID theo tên constant.",
        "- #3–#9: chưa chứng minh operand consumer cho unit, element schema, "
        "nRadius, nSliver, bStop hoặc mảng rỗng. Không tạo CONTRACT_MISMATCH giả.",
        "- #10: PluginTab/TPStoreTab/attribute và bốn bảng JSON vẫn cần consumer data-flow.",
        "- #11/#12: chưa có producer path đủ để phân biệt absent-vs-false hoặc nesting/empty-array.",
        "- #15: không có chuỗi chứng minh bổ sung Entry1 → PreloadJava.init → hg_activate_ghost.",
        "", "## Frontier cho các prototype trọng yếu", "",
        "| Resource | Prototype | Slot PC | Opcode | Handler ELF VA | Byte offset stream | Trạng thái |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    priority = ("AutoAI", "ActivityDefine", "TrainGoal", "NhiemVuSuMonGoal", "BuildTreeGoal",
                "GoalCommon", "NhiemVuPhuGoal", "TradeRevGoal", "TradeSendGoal",
                "TreeCollectGoal", "TrongHatGiongGoal", "UpgradeSkillGoal", "GiftCodeGoal",
                "TriggerUtil", "TriggerLogin", "SwitchAccGoal", "FollowGoal", "GameAPI")
    last_by_proto = {}
    for header in headers:
        last_by_proto[(header["resource_name"], header["proto_path"])] = header
    frontier_rows = []
    for (module, proto), row in last_by_proto.items():
        if any(p in module for p in priority):
            frontier_rows.append({k: row[k] for k in (
                "resource_name", "record_elf_va", "proto_path", "pc_index", "byte_offset",
                "opcode_id", "handler_elf_va", "semantic_path_verified")})
            if proto in ("root", "root.61", "root.18", "root.20"):
                matrix.append(f"| {module} | {proto} | {row['pc_index']} | {row['opcode_id']} | "
                              f"{row['handler_elf_va']} | 0x{row['byte_offset']:x} | "
                              "UNVERIFIED_OBFUSCATED |")
    publish(OUT / "evidence/contract_frontiers.json", frontier_rows)
    publish(OUT / "L3_L4_CONTRACT_MATRIX_V2.md", "\n".join(matrix) + "\n")
    audit = read(OUT / "evidence/prior_drift_triage.json")
    spec = [
        "# MVMP v3: VM, ISA và giới hạn bằng chứng", "",
        "Ngày 2026-12-02. Phân tích tĩnh; không chạy native/Lua/MVMP, emulation, ADB hay mạng.",
        f"Đối tượng `libhotgirl-x86.so`, SHA-256 `{EXPECTED}`.",
        "",
        "## Kết quả kiểm toán baseline", "",
        f"- Có {audit['current_delta_count']} tệp lệch baseline lịch sử. "
        "112 resource_disasm, 3 deep_static, 2 reports, 1 ở root; chỉ JSON/TXT/MD.",
        "- Mtime: 116 sau báo cáo L4, 2 giữa baseline và báo cáo; 115 đã thay đổi tiếp "
        "so với hash after được giữ trong validation Đợt 2.",
        "- Không có payload lệch/mất. Mtime không xác định tác giả ghi; không đủ bằng chứng "
        "kết luận script Đợt 2 đã ghi đè. AST write-site chỉ là ứng viên writer.",
        "- Không chạy main của script cũ. Snapshot độc lập `baseline_phase3.json` giữ 2.509 tệp; "
        "bảng hash lịch sử và báo cáo cũ được giữ nguyên.",
        "",
        "## Load → execute", "",
        "```mermaid",
        "flowchart LR",
        '  A["0x527cac AutoAI init"] --> B["0x77a46c resource lookup"]',
        '  B --> C["0x6d996c archive lookup"]',
        '  D["0xd673bd MVMP loader"] --> E["0xd6985d parse userdata"]',
        '  D --> F["LClosure + ordinary Proto"]',
        '  D --> H["0xd682db install hook"]',
        '  H --> I["0xd5152f → global 0x11ff960"]',
        '  F --> J["ordinary executor 0xd527bc"]',
        '  J --> K["0xd54bbd conditional hook call"]',
        '  K --> L["MVMP executor 0xd6c930"]',
        "```",
        "",
        "Các cạnh init/resource là neo lịch sử cần đối chiếu callsite; diagram không tự "
        "chứng minh cạnh archive→MVMP loader còn thiếu. Chuỗi hook có callsite cụ thể trong "
        "`evidence/vm_entry_and_proto_layout.json`. Parser tạo userdata MVMP riêng, "
        "không phải layout Proto Lua chuẩn. FDE executor: `[0xd6c930,0xd8eb4b)`.",
        "",
        "## Hệ tọa độ và cấu trúc dữ liệu", "",
        "- Native dùng ELF VA bias0; C của executor ghi Ghidra `0xd7c930`.",
        "- Bytecode dùng `(resource_name, record_elf_va, proto_path, pc_index, byte_offset)`. "
        "`pc_index` là slot bắt đầu từ 1; byte_offset thuộc stream sau giải nén, "
        "không cộng thẳng vào địa chỉ archive.",
        "- Layout đầy đủ và anchor write nằm trong `evidence/vm_entry_and_proto_layout.json`.",
        "",
        "| Offset userdata | Dữ kiện quan sát |",
        "| --- | --- |",
        "| +0x00 | Magic 0x4d564d50 |",
        "| +0x04/+0x08/+0x0c | Numeric slots / type bytes / auxiliary pointer-length slots |",
        "| +0x10 | Số flat slot, gồm opcode và operand |",
        "| +0x14/+0x18/+0x1c | Parameter/vararg fields; chi tiết trong layout JSON |",
        "| +0x38 | Stack bound field, mask 0x7fffffff và cap 0xff0 |",
        "| +0x3c/+0x40/+0x44 | Seed và multiplier/addend L |",
        "| +0x48/+0x49/+0x54 | K transform count / tags / arguments, không phải constant pool Lua |",
        "| +0x74/+0x78 | State seed / decoded pair map |",
        "| +0x7c/+0x80 | String table / count |",
        "| +0x84/+0x88/+0x8c | Child userdata / count / registry ref |",
        "| +0x98/+0x9c/+0xa0/+0xa4 | Flags / line map / integer cache / auxiliary cache |",
        "",
        "## Instruction encoding", "",
        "Không có bằng chứng cho word 32-bit OP/A/B/C/Bx/sBx/Ax hay cờ RK chuẩn Lua. "
        "MVMP dùng flat typed slots với độ rộng phụ thuộc opcode:",
        "",
        "```text",
        "m = 28 if flags & 64 else 24",
        "opcode = (raw_integer_slot - (effective_state % m)) % m",
        "operand_tag[j] = parser_tag[pc+j] XOR ((effective_state >> (8+j)) & 255)",
        "numeric_operand[j] = encoded_numeric_slot[pc+j] - (key[j] & 0xfffff)",
        "key[j] = K(u32(state + 0x1eef*j))",
        "without K: key[j] = u32((j+1)*state + 0x1eef*j)",
        "```",
        "",
        "K gồm add/xor/rol32/ror32/not32; N quay 7/11/17/23. Pair/type dùng field74 "
        "trước N. Flags&8 đảo thứ tự arrays. Decode-state sau handler chưa biết thì "
        "không suy ra lệnh kế tiếp. `evidence/native_byte_anchors.json` giữ bytes kiểm chứng.",
        "",
        "`0xea78f0` là GOT base. Bảng typed-value tại `0x96124` có 11 mục, "
        "bảng ordinary Lua `0x95df0` có 46 mục; bảng MVMP thực tại `0x9624c` có 28 mục, "
        "dispatch `0xd6e4fc`. Không gộp ba bảng.",
        "",
        "## Bảng 28 opcode", "",
        "Mọi dispatch entry/width đã khớp bytes. Chưa opcode nào được chứng minh toàn bộ "
        "biến thể semantic; ba opcode có đường guarded cho phép tiếp tục decode.",
        "",
        "| ID | Slot width | Handler ELF VA | Slot table VA | Semantic đã chứng minh |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in isa["opcodes"]:
        meaning = row["mnemonic"] or (
            "Prefix pair-map XOR; continuation chưa rõ" if row["opcode_id"] == 13 else
            "Typed literal subpaths; chưa đủ để advance" if row["opcode_id"] == 15 else
            "Operator subdispatch một phần" if row["opcode_id"] == 6 else
            "UNVERIFIED_OBFUSCATED")
        spec.append(f"| {row['opcode_id']} | {row['slot_count_formula']} | "
                    f"{row['handler_elf_va']} | {row['jump_table_slot_va']} | {meaning} |")
    spec += [
        "", "## Opcode 15: bằng chứng bổ sung", "",
        "Entry `0xd6ecd2` có đường cache/giải operand; nhánh `0xd78b9e` lấy tag và XOR "
        "state>>9, `0xd78c2e` nhảy qua bảng `0x96d9c`. Các type0/3/4/6/7 lần lượt có "
        "nhánh ghi nil, true, false, integer64 và double. Đây là tag nội bộ quan sát "
        "từ bytes ghi TValue, không phải Lua opcode chuẩn.",
        "",
        "- Nil: `0xd78c3c`, bytes `c74488f400000000` ghi tag0.",
        "- True/false: `0xd78e3b` / `0xd78e51` ghi payload1/0, "
        "`0xd78e59` ghi tag2.",
        "- Integer64: `0xd78df5` ghi tag0x15; double: `0xd78e22` ghi tag5.",
        "- Type2 gọi helper `0xd8efbf` tại `0xd78c85`; nguồn giá trị và các nhánh "
        "string/object/cache chưa chứng minh đủ nên chưa mở rộng boundary walker.",
        "- Opcode13 chỉ có prefix XOR vào state ở `0xd6ef21`; còn xử lý operand sau "
        "`0xd70246`, vì vậy không được đánh đồng với NOP và bỏ qua.",
        "",
        "## Cổng kiểm chứng trên 56 resource", "",
        f"- Parse chính xác 56/56 resource, 1.095 prototype, {metrics['constant_strings']:,} chuỗi.",
        f"- Đọc {metrics['decoded_boundary_headers']:,} header ở biên đã có bằng chứng; "
        f"{metrics['admitted_guarded_instructions']:,} đường guarded được tiếp tục.",
        f"- {metrics['admitted_flat_slots']:,}/{metrics['flat_typed_slots']:,} flat slots "
        "thuộc đường semantic admitted. Đây không phải tỷ lệ instruction toàn corpus.",
        "- K-index/RK: NOT_EVALUATED vì format thực không phải pool-index chuẩn Lua.",
        "- Register: chỉ kiểm tra operand các đường admitted; xem chi tiết/ngoại lệ trong "
        "`evidence/isa_validation_metrics.json`. Không dùng kiểm tra model thay bằng proof native.",
        "- JMP targets và RETURN/TAILCALL termination: NOT_EVALUATED. Không ghi 0 lỗi "
        "cho miền chưa kiểm tra. Full ISA acceptance gate = false.",
        "",
        "## Hợp đồng và data-flow", "",
        f"Lập chỉ mục {len(index)} từ khóa; pool match giữ resource/prototype/offset/hash. "
        "Chưa có READ_KEY/WRITE_KEY đủ quyền chứng minh; CONSTANT_ONLY_UNRESOLVED không "
        "đồng nghĩa dead key. Các Goal, ID, đơn vị, list element, absent-vs-false và "
        "producer RESP/STTS chưa được thăng hạng.",
        "",
        "`L3_L4_CONTRACT_MATRIX_V2.md` có đúng 15 dòng: 13 UNVERIFIED_OBFUSCATED, "
        "1 CONTRACT_MISMATCH tài liệu (#13), 1 VERIFIED_MATCH phạm vi framing (#14). "
        "Danh sách frontier cho từng module nằm trong `evidence/contract_frontiers.json`.",
        "",
        "GameAPI root đi được slotPC 1/4/7/10/13/16, dừng tại 19, opcode15. "
        "Không suy diễn tên API/type/pattern từ literal. AutoAI và Goal listings cũng "
        "dừng tại state frontier của chính từng prototype.",
        "",
        "## Phạm vi chưa hoàn tất", "",
        "Chưa khép kín 13 hợp đồng semantic và chưa có disassembly đầy đủ mọi instruction. "
        "Các listing 56 resource là listing tĩnh có frontier, không phải source phục hồi. "
        "Cần tiếp tục chứng minh merge-state và typed operands của opcode15, nhóm operator6 "
        "và các opcode đọc/ghi bảng/call/nhảy; không cần và không có đề xuất chạy target.",
        "",
        "Hash/receipt/FDE/negative controls nằm trong `evidence/` và "
        "`l4_mvmp_validation.json`. `overall_passed` chỉ nói bảo toàn và kiểm tra đã chạy; "
        "`semantic_completion=false` ghi riêng kết quả phân tích còn thiếu.",
        "",
        "## Nhật ký Ghidra và nguồn C",
        "",
        "Tái sử dụng 20 C cũ với hash, không xuất lại. Batch mới có 8/8 helper C "
        "đã xuất theo source/index.json. Tuy nhiên autoanalysis ghi timeout ở ngân sách "
        "5 giây và process chạm giới hạn 100 giây trong pha sau post-script. "
        "Không tuyên bố zero-timeout hay whole-program analysis thành công; không chạy lại "
        "batch. Exact-FDE ASM được giữ độc lập cho mọi helper và executor, kể cả C có warning.",
        "",
        "`evidence/new_ghidra_batch_inventory.json` giữ index, hash, warning từng C "
        "và phân biệt selected-export success với process timeout. Helper `0xd8efbf` "
        "(Ghidra `0xd9efbf`) chứng minh type2 lấy pointer/length từ userdata+0xc; "
        "type5 chuyển slot numeric tới `0xd90052`. Chưa gán đó là tên API hay key.",
    ]
    publish(OUT / "MVMP_V3_VM_AND_ISA_SPEC.md", "\n".join(spec) + "\n")


def validate():
    baseline_path = OUT / "baseline_phase3.json"
    baseline = read(baseline_path)
    original = read(BASE / "layer4_evidence/baseline.json")
    changes, missing = [], []
    for relative, before in baseline["files"].items():
        path = ROOT / relative
        if not path.is_file():
            missing.append(relative)
        elif sha(path) != before["sha256"]:
            changes.append(relative)
    immutable_changes = []
    for relative, digest in original["protected_files"].items():
        path = ROOT / relative
        if not path.is_file() or sha(path) != digest:
            immutable_changes.append(relative)
    expected_paths = set(baseline["files"])
    extras = []
    protected_dirs = [ROOT/"src", ROOT/"targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65",
                      ROOT/"workspace/AutoKHT-analysis", BASE]
    for folder in protected_dirs:
        for path in folder.rglob("*"):
            if path.is_file() and not path.is_relative_to(OUT):
                relative = str(path.relative_to(ROOT))
                if relative not in expected_paths:
                    extras.append(relative)
    metrics = read(OUT / "evidence/isa_validation_metrics.json")
    output_files = [ref(p) for p in sorted(OUT.rglob("*")) if p.is_file() and
                    p.name != "l4_mvmp_validation.json"]
    # Detect high-confidence credential assignments, private key blocks and any
    # known authentication literal; field names alone are intentionally harmless.
    patterns = [
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        re.compile(r"\bBearer\s+[A-Za-z0-9_.~+/=-]{16,}"),
        re.compile(r"""(?i)(?:password|passwd|access_token|refresh_token)\s*["']?\s*[:=]\s*["']([^"'\r\n]{4,})["']"""),
    ]
    known_secrets = set()
    sensitive_source = ROOT / "workspace/AutoKHT-analysis/recovered_strings_with_bss.json"
    if sensitive_source.exists():
        def collect(obj):
            if isinstance(obj, dict):
                if str(obj.get("decoder_va", "")).lower() in ("0x5b45e0", "0x005b45e0"):
                    value = obj.get("decoded_string")
                    if isinstance(value, str) and len(value) >= 6:
                        known_secrets.add(value)
                for value in obj.values():
                    collect(value)
            elif isinstance(obj, list):
                for value in obj:
                    collect(value)
        collect(read(sensitive_source))
    sensitive_hits = []
    for path in sorted(OUT.rglob("*")):
        if path.suffix.lower() not in (".md", ".json", ".txt", ".c", ".asm"):
            continue
        if path.name in ("baseline_phase3.json", "l4_mvmp_validation.json"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            if any(pattern.search(line) for pattern in patterns) or any(
                    secret in line for secret in known_secrets):
                sensitive_hits.append({"path": str(path.relative_to(OUT)), "line": number,
                                       "literal": "[REDACTED]"})
    new_receipt = read(OUT / "decompiled/native_helpers/phase3_adapter_receipt.json")
    result = {
        "schema": "phase3-static-mvmp-validation-v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "target_sha256": EXPECTED, "baseline": ref(baseline_path),
        "protected_snapshot_count": len(baseline["files"]),
        "mandatory_immutable_count": len(original["protected_files"]),
        "protected_snapshot_changed": changes, "protected_snapshot_missing": missing,
        "mandatory_immutable_changed": immutable_changes,
        "unexpected_files_in_protected_trees": extras,
        "all_phase3_snapshot_files_unchanged": not changes and not missing and not extras,
        "original_1226_unchanged": not immutable_changes,
        "resource_metrics": metrics,
        "new_Ghidra_batch_receipt": ref(OUT / "decompiled/native_helpers/phase3_adapter_receipt.json"),
        "new_Ghidra_batch_ok": new_receipt["adapter_result"].get("ok", False),
        "selected_helper_exports": read(OUT / "evidence/new_ghidra_batch_inventory.json")["selected_inventory"],
        "Ghidra_timeout_free": False,
        "prior_C_manifest": ref(OUT / "evidence/native_manifest.json"),
        "raw_sensitive_literal_hits": sensitive_hits,
        "sensitive_scan_scope": "high-confidence patterns plus known auth literal; no universal absence claim",
        "known_sensitive_literals_loaded_for_comparison": len(known_secrets),
        "action_attestation": {"target_execution": 0, "ELF_load_into_process": 0,
                               "emulation": 0, "Lua_or_MVMP_execution": 0, "ADB": 0, "network": 0,
                               "note": "Static Ghidra import parses ELF bytes; it does not load executable code into a target process."},
        "self_tests": ref(OUT / "evidence/self_test.json"),
        "outputs": output_files,
        "analysis_scripts": [ref(Path(__file__)), ref(ROOT/"scripts/export_mvmp_phase3_c.py"),
                             ref(ROOT/"scripts/audit_l4_baseline_drift.py")],
        "semantic_completion": False, "ISA_gate_passed": False,
        "contract_states_V1_equal_V2": True,
        "overall_passed_scope": "Hash preservation, resource inventory, performed static checks and credential scan ONLY.",
        "overall_passed": not (changes or missing or extras or immutable_changes or sensitive_hits),
    }
    publish(OUT / "l4_mvmp_validation.json", result)
    return {key: result[key] for key in (
        "overall_passed", "protected_snapshot_count", "mandatory_immutable_count",
        "new_Ghidra_batch_ok", "raw_sensitive_literal_hits", "semantic_completion", "ISA_gate_passed")}


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--self-test", action="store_true")
    group.add_argument("--publish", action="store_true")
    group.add_argument("--validate", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        print(json.dumps(self_test(), indent=2, ensure_ascii=True))
    elif args.validate:
        print(json.dumps(validate(), indent=2, ensure_ascii=True))
    else:
        if (OUT / "evidence/mvmp_v3_isa_table.json").exists():
            raise SystemExit("Preserve existing Phase 3 outputs; do not republish.")
        if not (OUT / "baseline_phase3.json").is_file():
            raise ValueError("Independent baseline must precede analysis")
        image = ELF(BASE / "elf_copies/libhotgirl-x86.so")
        tests = self_test()
        publish(OUT / "evidence/self_test.json", tests)
        native_evidence(image)
        isa = build_isa(image)
        metrics, manifest, index, headers = inventory_and_disassemble(isa)
        write_reports(metrics, manifest, index, headers, isa)
        print(json.dumps({key: metrics[key] for key in (
            "resource_files", "prototypes", "constant_strings",
            "decoded_boundary_headers", "admitted_guarded_instructions",
            "flat_typed_slots", "ISA_acceptance_gate_passed")}, indent=2))


if __name__ == "__main__":
    main()
