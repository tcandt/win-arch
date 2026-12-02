"""Static MVMP executor decoder.

This module decodes only facts established by the shipped x86 PIC executor:
the instruction arity/dispatch table, prototype normalization, initial state,
native type/pair deobfuscators, and bounded fallthrough instruction headers.
It never executes Lua, native code, or MVMP payloads and never evaluates VM
register values or advances across unproven handler state updates.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import math
import zlib
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from disasm_hotgirl_mvmp import parse_stream, ParseError, lua_literal
from resolve_hotgirl_pic import ELF

BASE = Path(__file__).resolve().parents[1] / "workspace" / "Mobot-layer4-analysis"
DEEP = BASE / "deep_static"
RESOURCE_DIR = BASE / "resource_decoded"
ASM_PATH = DEEP / "mvmp_executor_native" / "00d6c930.asm"
C_PATH = (BASE / "decompiled_executor" / "libhotgirl-x86.so-f779fbb6-l7e2toac"
          / "source" / "core_logic" / "00d7c930_wa_review_00d7c930.c")
OUT = DEEP / "hotgirl_mvmp_instruction_evidence.json"
ARTIFACT_SHA256 = "f779fbb6694171ecfb805e3094352cffcc347127eaa6440ffbef79ce65239c35"
MASK = 0xFFFFFFFF

ARITIES = [3, 3, 5, 5, 6, 4, 5, 5, 3, 3, 3, 3, 4, 3, 3, 3,
           4, 4, 4, 2, 6, 3, 3, 2, 5, 5, 4, 6]
HANDLERS = [
    "0xd6e4fe", "0xd6e4fe", "0xd6e9aa", "0xd6e938", "0xd6e7f4",
    "0xd6ea7f", "0xd6e8cb", "0xd6ed62", "0xd6e786", "0xd6eae8",
    "0xd6ef2d", "0xd6e861", "0xd6ea14", "0xd6ef0a", "0xd6e71d",
    "0xd6ecd2", "0xd6e6b5", "0xd6edd3", "0xd6ef9a", "0xd6f069",
    "0xd6ee34", "0xd6eea1", "0xd6f003", "0xd6f0cf", "0xd6eb51",
    "0xd6ec12", "0xd6f1b7", "0xd6e5f9",
]
K_OPERATORS = {"0": "add", "1": "xor", "2": "rol32", "3": "ror32",
               "4+": "not32"}
N_ROTATIONS = [7, 11, 17, 23]


def u32(value: int) -> int:
    return value & MASK


def rol32(value: int, shift: int) -> int:
    shift &= 31
    value &= MASK
    return ((value << shift) | (value >> (32 - shift))) & MASK if shift else value


def ror32(value: int, shift: int) -> int:
    shift &= 31
    value &= MASK
    return ((value >> shift) | (value << (32 - shift))) & MASK if shift else value


def mix_byte(byte: int, multiplier: int) -> int:
    value = u32((byte & 0xFF) * multiplier)
    value ^= value >> 15
    value ^= value >> 16
    return u32(value)


def as_number(item: dict) -> int | float | None:
    tag = item["tag"]
    value = item["value"]
    if tag in (3, 9):
        return int(value)
    if tag == 4 and isinstance(value, (int, float)):
        return float(value)
    return None


def normalize_proto(proto: dict) -> dict:
    """Apply the executor's flags&8 reversal to serialized arrays."""
    reverse = bool(proto["flags"] & 8)
    fields = dict(proto)
    for key in ("instruction_values", "strings", "line_values"):
        if reverse:
            fields[key] = list(reversed(proto[key]))
        else:
            fields[key] = list(proto[key])
    type_bytes = bytes.fromhex(proto["type_bytes_hex"])
    if reverse:
        type_bytes = type_bytes[::-1]
    fields["runtime_type_ciphertext_hex"] = type_bytes.hex()
    fields["serialization_reversed"] = reverse
    return fields


def decode_n_transform(proto: dict) -> dict:
    old = u32(proto["field_74"])
    ext = next((e for e in proto["extensions"]
                if e["marker"] == "N" and e["present"]), None)
    if not ext:
        return {"present": False, "old_field_74": old, "field_74": old}
    words = ext["words"]
    transformed = [
        u32(rol32(u32(word ^ proto["field_3c"]), N_ROTATIONS[i]) + old)
        for i, word in enumerate(words)
    ]
    return {
        "present": True, "old_field_74": old, "rotations": N_ROTATIONS,
        "words": words, "transformed_words": transformed,
        "field_74": u32(sum(transformed)),
    }


def decode_pair_map(proto: dict, field_74: int) -> dict:
    """Recover the bounded pair map written by 0xd6a235..0xd6a2b0."""
    pairs = [bytes.fromhex(x) for x in proto["pairs_hex"]]
    seed = u32(0x9E37 - u32((proto["field_3c"] ^ field_74) * 0x61C8864F))
    entries = []
    accepted = {}
    for index, pair in enumerate(pairs, 1):
        left, right = struct.unpack("<2I", pair)
        key = rol32(seed, (index & 15) + 1)
        decoded_left = u32(left ^ key)
        decoded_right = u32(right ^ key)
        accepted_row = 0 < decoded_left <= proto["instruction_value_count"]
        row = {
            "pair_index": index, "key": decoded_hex(key),
            "decoded_left": decoded_left, "decoded_right": decoded_right,
            "accepted_as_index": accepted_row,
        }
        if accepted_row:
            accepted[str(decoded_left)] = decoded_right
        entries.append(row)
        seed = u32(seed + 0x9E37)
    return {
        "pair_count": len(pairs), "seed": decoded_hex(
            u32(0x9E37 - u32((proto["field_3c"] ^ field_74) * 0x61C8864F))),
        "entries": entries, "accepted_entries": accepted,
    }


def decoded_hex(value: int) -> str:
    return f"0x{u32(value):08x}"


def decode_runtime_types(proto: dict, field_74: int) -> dict:
    """Decode native type bytes at 0xd6a31a..0xd6a388."""
    cipher = bytes.fromhex(proto["type_bytes_hex"])
    base = u32(0x1824E2A7 - u32((proto["field_3c"] ^ field_74) * 0x61C8864F))
    decoded = []
    for i, byte in enumerate(cipher):
        key = rol32(u32(base + i * 0x9E37), ((i + 0x2711) & 15) + 1)
        decoded.append({
            "serialized_index": i,
            "key": decoded_hex(key),
            "cipher_byte": byte,
            "decoded_tag": byte ^ (key & 0xFF),
        })
    if proto["flags"] & 8:
        decoded.reverse()
        for i, row in enumerate(decoded):
            row["runtime_index"] = i
    else:
        for i, row in enumerate(decoded):
            row["runtime_index"] = i
    return {
        "base": decoded_hex(base), "count": len(decoded),
        "bytes": decoded,
        "serialization_reversed": bool(proto["flags"] & 8),
    }


def k_key(state: int, proto: dict, operand_index: int = 0) -> dict:
    if not 0 <= operand_index <= 4:
        raise ValueError("only five native operand positions are established")
    ext = next((e for e in proto["extensions"]
                if e["marker"] == "K" and e["present"]), None)
    salt = 0x1EEF + operand_index * 0x1EEF
    value = u32(state + salt)
    if not ext:
        return {"key": decoded_hex(u32((operand_index + 2) * state + salt) & 0xFFFFF),
                "operators": [],
                "salt": decoded_hex(salt), "present": False}
    trace = []
    for op in ext["operators"]:
        tag, operand = op["tag"], op["operand"]
        before = value
        if tag == 0:
            value = u32(value + operand)
        elif tag == 1:
            value = u32(value ^ operand)
        elif tag == 2:
            value = rol32(value, operand)
        elif tag == 3:
            value = ror32(value, operand)
        else:
            value = u32(~value)
        trace.append({"tag": tag, "operand": operand,
                      "before": decoded_hex(before), "after": decoded_hex(value)})
    return {"key": decoded_hex(u32(value) & 0xFFFFF), "operators": trace,
            "salt": decoded_hex(salt), "present": True}


def decode_header(normalized: dict, n_transform: dict, pc: int = 1,
                  effective_state: int | None = None) -> dict:
    values = normalized["instruction_values"]
    if not values:
        return {"status": "no_instruction_values"}
    seed = u32(n_transform["field_74"] ^ 0x249A89B4)
    ext = next((e for e in normalized["extensions"]
                if e["marker"] == "L" and e["present"]), None)
    if ext is None:
        return {"status": "L_defaults_unresolved"}
    mult, add = ext["words"]
    if effective_state is None:
        initial = u32((mix_byte(seed, mult) + add) ^ (seed >> 7))
        initial ^= u32(mix_byte(seed >> 16, mult) + add)
    else:
        initial = u32(effective_state)
    count = 28 if (normalized["flags"] >> 6) & 1 else 24
    if not 1 <= pc <= len(values):
        return {"status": "pc_outside_value_array", "pc": pc}
    raw_item = values[pc-1]
    raw = as_number(raw_item)
    if not isinstance(raw, (int, float)) or not math.isfinite(raw) or int(raw) != raw:
        return {"status": "raw_instruction_not_integer", "raw": raw}
    if not -0x7FFFFFFF <= raw <= 0x7FFFFFFF:
        return {"status": "raw_instruction_cache_range_unresolved", "raw": raw}
    raw = int(raw)
    opcode = (raw - (initial % count)) % count
    arity = ARITIES[opcode]
    if opcode == 13:
        arity = 3 + ((normalized["flags"] >> 4) & 1)
    elif opcode == 23:
        arity = 2 | ((normalized["flags"] >> 5) & 1)
    types = decode_runtime_types(normalized, normalized["field_74"])["bytes"]
    type_tags = []
    for j in range(1, arity):
        idx = pc-1+j
        tag = types[idx]["decoded_tag"] if idx < len(types) else None
        type_tags.append(None if tag is None else tag ^ ((initial >> ((8+j) & 31)) & 255))
    header_hash = opcode
    for j, tag in enumerate(type_tags[:4], 1):
        if tag is not None:
            header_hash ^= (tag & 0xFF) << (5 * j)
    operands = []
    for j, tag in enumerate(type_tags, 1):
        index = pc-1+j
        if index >= len(values):
            break
        item = values[index]
        encoded = as_number(item)
        key_row = k_key(initial, normalized, j-1)
        numeric = encoded-int(key_row["key"], 16) if encoded is not None else None
        operands.append({
            "ordinal": j, "decoded_type_tag": tag,
            "serialized_index": item["index"],
            "source_offset": item["offset"], "encoded_number": encoded,
            "numeric_transform": numeric, "key": key_row,
        })
    encoded_operand = operands[0]["encoded_number"] if operands else None
    key_record = k_key(initial, normalized)
    key = int(key_record["key"], 16)
    first_operand = (encoded_operand - key) if encoded_operand is not None else None
    if (type_tags and type_tags[0] == 1 and
            isinstance(encoded_operand, (int, float)) and math.isfinite(encoded_operand) and
            int(encoded_operand) == encoded_operand and
            -0x7FFFFFFF <= encoded_operand <= 0x7FFFFFFF and
            first_operand is not None and -0x7FFFFFFF <= first_operand <= 0x7FFFFFFF):
        header_hash ^= rol32(u32(int(encoded_operand)), 13)
        header_hash ^= u32(int(first_operand) * 0x9E3779B1)
    header_hash ^= rol32(raw, 7)
    return {
        "status": "header_decoded", "pc": pc, "raw": raw,
        "effective_state": decoded_hex(initial), "opcode": opcode,
        "arity_including_opcode": arity, "operand_type_tags": type_tags,
        "raw_value_source_offset": raw_item["offset"],
        "raw_value_serialized_index": raw_item["index"],
        "first_operand_encoded_number": encoded_operand,
        "first_operand_numeric_transform": first_operand,
        "first_operand_key": key_record,
        "operands": operands,
        "dispatch_hash": decoded_hex(header_hash),
        "handler": HANDLERS[opcode],
        "fits_value_array": pc-1+arity <= len(values),
        "state_advance": "unresolved_after_handler",
    }


def first_instruction(normalized: dict, n_transform: dict) -> dict:
    return decode_header(normalized, n_transform)


def next_state(state: int, header_hash: int, mult: int, add: int) -> int:
    return u32((state >> 5) ^ u32(mix_byte(header_hash ^ state, mult) + add))


def literal15_state(state: int, header_hash: int, value: int,
                    mult: int, add: int) -> int:
    intermediate = next_state(state, header_hash, mult, add)
    return u32(intermediate ^ u32(mix_byte(
        intermediate ^ u32(value) ^ (u32(value) >> 16), mult) + add))


def literal15_effect(header: dict, normalized: dict, max_slot: int) -> dict | None:
    """Describe only normal literal paths whose PC/state writes are proved."""
    a, b = header["operands"]
    destination = b["numeric_transform"]
    if (b["decoded_type_tag"] != 1 or
            not isinstance(destination, (int, float)) or
            not math.isfinite(destination) or int(destination) != destination or
            not 1 <= destination <= min(999, max_slot)):
        return None
    tag = a["decoded_type_tag"]
    effect = {"operation": "assign_typed_literal", "slot_1based": int(destination),
              "source_runtime_slot": header["pc"] + 1,
              "source_offset": a["source_offset"], "literal_type": tag,
              "proof_anchors": ["typed_literal_destination", "typed_literal_dispatch"]}
    if tag == 1:
        encoded = a["encoded_number"]
        value = a["numeric_transform"]
        if (not isinstance(encoded, (int, float)) or
                not math.isfinite(encoded) or int(encoded) != encoded or
                not -0x7fffffff <= encoded <= 0x7fffffff or
                not isinstance(value, (int, float)) or int(value) != value):
            return None
        value = int(value)
        effect.update(literal=value, native_tvalue_tag=21,
                      proof_anchors=["typed_literal_integer", "typed_literal_integer_state"])
        if -0x7fffffff <= value <= 0x7fffffff:
            ext = next(e for e in normalized["extensions"]
                       if e["marker"] == "L" and e["present"])
            effect["decode_state_override"] = decoded_hex(literal15_state(
                int(header["effective_state"], 16), int(header["dispatch_hash"], 16),
                value, *ext["words"]))
            effect["state_rule"] = "default_mix_then_literal_mix"
        else:
            effect["state_rule"] = "default_mix"
    elif tag in (0, 3, 4):
        effect.update(literal={0: None, 3: True, 4: False}[tag],
                      native_tvalue_tag=0 if tag == 0 else 2,
                      state_rule="default_mix")
    elif tag == 2:
        item = normalized["instruction_values"][header["pc"]]
        if item["tag"] != 5:
            return None
        effect.update(literal_serialized_value=item,
                      helper="0xd8efbf", helper_type=2,
                      state_rule="default_mix",
                      proof_anchors=["typed_literal_string_helper",
                                     "typed_literal_string_copy"])
    elif tag == 7:
        if a["encoded_number"] is None:
            return None
        effect.update(literal=a["encoded_number"], native_tvalue_tag=5,
                      state_rule="default_mix")
    else:
        return None
    return effect


def _linear_walk(normalized: dict, n_transform: dict, pc: int = 1,
                 state: int | None = None) -> dict:
    """Decode static fallthrough boundaries; never read/write VM registers."""
    rows = []
    ext = next((e for e in normalized["extensions"]
                if e["marker"] == "L" and e["present"]), None)
    if ext is None:
        return {"status": "L_defaults_unresolved", "instructions": rows}
    mult, add = ext["words"]
    max_slot = max(32, (int(as_number(normalized["scalar_fields"][3]) or 0)
                       & 0x7FFFFFFF)+16)
    # The only admitted paths have proven PC+3 and no payload-dependent state writes.
    for _ in range(4096):
        header = decode_header(normalized, n_transform, pc, state)
        rows.append(header)
        if header["status"] != "header_decoded" or not header["fits_value_array"]:
            return {"status": "header_precondition_failed", "instructions": rows,
                    "stop_pc": pc}
        operands = header["operands"]
        if header["opcode"] in (18, 19):
            numbers = [o["numeric_transform"] for o in operands]
            if (any(o["decoded_type_tag"] != 1 for o in operands) or
                    any(not isinstance(v, (int, float)) or not math.isfinite(v) or
                        int(v) != v or not -0x7fffffff <= v <= 0x7fffffff
                        for v in numbers)):
                return {"status": "unresolved_branch_operand_variant",
                        "instructions": rows, "stop_pc": pc}
            numbers = list(map(int, numbers))
            current = int(header["effective_state"], 16)
            mixed = next_state(current, int(header["dispatch_hash"], 16), mult, add)
            pair = decode_pair_map(normalized, normalized["field_74"])[
                "accepted_entries"].get(str(pc), 0)
            if header["opcode"] == 18:
                a, mode, delta = numbers
                if not 1 <= a <= min(999, max_slot):
                    return {"status": "unresolved_branch_slot",
                            "instructions": rows, "stop_pc": pc}
                header["proven_operation"] = {
                    "operation": "conditional_truth_branch", "slot_1based": a,
                    "mode": mode, "relative_delta": delta,
                    "false_like": "tag==0 or (tag==2 and payload==0)",
                    "proof_anchors": ["truth_branch_value", "truth_branch_fallthrough",
                                      "truth_branch_taken", "truth_branch_state"],
                }
                successors = [
                    {"pc": pc + 4, "state": decoded_hex(mixed),
                     "condition": f"truth(slot[{a}]) == {mode == 1}"},
                    {"pc": pc + delta, "state": decoded_hex(mixed ^ pair),
                     "condition": f"truth(slot[{a}]) != {mode == 1}"},
                ]
            else:
                delta = numbers[0]
                header["proven_operation"] = {
                    "operation": "relative_slot_jump", "relative_delta": delta,
                    "proof_anchors": ["relative_jump_target", "relative_jump_state"],
                }
                successors = [{"pc": pc + delta, "state": decoded_hex(mixed ^ pair),
                               "condition": "unconditional"}]
            if any(not 1 <= s["pc"] <= len(normalized["instruction_values"])
                   for s in successors):
                del header["proven_operation"]
                return {"status": "branch_target_out_of_bounds",
                        "instructions": rows, "stop_pc": pc}
            header["successors"] = successors
            header["state_advance"] = "per_cfg_edge"
            return {"status": "cfg_branch", "instructions": rows, "stop_pc": pc}
        if header["opcode"] == 15:
            if len(operands) != 2:
                effect = None
            else:
                effect = literal15_effect(header, normalized, max_slot)
            if effect is None:
                return {"status": "unresolved_typed_literal_path", "instructions": rows,
                        "stop_pc": pc, "unresolved_site": "0xd78c18"}
            header["proven_operation"] = effect
            header["proven_next_pc"] = pc + 3
            header["state_advance"] = effect["state_rule"]
            state = int(effect["decode_state_override"], 16) if (
                "decode_state_override" in effect) else next_state(
                    int(header["effective_state"], 16),
                    int(header["dispatch_hash"], 16), mult, add)
            pc += 3
            if pc == len(normalized["instruction_values"]) + 1:
                return {"status": "end_of_value_array", "instructions": rows, "stop_pc": pc}
            continue
        if header["opcode"] not in (0, 1, 14):
            return {"status": "unresolved_handler_state_update", "instructions": rows,
                    "stop_pc": pc, "handler": header["handler"],
                    "unresolved_site": header["handler"]}
        if len(operands) != 2 or operands[0]["decoded_type_tag"] != 1:
            return {"status": "unresolved_shared_handler_type_path", "instructions": rows,
                    "stop_pc": pc, "unresolved_site": "0xd7c921"}
        a, b = [o["numeric_transform"] for o in operands]
        if (not isinstance(a, (int, float)) or not isinstance(b, (int, float)) or
                not math.isfinite(a) or not math.isfinite(b) or int(a) != a or int(b) != b or
                not -0x7FFFFFFF <= a <= 0x7FFFFFFF or
                not (1 <= b <= min(999, max_slot) or
                     (header["opcode"] == 1 and b in (1040, 1055, 1057)) or
                     (header["opcode"] == 0 and b in (1056, 1058)))):
            return {"status": "nonlocal_or_noninteger_slot_path", "instructions": rows,
                    "stop_pc": pc, "unresolved_site": "0xd7c75e"}
        if (header["opcode"] in (0, 14) and
                not (1 <= a <= min(999, max_slot) or
                     (header["opcode"] == 0 and a in (1041, 1056)))):
            return {"status": "move_source_slot_path_unresolved", "instructions": rows,
                    "stop_pc": pc, "unresolved_site": "0xd7c7e9"}
        header["proven_operation"] = ({
            "operation": "assign_integer_literal", "literal": int(a), "slot_1based": int(b),
            "native_tvalue_tag": 0x15,
        } if header["opcode"] == 1 else {
            "operation": "copy_tvalue", "source_slot_1based": int(a), "slot_1based": int(b),
            "tvalue_bytes": 12,
        })
        if b in (1055, 1057):
            header["proven_operation"] = {
                "operation": "assign_executor_local_integer", "literal": int(a),
                "pseudo_slot": int(b),
                "executor_stack_offset": "0x150" if b == 1055 else "0x10c",
                "write_site": "0xd7e634" if b == 1055 else "0xd7c7dd",
            }
        if header["opcode"] == 1 and b == 1040:
            header["proven_operation"] = {
                "operation": "native_helper_result_to_executor_local",
                "helper": "0xd4fb11", "call_site": "0xd7e5e3",
                "executor_stack_offset": "0xc60", "native_tvalue_tag": 0x43,
                "helper_semantics": "unresolved",
                "normal_return_next_pc": pc+3,
            }
        if header["opcode"] == 0 and a == 1056:
            header["proven_operation"] = {
                "operation": "closure_capture_to_slot_or_nil",
                "capture_index": "executor_local_0x150",
                "slot_1based": int(b),
                "capture_access_sites": ["0xd7ca6c", "0xd7ca95", "0xd7caad"],
                "value": None,
            }
        if header["opcode"] == 0 and a == 1041:
            header["proven_operation"] = {
                "operation": "executor_local_tvalue_to_slot",
                "executor_stack_offset": "0xc60", "slot_1based": int(b),
                "tvalue_bytes": 12, "copy_sites": ["0xd87dfc", "0xd87e75", "0xd7c916"],
            }
        if header["opcode"] == 0 and b in (1056, 1058):
            header["proven_operation"] = {
                "operation": "slot_to_closure_capture_if_present",
                "capture_index": "executor_local_0x150" if b == 1056 else "executor_local_0x10c",
                "source_slot_1based": int(a),
                "capture_write_sites": ["0xd7d941", "0xd7d96c", "0xd7d97c"],
                "optional_gc_barrier": "0xd4618a",
            }
        header["proven_next_pc"] = pc+3
        header["state_advance"] = "static_decode_state_fallthrough"
        state = int(header["effective_state"], 16)
        secondary = int(header["dispatch_hash"], 16)
        state = next_state(state, secondary, mult, add)
        pc += 3
        if pc == len(normalized["instruction_values"])+1:
            return {"status": "end_of_value_array", "instructions": rows, "stop_pc": pc}
    return {"status": "static_boundary_budget", "instructions": rows, "stop_pc": pc}


def boundary_walk(normalized: dict, n_transform: dict) -> dict:
    """Explore proved PC/state successors without evaluating Lua register values."""
    pending = [(1, None)]
    instructions, indexed, edges, frontiers = [], {}, [], []
    while pending and len(indexed) < 4096:
        pc, state = pending.pop(0)
        if state is not None and (pc, state) in indexed:
            continue
        walk = _linear_walk(normalized, n_transform, pc, state)
        previous = None
        for row in walk["instructions"]:
            key = (row.get("pc"), row.get("effective_state"))
            if previous is not None:
                edges.append({"from": previous, "to": list(key),
                              "kind": "normal_return_fallthrough"})
            if key in indexed:
                break
            indexed[key] = row
            instructions.append(row)
            previous = list(key) if "proven_operation" in row else None
        else:
            if walk["status"] == "cfg_branch":
                row = walk["instructions"][-1]
                for successor in row["successors"]:
                    target = [successor["pc"], successor["state"]]
                    edges.append({"from": [row["pc"], row["effective_state"]],
                                  "to": target, "kind": "branch",
                                  "condition": successor["condition"]})
                    pending.append((successor["pc"], int(successor["state"], 16)))
            else:
                frontiers.append({k: v for k, v in walk.items() if k != "instructions"})
    if pending:
        frontiers.append({"status": "static_cfg_budget", "pending_states": len(pending)})
    first = next((f for f in frontiers if f["status"] != "end_of_value_array"), None)
    return {"status": first["status"] if first else "end_of_value_array",
            "instructions": instructions, "cfg_edges": edges,
            "frontiers": frontiers, "stop_pc": (first or {}).get("stop_pc"),
            "state_identity": "PC plus effective decode_state",
            "register_values_evaluated": False}


def handler_rows() -> list[dict]:
    rows = []
    for opcode, (arity, handler) in enumerate(zip(ARITIES, HANDLERS)):
        semantics = "handler body unresolved after computed/native helper edges"
        if opcode == 13:
            semantics = "pair-map lookup at proto+0x78; state ^= map[pc] when map exists"
        elif opcode in (24, 25, 27):
            semantics = "handler has explicit mode-28 requirement/guard"
        elif opcode in (0, 1):
            semantics = "shared entry handler 0xd6e4fe; operand semantics unresolved"
        rows.append({
            "opcode": opcode, "arity_including_opcode": arity,
            "handler_elf_va": handler, "semantics_status": semantics,
        })
    rows[13]["arity_override"] = "3 + ((flags >> 4) & 1)"
    rows[23]["arity_override"] = "2 | ((flags >> 5) & 1)"
    return rows


def handler_semantics() -> list[dict]:
    return [
        {
            "opcode": 0, "status": "proven_partial_variants",
            "semantics": "copy TValue source operand A to destination operand B",
            "variants": [
                {"guard": "integer A,B in 1..min(999,local_slot_limit)",
                 "read": "slot[A-1]", "write": "slot[B-1]", "bytes": 12,
                 "proof_anchors": ["move_local_copy", "move_local_exit"]},
                {"guard": "A=1056 and ordinary destination B",
                 "read": "closure capture at executor-local index 0x150",
                 "write": "slot[B-1], or nil when capture is absent",
                 "proof_anchors": ["move_capture_read", "move_capture_nil"]},
                {"guard": "B=1056 or B=1058 and ordinary source A",
                 "read": "slot[A-1]", "write": "closure capture if present",
                 "proof_anchors": ["move_capture_write", "move_local_exit"]},
                {"guard": "A=1041 and ordinary destination B",
                 "read": "executor-local TValue at stack+0xc60",
                 "write": "slot[B-1]", "bytes": 12,
                 "proof_anchors": ["move_special_source", "move_special_copy"]},
            ],
            "normal_next_pc": "pc+3", "marker": 0,
            "decode_state_after_header": "unchanged on admitted normal paths",
            "unresolved": "other pseudo-slots and non-numeric type paths",
        },
        {
            "opcode": 1, "status": "proven_partial_variants",
            "semantics": "assign literal A to destination B",
            "variants": [
                {"guard": "numeric integer type A=1, ordinary destination B",
                 "write": "slot[B-1]", "native_tvalue_tag": 21,
                 "proof_anchors": ["literal_integer_store", "literal_exit"]},
                {"guard": "numeric integer A, B=1055 or B=1057",
                 "write": "executor-local integer at stack+0x150 or stack+0x10c",
                 "proof_anchors": ["literal_capture_index", "literal_write_index",
                                   "literal_special_exit"]},
                {"guard": "numeric integer A, B=1040",
                 "write": "native helper 0xd4fb11 result as TValue at stack+0xc60",
                 "native_tvalue_tag": 67, "helper_semantics": "unresolved",
                 "proof_anchors": ["literal_helper_store", "literal_special_exit"]},
            ],
            "normal_next_pc": "pc+3", "marker": 1,
            "decode_state_after_header": "unchanged on admitted normal paths",
            "unresolved": "string/object literal variants and remaining special destinations",
        },
        {
            "opcode": 14, "status": "proven_normal_path",
            "semantics": "fast copy TValue from slot[A-1] to slot[B-1]",
            "guards": "decoded integer A,B within local-slot bounds",
            "read": "slot[A-1]", "write": "slot[B-1]", "bytes": 12,
            "normal_next_pc": "pc+3", "marker": 14,
            "decode_state_after_header": "unchanged on admitted normal path",
            "proof_anchors": ["fast_move_copy", "fast_move_exit"],
        },
        {
            "opcode": 15, "status": "proven_guarded_literal_paths",
            "semantics": "assign typed literal A to ordinary local destination B",
            "normal_next_pc": "pc+3", "destination": "slot[B-1]",
            "admitted_types": [0, 1, 2, 3, 4, 7],
            "integer_state_rule": "t=default_mix(s,h); s'=t^(mix(low8(t^u32(A)^(u32(A)>>16)))+add)",
            "integer_state_guard": "cached integer source and -0x7fffffff <= A <= 0x7fffffff",
            "other_admitted_types_state_rule": "default_mix",
            "string_source": "flat instruction auxiliary slot pc+1, not strings[index]",
            "proof_anchors": ["typed_literal_destination", "typed_literal_dispatch",
                              "typed_literal_integer", "typed_literal_integer_state",
                              "typed_literal_string_helper", "typed_literal_string_copy"],
            "unresolved": "type5/type6, special destinations, floating-source conversion and exceptional returns",
        },
        {
            "opcode": 6, "status": "partial_native_operator_dispatch",
            "semantics": "multiple numeric operands and native operator subdispatch",
            "operator_selector": "(type[pc+3] ^ (effective_state>>11)) & 255",
            "observed_selector_checks": [1, 6],
            "proof_anchors": ["operator_type_fetch", "operator_selector_dispatch"],
            "unresolved_site": "0xd7436a",
            "unresolved": "complete operator mapping, operand roles and handler state update",
        },
    ]


ANCHORS = [
    ("initial_state_xor", 0xD6D835, 0xF),
    ("next_decode_state", 0xD6D97B, 0x36),
    ("first_operand_key", 0xD6E413, 0x5D),
    ("first_operand_hash", 0xD6E4B8, 0x19),
    ("dispatch_jump", 0xD6E4DE, 0x20),
    ("move_local_copy", 0xD7C8FD, 0x1F),
    ("move_local_exit", 0xD7D9C7, 0x19),
    ("move_capture_read", 0xD7CA6C, 0x59),
    ("move_capture_nil", 0xD7CCC0, 0x15),
    ("move_capture_write", 0xD7D92A, 0x56),
    ("move_special_source", 0xD827AC, 0x18),
    ("move_special_copy", 0xD87DFC, 0x0B),
    ("move_special_copy_payload", 0xD87E75, 0x1C),
    ("literal_integer_store", 0xD7C733, 0x26),
    ("literal_exit", 0xD7CC72, 0x0C),
    ("literal_capture_index", 0xD7E634, 0x09),
    ("literal_write_index", 0xD7C7DD, 0x0C),
    ("literal_helper_store", 0xD7E5C8, 0x3B),
    ("literal_special_exit", 0xD7E685, 0x18),
    ("fast_move_copy", 0xD73436, 0x27),
    ("fast_move_exit", 0xD7345D, 0x10),
    ("operator_type_fetch", 0xD74242, 0x10),
    ("operator_selector_dispatch", 0xD74310, 0x6E),
    ("typed_literal_destination", 0xD78BB7, 0x67),
    ("typed_literal_dispatch", 0xD78C18, 0x31),
    ("typed_literal_string_helper", 0xD78C49, 0x3C),
    ("typed_literal_string_copy", 0xD78C8D, 0x34),
    ("typed_literal_integer", 0xD7E12D, 0x52),
    ("typed_literal_integer_state", 0xD7E17F, 0x6B),
    ("typed_literal_float_state", 0xD835A9, 0x63),
    ("truth_branch_value", 0xD76DE0, 0x85),
    ("truth_branch_fallthrough", 0xD76E65, 0x1D),
    ("truth_branch_taken", 0xD76E82, 0x83),
    ("truth_branch_state", 0xD76F04, 0x45),
    ("relative_jump_target", 0xD722EB, 0x43),
    ("relative_jump_state", 0xD7232E, 0x7F),
]


def byte_anchors() -> list[dict]:
    image = ELF(BASE / "elf_copies" / "libhotgirl-x86.so")
    source = str(image.path.relative_to(BASE))
    asm_digest = digest(ASM_PATH)
    result = []
    anchors = list(ANCHORS) + [
        (f"opcode_{opcode}_entry", int(handler, 16), 16)
        for opcode, handler in enumerate(HANDLERS)]
    for label, address, length in anchors:
        raw = image.read_file(address, length)
        section = image.section(address)
        result.append({
            "id": label, "elf_va": hex(address), "bytes_hex": raw.hex(),
            "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw),
            "source_path": source, "source_sha256": image.sha,
            "source_file_offset": section["offset"] + address-section["addr"],
            "asm_path": str(ASM_PATH.relative_to(BASE)), "asm_sha256": asm_digest,
        })
    return result


def value_source(raw: bytes, offset: int) -> dict:
    tag = raw[offset]
    length = 5 if tag in (3, 9) else 9 if tag == 11 else 1
    if tag in (4, 5):
        length = 5+struct.unpack_from("<I", raw, offset+1)[0]
    blob = raw[offset:offset+length]
    if len(blob) != length:
        raise ValueError("truncated source value")
    return {"stream_offset": offset, "bytes": length, "bytes_hex": blob.hex(),
            "sha256": hashlib.sha256(blob).hexdigest()}


def attach_stream_sources(header: dict, raw: bytes) -> None:
    if "raw_value_source_offset" in header:
        header["raw_value_source"] = value_source(raw, header["raw_value_source_offset"])
    for operand in header.get("operands", []):
        operand["source"] = value_source(raw, operand["source_offset"])


def digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def compact_types(record: dict) -> dict:
    values = bytes(row["decoded_tag"] for row in record["bytes"])
    return {
        "base": record["base"], "count": record["count"],
        "runtime_bytes_hex": values.hex(),
        "runtime_bytes_sha256": hashlib.sha256(values).hexdigest(),
        "serialization_reversed": record["serialization_reversed"],
        "interpretation": "parser-normalized type bytes; XOR with per-instruction state still required",
    }


def verify_native_tables() -> dict:
    image = ELF(BASE / "elf_copies" / "libhotgirl-x86.so")
    got = 0xEA78F0
    arity_bytes = image.read_file(0x97AED, 28)
    dispatch_bytes = image.read_file(0x9624C, 28 * 4)
    native_handlers = [hex(u32(got + delta[0]))
                       for delta in struct.iter_unpack("<i", dispatch_bytes)]
    native_k = [hex(u32(got + delta[0])) for delta in
                struct.iter_unpack("<i", image.read_file(0x9622C, 16))]
    rotations = list(struct.unpack("<4I", image.read_file(got - 0xE6CC50, 16)))
    if list(arity_bytes) != ARITIES or native_handlers != HANDLERS:
        raise ValueError("shipped native dispatch/arity table differs")
    if native_k != ["0xd6e44a", "0xd6e456", "0xd6e44e", "0xd6e452"]:
        raise ValueError("shipped native K mapping differs")
    if rotations != N_ROTATIONS:
        raise ValueError("shipped native N rotations differ")
    return {
        "artifact_sha256": image.sha, "GOT_elf_va": hex(got),
        "arity_table": {"elf_va": "0x97aed", "bytes_hex": arity_bytes.hex()},
        "dispatch_table": {"elf_va": "0x9624c", "bytes_hex": dispatch_bytes.hex()},
        "K_table": {"elf_va": "0x9622c", "handler_order": native_k},
        "N_rotate_vector": {"elf_va": hex(got - 0xE6CC50), "words": rotations},
    }


def source_streams() -> list[tuple[str, Path, bytes]]:
    analysis = json.loads((DEEP / "hotgirl_mvmp_analysis.json").read_text(encoding="utf-8"))
    result = []
    for resource in analysis["resources"]:
        name = resource["name_hash_u64"][2:]
        path = RESOURCE_DIR / (name + ".mvmp")
        if not path.exists():
            path = BASE / resource["resource_path"]
        raw = path.read_bytes()
        if raw.startswith(b"do\nlocal _bc = "):
            literal, end = lua_literal(raw, raw.index(b'"'))
            if raw[end:].strip() != b"local _fn = mvm.run_vm_compressed(_bc)\n_fn()\nend":
                raise ParseError("unrecognized inert wrapper suffix")
            decoder = zlib.decompressobj(-15)
            raw = decoder.decompress(literal, 32 * 1024 * 1024 + 1)
            if not decoder.eof or decoder.unused_data or len(raw) > 32 * 1024 * 1024:
                raise ParseError("bounded raw-DEFLATE failed")
        if hashlib.sha256(raw).hexdigest() != resource["decoded_sha256"]:
            raise ParseError("selected stream digest differs from preceding static analysis")
        result.append((resource["name_hash_u64"], path, raw))
    return result


def self_test() -> dict:
    native = verify_native_tables()
    checks = 0

    def check(condition: bool, message: str) -> None:
        nonlocal checks
        if not condition:
            raise ValueError("self-test failed: " + message)
        checks += 1

    check(rol32(0x81234567, 8) == 0x23456781, "rol32")
    check(ror32(0x81234567, 8) == 0x67812345, "ror32")
    check(rol32(0x81234567, 32) == 0x81234567, "shift zero")
    check(k_key(17, {"extensions": []})["key"] == "0x00001f11", "no-K operand one")
    check(k_key(17, {"extensions": []}, 2)["key"] == "0x00005d11", "no-K operand three")
    synth = {"extensions": [{"marker": "K", "present": True, "operators": [
        {"tag": 0, "operand": 0xFFFFFFFF}, {"tag": 1, "operand": 0xFFFF},
        {"tag": 2, "operand": 8}, {"tag": 3, "operand": 8},
        {"tag": 4, "operand": 0}]}]}
    expected = (~((u32(17 + 0x1EEF - 1)) ^ 0xFFFF)) & 0xFFFFF
    check(int(k_key(17, synth)["key"], 16) == expected, "K chain overflow and mapping")
    total = 0
    boundary_headers = 0
    game_boundary = None
    for _, _, raw in source_streams():
        for proto in parse_stream(raw):
            normalized = normalize_proto(proto)
            n = decode_n_transform(normalized)
            header = first_instruction(normalized, n)
            check(header["status"] == "header_decoded", "first header numeric preconditions")
            check(header["fits_value_array"], "header arity bounds")
            check(all(tag in range(8) for tag in header["operand_type_tags"]),
                  "bounded native operand type tags")
            check(len(decode_runtime_types(normalized, proto["field_74"])["bytes"]) ==
                  proto["instruction_value_count"], "type stream length")
            walk = boundary_walk(normalized, n)
            for row in walk["instructions"]:
                check(row["status"] == "header_decoded" and row["fits_value_array"],
                      "static boundary header bounds")
                check(all(tag in range(8) for tag in row["operand_type_tags"]),
                      "static boundary type tags")
                boundary_headers += 1
            total += 1
    check(total == 1095, "selected input prototype inventory")
    for name_hash, _, raw in source_streams():
        if name_hash == "0x6d579bbbf6a4b235":
            root = next(p for p in parse_stream(raw) if p["path"] == "root")
            game_boundary = boundary_walk(normalize_proto(root), decode_n_transform(root))
    check(game_boundary is not None and
          [(x["pc"], x["opcode"]) for x in game_boundary["instructions"]] ==
          [(1, 1), (4, 0), (7, 1), (10, 0), (13, 1), (16, 0), (19, 15)],
          "GameAPI root bounded static sequence")
    check(len(byte_anchors()) == len(ANCHORS)+len(HANDLERS), "native byte anchors")
    return {"status": "passed", "checks": checks, "prototypes": total,
            "static_boundary_headers": boundary_headers,
            "native_tables_verified": native, "output_written": False,
            "payload_execution": False}


def main() -> None:
    if sys.argv[1:] == ["--self-test"]:
        print(json.dumps(self_test(), indent=2))
        return
    if sys.argv[1:]:
        raise SystemExit("usage: decode_hotgirl_mvmp_instructions.py [--self-test]")
    native_tables = verify_native_tables()
    streams = []
    parse_errors = []
    for resource_hash, path, raw in source_streams():
        try:
            protos = parse_stream(raw)
        except ParseError as exc:
            parse_errors.append({"path": str(path.relative_to(BASE)), "error": str(exc)})
            continue
        for proto in protos:
            normalized = normalize_proto(proto)
            n_transform = decode_n_transform(normalized)
            field_74 = n_transform["field_74"]
            runtime_types = decode_runtime_types(normalized, proto["field_74"])
            pair_map = decode_pair_map(normalized, proto["field_74"])
            first = first_instruction(normalized, n_transform)
            walk = boundary_walk(normalized, n_transform)
            attach_stream_sources(first, raw)
            for header in walk["instructions"]:
                attach_stream_sources(header, raw)
            streams.append({
                "name_hash_u64": resource_hash,
                "resource": str(path.relative_to(BASE)),
                "stream_sha256": hashlib.sha256(raw).hexdigest(),
                "prototype": proto["path"],
                "instruction_value_count": len(normalized["instruction_values"]),
                "flags": decoded_hex(normalized["flags"]),
                "serialization_reversed": normalized["serialization_reversed"],
                "field_3c": decoded_hex(normalized["field_3c"]),
                "field_74_before_N": decoded_hex(proto["field_74"]),
                "field_74_after_N": decoded_hex(field_74),
                "n_transform": n_transform,
                "pair_map": pair_map,
                "runtime_types": compact_types(runtime_types),
                "first_instruction": first,
                "boundary_walk": walk,
            })
    evidence = {
        "schema": "hotgirl-mvmp-instruction-evidence-v1",
        "artifact_sha256": ARTIFACT_SHA256,
        "native_payload_execution": False, "Lua_execution": False,
        "VM_execution": False,
        "source_digests": {
            "executor_asm": digest(ASM_PATH), "executor_decompiled_c": digest(C_PATH),
        },
        "native_facts": {
            "verified_table_bytes": native_tables,
            "byte_anchors": byte_anchors(),
            "handler_semantics": handler_semantics(),
            "executor": "0xd6c930", "dispatch_table": "0x9624c",
            "dispatch_table_entries": handler_rows(),
            "arity_table_source": "GOT-relative byte table at ELF VA 0x97aed",
            "initial_state": {
                "seed": "field[0x74] ^ 0x249a89b4 after N",
                "multiplier": "prototype +0x40 (L word 0)",
                "add": "prototype +0x44 (L word 1)",
                "mix": "x ^= x>>15; x ^= x>>16 after low-byte multiply",
                "effective_first_state": "((mix(seed&255)+add) ^ (seed>>7)) ^ (mix((seed>>16)&255)+add)",
                "pre_loop_xor": "runtime state ^= secondary before reset/dispatch loop",
            },
            "operand_transforms": {
                "K": K_OPERATORS,
                "K_first_operand_salt": "0x1eef",
                "K_later_operand_salt": "0x3dde and subsequent salt increments",
                "no_K": "(operand_ordinal+1)*state + 0x1eef*operand_ordinal, masked to 20 bits",
                "N_rotations": N_ROTATIONS,
                "pair_map": "seed=0x9e37-(field3c^field74)*0x61c8864f; key=rol32(seed,(i&15)+1)",
                "type_bytes": "base=0x1824e2a7-(field3c^field74)*0x61c8864f; key=rol32(base+i*0x9e37,((i+0x2711)&15)+1)",
                "pair_and_type_seed_timing": "use field74 before N; parser consumes them before extension N",
                "N_field74": "sum(u32(rol32(word_i ^ field3c,rotation_i)+old_field74)) modulo 2^32",
                "operand_tag": "parser_normalized_type[pc+j] ^ ((effective_state >> ((8+j)&31)) & 255)",
            },
            "source_ranges_elf_va": {
                "pair_map": ["0xd6a235", "0xd6a2cb"],
                "type_stream": ["0xd6a31a", "0xd6a399"],
                "N_normalization": ["0xd6a650", "0xd6a731"],
                "array_reversal": ["0xd6a92a", "0xd6aa18"],
                "initial_state": ["0xd6d5b8", "0xd6d614", "0xd6d6a0", "0xd6d6f4", "0xd6d835", "0xd6d840"],
                "opcode_reduction": ["0xd6dfad", "0xd6e163"],
                "arity_selection": ["0xd6e163", "0xd6e20b"],
                "header_hash": ["0xd6e22b", "0xd6e4e8"],
                "opcode13_pair_lookup": ["0xd6ef0a", "0xd6ef28"],
            },
        },
        "coverage": {
            "resource_files": len({row["resource"] for row in streams}),
            "prototype_rows": len(streams),
            "parse_errors": parse_errors,
            "first_instruction_headers": sum(
                row["first_instruction"].get("status") == "header_decoded"
                for row in streams),
            "static_boundary_headers": sum(
                len(row["boundary_walk"]["instructions"]) for row in streams),
            "proven_fallthrough_instructions": sum(
                "proven_operation" in header for row in streams
                for header in row["boundary_walk"]["instructions"]),
            "boundary_stop_histogram": dict(sorted(Counter(
                row["boundary_walk"]["status"] for row in streams).items())),
            "first_opcode_histogram": dict(sorted(Counter(
                row["first_instruction"].get("opcode") for row in streams).items())),
            "first_operand_type_histogram": dict(sorted(Counter(
                tag for row in streams
                for tag in row["first_instruction"].get("operand_type_tags", [])).items())),
        },
        "prototypes": streams,
        "limitations": [
            "Static boundaries advance only through admitted normal paths of opcodes 0,1,14; all other handler state updates stop the walk.",
            "No VM values are evaluated or register state executed; symbolic capture/slot operations are descriptions only.",
            "Native helpers are never called; normal-return fallthrough decoding does not prove helper behavior or success.",
            "Computed jumps and external helper calls prevent assigning Lua-level semantic names to most handlers.",
            "Static dispatch and operand transforms do not establish runtime reachability or behavior.",
        ],
    }
    OUT.write_text(json.dumps(evidence, indent=2, ensure_ascii=True), encoding="utf-8")
    print(json.dumps({"output": str(OUT), "prototype_rows": len(streams),
                      "first_instruction_headers": evidence["coverage"]["first_instruction_headers"]},
                     indent=2))


if __name__ == "__main__":
    main()
