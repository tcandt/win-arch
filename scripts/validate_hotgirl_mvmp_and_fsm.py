"""Verify retained MVMP/FSM evidence as data, without executing target code."""
from __future__ import annotations

import argparse
import collections
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import zlib

sys.dont_write_bytecode = True
from analyze_hotgirl_mvmp import Parser, decode_string, text_view
from analyze_hotgirl_structures_data import (
    PRIMITIVES, arithmetic, resource_data, struct_blocks, layouts,
)
from disasm_hotgirl_mvmp import parse_stream, production_snapshot, render_text
from inspect_hotgirl_mpk_chunks import Chunk
from map_hotgirl_resource_names import lua_literal, name_hash
from resolve_hotgirl_pic import BASE, ELF, EXPECTED

DEEP = BASE / "deep_static"
RECEIPT = DEEP / "hotgirl_mvmp_executor_validation.json"
REPORT = BASE / "LAYER4_MVMP_AND_FSM_REPORT.md"
SCRIPTS = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def file_sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def local_path(value):
    path = Path(value)
    path = (path if path.is_absolute() else BASE / path).resolve()
    if not path.is_relative_to(BASE.resolve()) or not path.is_file() or path.is_symlink():
        raise ValueError(f"missing or out-of-scope evidence path: {value}")
    return path


def load(value):
    return json.loads(local_path(value).read_text(encoding="utf-8"))


def pointer(document, text):
    if text == "":
        return document
    if not isinstance(text, str) or not text.startswith("/"):
        raise ValueError("requires an RFC 6901 JSON Pointer")
    for token in text[1:].split("/"):
        if re.search(r"~(?![01])", token):
            raise ValueError("invalid JSON Pointer escape")
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(document, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", token):
                raise ValueError("noncanonical JSON array index")
            document = document[int(token)]
        else:
            document = document[token]
    return document


class Audit:
    def __init__(self):
        self.checks = []
        self.counts = collections.Counter()
        self.commitment = hashlib.sha256()

    def check(self, group, label, condition):
        if not condition:
            raise AssertionError(f"{group}: {label}")
        record = {"group": group, "id": label, "passed": True}
        self.commitment.update(json.dumps(record, sort_keys=True).encode("utf-8") + b"\n")
        if self.counts[group] < 128 or group == "report_claims":
            self.checks.append(record)
        self.counts[group] += 1

    def equal(self, group, label, left, right):
        self.check(group, label, type(left) is type(right) and left == right)


def unwrap(raw):
    if raw.startswith(b"do\nlocal _bc = "):
        literal, end = lua_literal(raw, raw.index(b'"'))
        if raw[end:].strip() != b"local _fn = mvm.run_vm_compressed(_bc)\n_fn()\nend":
            raise ValueError("unexpected AutoAI wrapper suffix")
        decoder = zlib.decompressobj(-15)
        raw = decoder.decompress(literal, 32 * 1024 * 1024 + 1)
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError("wrapper DEFLATE has incomplete or trailing input")
        if len(raw) > 32 * 1024 * 1024:
            raise ValueError("wrapper exceeds decoded-byte budget")
    return raw


def check_streams(audit, analysis):
    sources = {r["name_hash_u64"]: r for r in analysis["resources"]}
    jsons = sorted((BASE / "resource_disasm").glob("*.json"))
    jsons = [p for p in jsons if not p.name.endswith(".mpk.json")]
    texts = sorted((BASE / "resource_disasm").glob("*.txt"))
    audit.equal("mvmp_inventory", "resource count", len(sources), 56)
    audit.equal("mvmp_inventory", "root JSON count", len(jsons), 56)
    audit.equal("mvmp_inventory", "root text count", len(texts), 56)
    audit.equal("mvmp_inventory", "JSON stems", {p.stem for p in jsons},
                {h[2:] for h in sources})
    audit.equal("mvmp_inventory", "text stems", {p.stem for p in texts},
                {h[2:] for h in sources})
    prototypes = {}
    strings = {}
    total_protos = total_strings = 0
    for path in jsons:
        document = json.loads(path.read_text(encoding="utf-8"))
        key = document["name_hash_u64"]
        ref = sources[key]
        raw = unwrap(local_path(document["resource_path"]).read_bytes())
        audit.equal("mvmp_streams", key + " exact source hash", sha(raw), ref["decoded_sha256"])
        audit.equal("mvmp_streams", key + " byte length", len(raw), ref["decoded_bytes"])
        audit.equal("mvmp_streams", key + " status", document["status"], "parsed_exactly")
        for field in ("name_hash_u64", "resource_names", "decoded_bytes", "decoded_sha256",
                      "prototype_count", "status"):
            audit.equal("mvmp_metadata", key + " " + field, document[field], ref[field])
        parsed = parse_stream(raw)
        audit.equal("mvmp_streams", key + " complete structural parse",
                    parsed, document["prototypes"])
        audit.equal("mvmp_text", key + " exact text rendering",
                    local_path(path.with_suffix(".txt")).read_text(encoding="utf-8"),
                    render_text(document))
        legacy = Parser(raw).parse()
        audit.equal("mvmp_metadata", key + " all decoded metadata",
                    json.loads(json.dumps(legacy.nodes)), ref["prototypes"])
        audit.equal("mvmp_strings", key + " all decoded strings", legacy.strings, ref["strings"])
        audit.equal("mvmp_metadata", key + " exact consumed bytes", legacy.pos, ref["consumed_bytes"])
        audit.equal("mvmp_metadata", key + " parsed prototype count",
                    len(parsed), ref["prototype_count"])
        audit.equal("mvmp_metadata", key + " decoded string count",
                    len(legacy.strings), ref["string_count"])
        old = {p["path"]: p for p in legacy.nodes}
        total_protos += len(parsed)
        total_strings += len(legacy.strings)
        for proto in parsed:
            label = key + "/" + proto["path"]
            other = old[proto["path"]]
            for field in ("start", "end_exclusive", "instruction_value_count",
                          "string_count", "child_count", "flags", "scalar_fields",
                          "field_3c", "field_74", "pair_count", "type_bytes_offset"):
                audit.equal("mvmp_prototypes", label + "/" + field, proto[field], other[field])
            prototypes[(key, proto["path"])] = proto
        by_string = {(s["prototype"], s["string_index"]): s for s in ref["strings"]}
        for proto in parsed:
            oldproto = old[proto["path"]]
            for entry in proto["strings"]:
                refstring = by_string[(proto["path"], entry["index"])]
                cipher = raw[entry["offset"]:entry["offset"] + entry["bytes"]]
                decoded = decode_string(cipher, oldproto["string_seed"],
                                        refstring["index_after_serialized_reversal"])
                label = key + "/" + proto["path"] + "/" + str(entry["index"])
                audit.equal("mvmp_strings", label + " source geometry",
                            [entry["offset"], entry["bytes"], entry["sha256"]],
                            [refstring["offset"], refstring["bytes"], sha(cipher)])
                audit.equal("mvmp_strings", label + " decoded digest",
                            sha(decoded), refstring["decoded_sha256"])
                audit.equal("mvmp_strings", label + " decoded text", text_view(decoded), refstring["text"])
                strings[(key, proto["path"], entry["index"])] = refstring
    audit.equal("mvmp_inventory", "all prototype count", total_protos, 1095)
    audit.equal("mvmp_inventory", "all string count", total_strings, analysis["string_count"])
    return sources, prototypes, strings


def check_instruction_decoder(audit, elf, analysis, prototypes):
    import decode_hotgirl_mvmp_instructions as decoder

    evidence_path = "deep_static/hotgirl_mvmp_instruction_evidence.json"
    evidence = load(evidence_path)
    audit.equal("instruction_evidence", "schema", evidence["schema"],
                "hotgirl-mvmp-instruction-evidence-v1")
    audit.equal("instruction_evidence", "artifact identity",
                evidence["artifact_sha256"], EXPECTED)
    for field in ("native_payload_execution", "Lua_execution", "VM_execution"):
        audit.check("instruction_evidence", field, evidence[field] is False)
    rows = evidence["prototypes"]
    indexed = {(row["name_hash_u64"], row["prototype"]): row for row in rows}
    audit.equal("instruction_evidence", "unique prototype rows", len(indexed), len(rows))
    audit.equal("instruction_evidence", "complete prototype keys", set(indexed), set(prototypes))
    native = evidence["native_facts"]
    audit.equal("instruction_native_tables", "all native table facts",
                native["verified_table_bytes"], decoder.verify_native_tables())
    audit.equal("instruction_native_tables", "handler inventory",
                native["dispatch_table_entries"], decoder.handler_rows())
    audit.equal("instruction_native_semantics", "handler semantics",
                native["handler_semantics"], decoder.handler_semantics())
    audit.equal("instruction_native_sources", "executor assembly",
                evidence["source_digests"]["executor_asm"],
                file_sha(local_path(decoder.ASM_PATH)))
    audit.equal("instruction_native_sources", "executor pseudocode",
                evidence["source_digests"]["executor_decompiled_c"],
                file_sha(local_path(decoder.C_PATH)))
    anchors = native["byte_anchors"]
    audit.equal("instruction_native_anchors", "complete native byte anchors",
                anchors, decoder.byte_anchors())
    anchor_ids = {row["id"] for row in anchors}
    audit.equal("instruction_native_anchors", "unique anchor IDs", len(anchor_ids), len(anchors))
    for row in anchors:
        raw = bytes.fromhex(row["bytes_hex"])
        address = int(row["elf_va"], 0)
        section = elf.section(address)
        audit.equal("instruction_native_anchors", row["id"] + " exact native bytes",
                    elf.read_file(address, len(raw)), raw)
        audit.equal("instruction_native_anchors", row["id"] + " byte digest",
                    sha(raw), row["sha256"])
        audit.equal("instruction_native_anchors", row["id"] + " source identity",
                    file_sha(local_path(row["source_path"])), row["source_sha256"])
        audit.equal("instruction_native_anchors", row["id"] + " selected ELF",
                    row["source_sha256"], EXPECTED)
        if "source_file_offset" in row:
            audit.equal("instruction_native_anchors", row["id"] + " file offset",
                        section["offset"] + address - section["addr"], row["source_file_offset"])
        if "bytes" in row:
            audit.equal("instruction_native_anchors", row["id"] + " length", len(raw), row["bytes"])
        if "asm_path" in row:
            audit.equal("instruction_native_anchors", row["id"] + " assembly identity",
                        file_sha(local_path(row["asm_path"])), row["asm_sha256"])

    def proof_anchors(value):
        if isinstance(value, dict):
            if "proof_anchors" in value:
                for label in value["proof_anchors"]:
                    audit.check("instruction_native_semantics", label + " cited byte anchor",
                                label in anchor_ids)
            for child in value.values():
                proof_anchors(child)
        elif isinstance(value, list):
            for child in value:
                proof_anchors(child)

    proof_anchors(native["handler_semantics"])
    resource_rows = {row["name_hash_u64"]: row for row in analysis["resources"]}
    first_headers = []
    walks = []
    resources = set()
    for key, resource in resource_rows.items():
        path = BASE / "resource_disasm" / (key[2:] + ".json")
        document = json.loads(path.read_text(encoding="utf-8"))
        raw = unwrap(local_path(document["resource_path"]).read_bytes())
        integration = document["native_instruction_evidence"]
        audit.equal("instruction_integration", key + " source artifact",
                    local_path(integration["path"]), local_path(evidence_path))
        audit.equal("instruction_integration", key + " source digest",
                    integration["sha256"], file_sha(local_path(evidence_path)))
        audit.equal("instruction_integration", key + " qualification",
                    integration["status"], "partial_static_header_and_boundary_decode")
        integrated = document["native_decoded_prototypes"]
        expected_integration = []
        for proto in document["prototypes"]:
            ref = indexed[(key, proto["path"])]
            normalized = decoder.normalize_proto(proto)
            n = decoder.decode_n_transform(normalized)
            header = decoder.first_instruction(normalized, n)
            walk = decoder.boundary_walk(normalized, n)
            decoder.attach_stream_sources(header, raw)
            for item in walk["instructions"]:
                decoder.attach_stream_sources(item, raw)
            label = key + "/" + proto["path"]
            audit.equal("instruction_prototypes", label + " exact stream identity",
                        ref["stream_sha256"], sha(raw))
            audit.equal("instruction_prototypes", label + " selected stream source",
                        local_path(ref["resource"]), local_path(document["resource_path"]))
            for field, value in (
                ("instruction_value_count", len(normalized["instruction_values"])),
                ("flags", decoder.decoded_hex(normalized["flags"])),
                ("serialization_reversed", normalized["serialization_reversed"]),
                ("field_3c", decoder.decoded_hex(normalized["field_3c"])),
                ("field_74_before_N", decoder.decoded_hex(proto["field_74"])),
                ("field_74_after_N", decoder.decoded_hex(n["field_74"])),
            ):
                audit.equal("instruction_prototypes", label + "/" + field, ref[field], value)
            audit.equal("instruction_prototypes", label + " first header",
                        ref["first_instruction"], header)
            audit.equal("instruction_prototypes", label + " bounded static walk",
                        ref["boundary_walk"], walk)
            for field, value in (
                ("n_transform", n),
                ("pair_map", decoder.decode_pair_map(normalized, proto["field_74"])),
                ("runtime_types", decoder.compact_types(
                    decoder.decode_runtime_types(normalized, proto["field_74"]))),
            ):
                audit.equal("instruction_prototypes", label + "/" + field, ref[field], value)
            expected_integration.append({"prototype": proto["path"],
                                         "first_instruction": header, "boundary_walk": walk})
            resources.add(ref["resource"])
            first_headers.append(header)
            walks.append(walk)
        audit.equal("instruction_integration", key + " all native decoded prototypes",
                    integrated, expected_integration)
    coverage = evidence["coverage"]
    audit.equal("instruction_coverage", "resource files", len(resources), coverage["resource_files"])
    audit.equal("instruction_coverage", "prototype rows", len(rows), coverage["prototype_rows"])
    audit.equal("instruction_coverage", "exactly 1095 prototypes", len(rows), 1095)
    audit.equal("instruction_coverage", "first header count",
                sum(r.get("status") == "header_decoded" for r in first_headers),
                coverage["first_instruction_headers"])
    audit.equal("instruction_coverage", "all static boundary headers",
                sum(len(walk["instructions"]) for walk in walks),
                coverage["static_boundary_headers"])
    audit.equal("instruction_coverage", "all proven fallthrough descriptions",
                sum("proven_operation" in header for walk in walks for header in walk["instructions"]),
                coverage["proven_fallthrough_instructions"])
    audit.equal("instruction_coverage", "all static stop statuses",
                dict(sorted(collections.Counter(walk["status"] for walk in walks).items())),
                coverage["boundary_stop_histogram"])
    for field, expected in (
        ("first_opcode_histogram", collections.Counter(r.get("opcode") for r in first_headers)),
        ("first_operand_type_histogram", collections.Counter(
            tag for row in first_headers for tag in row.get("operand_type_tags", []))),
    ):
        audit.equal("instruction_coverage", field, coverage[field],
                    {str(k): v for k, v in sorted(expected.items())})
    audit.equal("instruction_coverage", "no parse errors", coverage["parse_errors"], [])
    return evidence


def check_mpk(audit):
    summary = load("deep_static/hotgirl_mpk_chunks.json")
    audit.equal("mpk_inventory", "artifact identity", summary["artifact_sha256"], EXPECTED)
    audit.equal("mpk_inventory", "chunks", len(summary["chunks"]), 23)
    audit.equal("mpk_inventory", "reported chunks", summary["chunk_count"], 23)
    audit.equal("mpk_inventory", "reported parsed", summary["parsed_count"], 23)
    for row in summary["chunks"]:
        raw = local_path(row["path"]).read_bytes()
        key = row["name_hash_u64"]
        audit.equal("mpk_chunks", key + " digest", sha(raw), row["sha256"])
        audit.equal("mpk_chunks", key + " status", row["status"], "parsed")
        parsed = Chunk(raw).parse()
        for field, value in parsed.items():
            # JSON object keys are strings, including the constant tag counts.
            value = json.loads(json.dumps(value))
            audit.equal("mpk_chunks", key + "/" + field, value, row[field])
    return summary


def check_mpk_native(audit, elf, summary):
    evidence = load("deep_static/hotgirl_mpk_native_disassembly.json")
    native = load("deep_static/hotgirl_mvmp_executor_static.json")
    ordinary = next(t for t in native["dispatch_tables"] if t["role"] == "ordinary_lua_opcode")
    dispatch = {row["opcode"]: row["handler_elf_va"] for row in ordinary["entries"]}
    meanings = {8: ("SETTABUP", "0xd533d8"), 38: ("RETURN", "0xd54a64"),
                44: ("CLOSURE", "0xd53930")}
    audit.equal("mpk_native", "artifact identity", evidence["artifact_sha256"], EXPECTED)
    audit.equal("mpk_native", "native semantics count", len(evidence["native_semantics"]), 3)
    for opcode, (name, handler) in meanings.items():
        row = evidence["native_semantics"][str(opcode)]
        audit.equal("mpk_native", name + " native handler",
                    [row["name"], row["handler_elf_va"], dispatch[opcode]],
                    [name, handler, handler])
        for site in row["evidence"]:
            audit.check("mpk_native_anchors", name + "/" + site,
                        bool(instruction(elf, site).bytes))
    audit.equal("mpk_native", "chunk count", len(evidence["chunks"]), 23)
    audit.equal("mpk_native", "paired JSON outputs",
                len(list((BASE / "resource_disasm/mpk_chunks").glob("*.json"))), 23)
    audit.equal("mpk_native", "paired text outputs",
                len(list((BASE / "resource_disasm/mpk_chunks").glob("*.txt"))), 23)
    originals = {r["name_hash_u64"]: r for r in summary["chunks"]}
    decoded = {}
    for row in evidence["chunks"]:
        key = row["name_hash_u64"]
        ref = originals[key]
        raw = local_path(row["input_path"]).read_bytes()
        audit.equal("mpk_native", key + " source digest", sha(raw), row["sha256"])
        audit.equal("mpk_native", key + " source length", len(raw), row["bytes"])
        audit.equal("mpk_native", key + " original source", row["input_path"], ref["path"])
        parsed = Chunk(raw).parse()
        document = load(row["output_json"])
        audit.equal("mpk_native", key + " output identity",
                    [document["artifact_sha256"], document["sha256"], document["bytes"]],
                    [EXPECTED, sha(raw), len(raw)])
        expected_protos = []
        text = [f"MPK {key}", "Static word fields; only three native-proven mnemonics."]
        for proto in parsed["prototypes"]:
            constants = {c["constant_index"]: c for c in parsed["string_constants"]
                         if c["prototype_offset"] == proto["offset"]}
            words = struct.unpack_from("<" + "I" * proto["instruction_count"],
                                       raw, int(proto["instruction_offset"], 0))
            instructions = []
            for pc, word in enumerate(words):
                op = word & 63
                a, b, c, bx = (word >> 6) & 255, word >> 23, (word >> 14) & 511, word >> 14
                entry = {
                    "pc_zero_based": pc, "file_offset": int(proto["instruction_offset"], 0) + pc * 4,
                    "word_u32": word, "opcode": op, "A": a, "B": b, "C": c, "Bx": bx,
                    "handler_elf_va": dispatch.get(op),
                    "semantic": evidence["native_semantics"].get(str(op)),
                }
                if op == 8:
                    entry["key"] = ({"kind": "constant", "index": b & 255,
                                     "string": constants.get(b & 255)}
                                    if b & 256 else {"kind": "register", "index": b})
                    entry["value"] = ({"kind": "constant", "index": c & 255,
                                       "string": constants.get(c & 255)}
                                      if c & 256 else {"kind": "register", "index": c})
                instructions.append(entry)
                text.append(f"proto={proto['offset']} pc={pc} off={entry['file_offset']:#x} "
                            f"word={word:08x} op={op} A={a} B={b} C={c} Bx={bx} "
                            f"{meanings.get(op, ('UNRESOLVED',))[0]}")
            expected_protos.append({**proto, "instructions": instructions})
        audit.equal("mpk_native_words", key + " all raw word fields",
                    expected_protos, document["prototypes"])
        audit.equal("mpk_native_words", key + " word count",
                    sum(len(p["instructions"]) for p in expected_protos), row["instruction_count"])
        audit.equal("mpk_native_words", key + " text rendering",
                    local_path(row["output_text"]).read_text(encoding="utf-8"), "\n".join(text) + "\n")
        decoded[key] = expected_protos
    unknown = decoded["0xfae4cc9b905e4a15"]
    root = next(p for p in unknown if p["depth"] == 0)
    children = [p for p in unknown if p["depth"] == 1]
    registers, assignments = {}, []
    for entry in root["instructions"]:
        if entry["opcode"] == 44:
            registers[entry["A"]] = entry
        elif entry["opcode"] == 8 and entry["key"]["kind"] == "constant":
            value = entry["value"]
            if value["kind"] != "register" or value["index"] not in registers:
                continue
            closure = registers[value["index"]]
            child = children[closure["Bx"]]
            audit.equal("mpk_empty_closures", child["offset"] + " single instruction",
                        len(child["instructions"]), 1)
            ret = child["instructions"][0]
            audit.equal("mpk_empty_closures", child["offset"] + " zero-return body",
                        [ret["opcode"], ret["A"], ret["B"]], [38, 0, 1])
            assignments.append({
                "name": entry["key"]["string"]["text"], "upvalue": entry["A"],
                "child_index": closure["Bx"], "child_offset": child["offset"],
                "closure_instruction_offset": closure["file_offset"],
                "assignment_instruction_offset": entry["file_offset"],
                "effect": "assign zero-return empty Lua closure", "host_elf_va": None,
            })
    audit.equal("mpk_empty_closures", "six assignments", len(assignments), 6)
    audit.equal("mpk_empty_closures", "complete assignment proof",
                assignments, evidence["unknown_record_static_assignments"])
    null_host_addresses(audit, evidence, "mpk_native")


def check_mpk_core(audit, elf, summary):
    import analyze_hotgirl_mpk_core_fsm as core

    result = load("deep_static/hotgirl_mpk_core_fsm.json")
    audit.equal("mpk_core", "artifact identity", result["artifact_sha256"], EXPECTED)
    for field in ("native_payload_execution", "Lua_execution", "VM_execution"):
        audit.check("mpk_core", field, result[field] is False)
    for field in ("source_inventory", "native_asm"):
        proof = result[field]
        audit.equal("mpk_core_sources", field, file_sha(local_path(proof["path"])), proof["sha256"])
    semantics, anchor_count = core.native_evidence()
    audit.equal("mpk_core_native", "complete native semantics",
                json.loads(json.dumps(semantics)), result["native_semantics"])
    audit.equal("mpk_core_native", "native anchor count", anchor_count,
                result["native_asm"]["anchor_bytes_verified_against_elf"])
    native = load("deep_static/hotgirl_mvmp_executor_static.json")
    dispatch = next(t for t in native["dispatch_tables"] if t["role"] == "ordinary_lua_opcode")
    by_opcode = {row["opcode"]: row["handler_elf_va"] for row in dispatch["entries"]}
    for opcode, row in semantics.items():
        audit.equal("mpk_core_native", str(opcode) + " native dispatch",
                    row["handler_elf_va"], by_opcode[opcode])
        for anchor in row["anchors"]:
            raw = bytes.fromhex(anchor["bytes_hex"])
            audit.equal("mpk_core_native", str(opcode) + "/" + anchor["elf_va"],
                        elf.read_file(int(anchor["elf_va"], 0), len(raw)), raw)
    originals = {row["name_hash_u64"]: row for row in summary["chunks"]}
    modules = result["modules"]
    audit.equal("mpk_core_modules", "complete selected resource set",
                {row["name_hash_u64"] for row in modules}, set(core.TARGETS))
    audit.equal("mpk_core_modules", "unique resources",
                len({row["name_hash_u64"] for row in modules}), len(modules))
    event_proofs = set()
    for module in modules:
        key = module["name_hash_u64"]
        raw = local_path(module["path"]).read_bytes()
        audit.equal("mpk_core_modules", key + " resource digest", sha(raw), module["sha256"])
        audit.equal("mpk_core_modules", key + " resource length", len(raw), module["bytes"])
        recomputed = core.chunk_analysis(originals[key], semantics)
        audit.equal("mpk_core_modules", key + " full constants/CFG/def-use/call result",
                    json.loads(json.dumps(recomputed)), module)
        proto_by_offset = {p["offset"]: p for p in module["prototypes"]}
        for proto in module["prototypes"]:
            label = key + "/" + proto["offset"]
            offset = int(proto["instruction_offset"], 0)
            for entry in proto["instructions"]:
                word = struct.unpack_from("<I", raw, entry["file_offset"])[0]
                audit.equal("mpk_core_words", label + "/" + str(entry["pc"]),
                            [entry["file_offset"], entry["word_u32"], entry["opcode"]],
                            [offset + entry["pc"] * 4, word, word & 63])
            events = proto["analysis"]["events"]
            for event in events:
                event_proofs.add(json.dumps(event, sort_keys=True))
                word = struct.unpack_from("<I", raw, event["instruction_file_offset"])[0]
                audit.equal("mpk_core_events", label + "/" + str(event["pc"]) + "/" + event["kind"],
                            [event["instruction_file_offset"], event["word_u32"], event["opcode"],
                             event["handler_elf_va"]],
                            [offset + event["pc"] * 4, word, word & 63, by_opcode[word & 63]])
            for edge in proto["analysis"]["cfg_edges"]:
                word = struct.unpack_from("<I", raw, edge["instruction_file_offset"])[0]
                audit.equal("mpk_core_cfg", label + "/" + str(edge["from_pc"]) + "/" + str(edge["to"]),
                            [edge["instruction_file_offset"], edge["word_u32"], edge["handler_elf_va"]],
                            [offset + edge["from_pc"] * 4, word, by_opcode[word & 63]])
                audit.check("mpk_core_cfg", label + " bounded successor",
                            0 <= edge["to"] < proto["instruction_count"])
        for binding in module["method_bindings"]:
            event = binding["evidence"]
            proto = proto_by_offset[event["prototype_offset"]]
            audit.check("mpk_core_bindings", key + "/" + str(binding["method"]) + " defining event",
                        event in proto["analysis"]["events"]
                        and event["kind"] == "field_write"
                        and binding["method"] == event["key_literal"]
                        and binding["target_prototype_offset"] == event["closure_child_offset"]
                        and binding["target_prototype_offset"] in proto_by_offset)
    audit.equal("mpk_core_report", "exact rendered core report",
                local_path("reports/MPK_CORE_FSM.md").read_text(encoding="utf-8"), core.render(result))
    null_host_addresses(audit, result, "mpk_core")
    audit.mpk_core_event_proofs = event_proofs
    return result


def check_manifest(audit):
    manifest = load("deep_static/mvmp_executor_decompile_manifest.json")
    audit.equal("decompile_manifest", "schema", manifest["schema"],
                "hotgirl-mvmp-executor-decompile-manifest-v1")
    for field in ("original_binary_sha256", "target_sha256_before", "target_sha256_after"):
        audit.equal("decompile_manifest", field, manifest[field], EXPECTED)
    rows = manifest["functions"]
    audit.equal("decompile_manifest", "function count", len(rows), 20)
    audit.equal("decompile_manifest", "unique functions", len({r["elf_va"] for r in rows}), 20)
    audit.check("decompile_manifest", "selected success", manifest["selected_export_success"] is True)
    by_va = {}
    for run in manifest["export_runs"]:
        for prefix in ("index", "receipt"):
            audit.equal("decompile_runs", run["run"] + "/" + prefix,
                        file_sha(local_path(run[prefix + "_path"])), run[prefix + "_sha256"])
        index = load(run["index_path"])
        receipt = load(run["receipt_path"])
        audit.check("decompile_runs", run["run"] + " selected complete",
                    index["complete_for_selected_inventory"] is True
                    and index["emitted"] == index["attempted"] and index["failed"] == 0
                    and index["unattempted"] == 0 and not index["unresolved_selectors"])
        audit.equal("decompile_runs", run["run"] + " autoanalysis status",
                    run["auto_analysis_completed"], receipt["auto_analysis_completed"])
        audit.equal("decompile_runs", run["run"] + " analysis limit",
                    run["auto_analysis_budget_seconds"], receipt["auto_analysis_budget_seconds"])
        audit.equal("decompile_runs", run["run"] + " imported identity",
                    receipt["sha256"], EXPECTED)
        for entry in index["functions"]:
            by_va[int(entry["address"], 16) - 0x10000] = (entry, run["index_path"])
    audit.equal("decompile_runs", "indexed function total", len(by_va), 20)
    for row in rows:
        va = int(row["elf_va"], 0)
        cpath = local_path(row["c_path"])
        raw = cpath.read_bytes()
        text = raw.decode("utf-8")
        audit.equal("decompile_files", row["elf_va"] + " coordinate",
                    int(row["ghidra_va"], 0), va + 0x10000)
        audit.equal("decompile_files", row["elf_va"] + " exact hash", sha(raw), row["c_sha256"])
        audit.equal("decompile_files", row["elf_va"] + " length", len(raw), row["bytes"])
        audit.equal("decompile_files", row["elf_va"] + " source index",
                    row["source_index_entry"], by_va[va][0])
        audit.equal("decompile_files", row["elf_va"] + " original identity",
                    row["original_binary_sha256"], EXPECTED)
        all_comments = [m.group(0) for m in re.finditer(r"/\*.*?\*/", text, re.S)]
        comments = [comment for comment in all_comments
                    if re.search(r"\b(?:WARNING|ERROR)\b", comment)]
        preambles = [comment for comment in all_comments
                     if comment.startswith("/* Ghidra approximation;")]
        audit.equal("decompile_files", row["elf_va"] + " exact source preambles",
                    preambles, row["source_preamble_comments"])
        audit.equal("decompile_files", row["elf_va"] + " complete warnings",
                    comments, row["decompiler_warning_comments"])
        audit.equal("decompile_files", row["elf_va"] + " warning count",
                    len(comments), row["decompiler_warning_count"])
        audit.check("decompile_files", row["elf_va"] + " symbol/status",
                    row["name"] in text and row["status"] == "exported"
                    and row["source_equivalence"] == "unknown")
    return manifest


def instruction(elf, address):
    address = int(address, 0) if isinstance(address, str) else address
    insn = next(elf.decoder.disasm(elf.read_file(address, 15), address, 1), None)
    if insn is None or insn.address != address:
        raise ValueError(f"no decoded instruction at {address:#x}")
    return insn


def check_native(audit, elf, manifest):
    evidence = load("deep_static/hotgirl_mvmp_executor_static.json")
    audit.equal("executor_native", "artifact identity", evidence["artifact_sha256"], EXPECTED)
    got = int(evidence["got_elf_va"], 0)
    audit.equal("executor_native", "GOT", got, 0xea78f0)
    c_vas = {int(r["elf_va"], 0) for r in manifest["functions"]}
    for row in evidence["functions"]:
        start, end = int(row["elf_va"], 0), int(row["end_exclusive_elf_va"], 0)
        raw = elf.read_file(start, end - start)
        audit.check("executor_native", row["elf_va"] + " selected C", start in c_vas)
        audit.equal("executor_native", row["elf_va"] + " body identity", sha(raw), row["body_sha256"])
        audit.equal("executor_native", row["elf_va"] + " assembly identity",
                    file_sha(local_path(row["assembly_path"])), row["assembly_sha256"])
        insns = list(elf.decoder.disasm(raw, start))
        calls = [{"site_elf_va": hex(i.address), "target_elf_va": hex(i.operands[0].imm)}
                 for i in insns if i.mnemonic == "call" and i.operands[0].type == 2]
        audit.equal("executor_native", row["elf_va"] + " instruction count",
                    len(insns), row["decoded_instructions"])
        audit.equal("executor_native", row["elf_va"] + " direct calls", calls, row["direct_calls"])
    expected = {"mvmp_opcode": (0x9624c, 28), "ordinary_lua_opcode": (0x95df0, 46),
                "typed_value_reader": (0x96124, 11)}
    audit.equal("executor_tables", "three distinct tables",
                {t["role"] for t in evidence["dispatch_tables"]}, set(expected))
    tables = evidence["dispatch_tables"] + [evidence["transform_chain"]]
    for table in tables:
        va = int(table.get("elf_va", table.get("table_elf_va")), 0)
        count = table.get("count", len(table["entries"]))
        if table.get("role") in expected:
            audit.equal("executor_tables", table["role"] + " geometry",
                        (va, count), expected[table["role"]])
        offsets = struct.unpack("<" + "i" * count, elf.read_file(va, count * 4))
        audit.equal("executor_tables", hex(va) + " entry count", len(table["entries"]), count)
        for n, (disp, row) in enumerate(zip(offsets, table["entries"], strict=True)):
            audit.equal("executor_table_entries", hex(va) + "/" + str(n),
                        [row["opcode"], int(row["slot_elf_va"], 0), row["relative_i32"],
                         int(row["handler_elf_va"], 0)],
                        [n, va + 4 * n, disp, (got + disp) & 0xffffffff])
            audit.check("executor_table_entries", hex(va) + "/" + str(n) + " text target",
                        elf.section((got + disp) & 0xffffffff)["name"] == ".text")
        audit.equal("executor_anchors", hex(va) + " dispatch",
                    instruction(elf, table["dispatch_elf_va"]).mnemonic, "jmp")
    architecture = evidence["execution_architecture"]
    anchors = architecture["hook_install_sites"] + [architecture["hook_call_site"]]
    anchors += architecture["ordinary_fetch_sites"]
    anchors += evidence["instruction_shape"]["evidence_sites"]
    anchors += evidence["decompiler_boundary"]["unrecovered_jump_sites"]
    anchors += [site for row in evidence.get("prototype_layout", [])
                for site in row.get("executor_anchor_sites", [])]
    for site in anchors:
        insn = instruction(elf, site)
        audit.check("executor_anchors", site + " file-backed instruction",
                    bool(insn.bytes) and elf.section(insn.address)["name"] == ".text")
    lea = instruction(elf, architecture["hook_install_sites"][0])
    audit.check("executor_anchors", "hook callback PIC address",
                lea.mnemonic == "lea" and lea.operands[-1].type == 3
                and (got + lea.operands[-1].mem.disp) & 0xffffffff
                == int(architecture["hook_callback_elf_va"], 0))
    store = instruction(elf, architecture["hook_install_sites"][-1])
    audit.check("executor_anchors", "hook storage PIC address",
                store.mnemonic == "mov" and store.operands[0].type == 3
                and (got + store.operands[0].mem.disp) & 0xffffffff
                == int(architecture["hook_storage_elf_va"], 0))
    shape = evidence["instruction_shape"]
    audit.equal("executor_tables", "arity bytes",
                list(elf.read_file(int(shape["arity_table_elf_va"], 0), 28)),
                shape["base_slot_counts"])
    return evidence


def check_structures(audit, analysis, strings):
    data = load("deep_static/hotgirl_structures_and_data.json")
    audit.equal("structures", "artifact identity", data["artifact_sha256"], EXPECTED)
    for name, digest in data["input_digests"].items():
        audit.equal("structures_inputs", name, file_sha(local_path("deep_static/" + name)), digest)
    audit.equal("structures_inputs", "native literal evidence",
                file_sha(local_path("native_analysis.json")), data["native_plaintext_evidence_sha256"])
    blocks, coverage = struct_blocks(analysis)
    duplicates = layouts(blocks)
    audit.equal("structures", "all original cdef declarations", blocks, data["literal_blocks"])
    audit.equal("structures", "duplicate definitions preserved",
                duplicates, data["duplicate_struct_names"])
    audit.equal("structures", "complete scan coverage", coverage, data["coverage"]["resources"])
    declarations = [d for b in blocks for d in b["declarations"]]
    audit.equal("structures", "declaration count", len(declarations), 26)
    audit.equal("structures", "field count", sum(len(d["fields"]) for d in declarations), 183)
    known = {name: ctypes.c_ubyte * size for name, size in PRIMITIVES.items()}
    pending = list(declarations)
    while pending:
        progressed = False
        for row in pending[:]:
            fields = []
            for field in row["fields"]:
                kind = field["type"]
                item = ctypes.c_uint32 if "*" in kind else known.get(kind)
                if item is None:
                    break
                count = arithmetic(field["array_expression"]) if field["array_expression"] else 1
                audit.equal("structure_fields", row["name"] + "/" + field["name"] + " array",
                            count, field["element_count"])
                fields.append((field["name"], item * count))
            else:
                model = type(row["name"], (ctypes.Structure,),
                             {"_pack_": 1, "_fields_": fields})
                audit.equal("structure_layouts", row["name"] + "/" + row["size_hex"],
                            ctypes.sizeof(model), row["bytes"])
                for field in row["fields"]:
                    audit.equal("structure_fields", row["name"] + "/" + field["name"] + " offset",
                                getattr(model, field["name"]).offset, field["offset"])
                if row["name"] not in known:
                    known[row["name"]] = model
                pending.remove(row)
                progressed = True
        if not progressed:
            raise AssertionError("unresolved or cyclic structure dependencies")
    for block in blocks:
        source = strings[(block["resource"], block["prototype"], block["string_index"])]
        audit.equal("structure_literals", block["sha256"],
                    sha(block["text"].encode("utf-8")), source["decoded_sha256"])
    mapping = load("deep_static/hotgirl_resource_name_map.json")
    audit.equal("resource_data", "all data fields recomputed",
                json.loads(json.dumps(resource_data(mapping))), data["data_resources"])
    unknown = data["unknown_resource"]
    raw = local_path(unknown["path"]).read_bytes()
    audit.equal("dictionary", "unknown resource identity", sha(raw), unknown["sha256"])
    audit.equal("dictionary", "unknown resource size", len(raw), unknown["bytes"])
    parsed = Chunk(raw).parse()
    audit.equal("dictionary", "unknown constant strings", parsed["string_constants"],
                unknown["constant_strings"])
    candidates = unknown["candidates"]
    names = set()
    matches = []
    for candidate in candidates:
        name = candidate["name"]
        audit.check("dictionary_candidates", name + " unique", name not in names)
        names.add(name)
        h = name_hash(name)
        audit.equal("dictionary_candidates", name + " digest", hex(h), candidate["name_hash_u64"])
        match = h == int(unknown["target_name_hash_u64"], 0)
        audit.equal("dictionary_candidates", name + " match flag", match, candidate["matches_unknown"])
        if match:
            matches.append(candidate)
    audit.equal("dictionary", "candidate count", len(candidates), unknown["candidate_count"])
    audit.equal("dictionary", "matched candidates", matches, unknown["matched_candidates"])
    audit.equal("dictionary", "match count", len(matches), unknown["candidate_match_count"])
    audit.check("dictionary", "unresolved name stays unassigned",
                bool(matches) or unknown["assigned_name"] is None)
    return data


def evidence_refs(audit, node, elf, prototypes):
    """Check structured proof references, retaining text-only conclusions as unknown."""
    found = 0
    if isinstance(node, list):
        for value in node:
            found += evidence_refs(audit, value, elf, prototypes)
    elif isinstance(node, dict):
        if "instruction_file_offset" in node and "word_u32" in node:
            if json.dumps(node, sort_keys=True) in getattr(audit, "mpk_core_event_proofs", set()):
                audit.check("proven_row_evidence", "exact independently recomputed MPK core event", True)
                found += 1
        if "path" in node and "sha256" in node:
            path = local_path(node["path"])
            audit.equal("proven_row_evidence", str(path), file_sha(path), node["sha256"])
            lines = path.read_text(encoding="utf-8").splitlines() if node.get("hits") else []
            for hit in node.get("hits", []):
                audit.equal("proven_row_evidence", str(path) + "/" + str(hit["line"]),
                            lines[hit["line"] - 1].strip(), hit["text"].strip())
            found += 1
        native_bytes = node.get("bytes_hex", node.get("bytes"))
        if "elf_va" in node and isinstance(native_bytes, str):
            raw = bytes.fromhex(native_bytes)
            audit.equal("proven_row_evidence", node["elf_va"] + " native bytes",
                        elf.read_file(int(node["elf_va"], 0), len(raw)), raw)
            found += 1
        if {"resource", "prototype", "instruction_offset", "value"} <= node.keys():
            proto = prototypes[(node["resource"], node["prototype"])]
            off = int(node["instruction_offset"], 0) if isinstance(node["instruction_offset"], str) else node["instruction_offset"]
            values = [v for v in proto["instruction_values"] if v["offset"] == off]
            audit.check("proven_row_evidence", "unique serialized operand", len(values) == 1)
            audit.equal("proven_row_evidence", "serialized operand value", values[0]["value"], node["value"])
            found += 1
        for value in node.values():
            if isinstance(value, (dict, list)):
                found += evidence_refs(audit, value, elf, prototypes)
    return found


def null_host_addresses(audit, document, label):
    count = 0
    if isinstance(document, dict):
        for key, value in document.items():
            if key == "host_elf_va":
                audit.check("host_address_limits", label, value is None)
                count += 1
            if isinstance(value, (dict, list)):
                count += null_host_addresses(audit, value, label + "/" + key)
    elif isinstance(document, list):
        for i, value in enumerate(document):
            count += null_host_addresses(audit, value, label + "/" + str(i))
    return count


def check_proven_row(audit, group, label, row, elf, prototypes):
    status = str(row.get("status", row.get("evidence_status", ""))).lower()
    unresolved = any(word in status for word in ("unresolved", "unknown", "candidate"))
    refs = evidence_refs(audit, row, elf, prototypes)
    audit.check(group, label + " proof or explicit unresolved status", refs > 0 or unresolved)


def check_core_projection(audit, fsm, core):
    methods, calls, writes, effects = [], [], [], []
    for module in core["modules"]:
        by_proto = {row["target_prototype_offset"]: row for row in module["method_bindings"]}
        methods.extend({"module": module["module"], **row} for row in module["method_bindings"])
        for proto in module["prototypes"]:
            binding = by_proto.get(proto["offset"])
            for event in proto["analysis"]["events"]:
                proof = {
                    "module": module["module"], "resource": module["name_hash_u64"],
                    "prototype": proto["offset"], "methods": proto.get("bound_methods", []),
                    "status": "proven_bytecode_expression", "host_elf_va": None,
                    "evidence": event,
                }
                if binding:
                    proof["method_binding_evidence"] = binding["evidence"]
                if event["kind"] in ("call", "iterator_call"):
                    calls.append({**proof, "callee_expression": event["callee"], "runtime_target": None})
                if event["kind"] == "field_write":
                    writes.append({**proof, "field": event["key_literal"],
                                   "value_expression": event["value"]})
                    if (module["module"].endswith("/Goal.mpk")
                            and proto.get("bound_methods")
                            and proto["bound_methods"][0] in ("Activate", "Process", "Suspend", "Awake")
                            and event["table"] == "arg0" and event["key_literal"] == "Status"):
                        effects.append({
                            **proof, "edge_kind": "method_entry_to_state_assignment",
                            "from_method": proto["bound_methods"][0], "to_expression": event["value"],
                            "source_state": None,
                            "limitation": "method effect; no predecessor state or runtime invocation inferred",
                        })
    counts = {
        "modules": len(core["modules"]), "prototypes": sum(len(m["prototypes"]) for m in core["modules"]),
        "method_bindings": len(methods), "symbolic_calls": len(calls), "field_writes": len(writes),
        "method_state_effects": len(effects),
        "cfg_edges": sum(len(p["analysis"]["cfg_edges"]) for m in core["modules"] for p in m["prototypes"]),
    }
    expected = {
        "evidence_path": "deep_static/hotgirl_mpk_core_fsm.json",
        "sha256": file_sha(local_path("deep_static/hotgirl_mpk_core_fsm.json")),
        "method_bindings": methods, "symbolic_calls": calls, "field_writes": writes,
        "method_state_effects": effects, "counts": counts,
    }
    audit.equal("fsm_core_projection", "complete core proof projection", fsm["ordinary_mpk_core"], expected)
    for key, value in counts.items():
        audit.equal("fsm_core_projection", key, fsm["ordinary_mpk_core"]["counts"][key], value)
    audit.equal("fsm_state_assignments", "complete method-entry effects", fsm["transition_edges"], effects)
    audit.equal("fsm_state_assignments", "four method-entry state assignments", len(effects), 4)
    audit.equal("fsm_state_assignments", "exact method-to-assignment expressions",
                {row["from_method"]: row["to_expression"] for row in effects},
                {"Activate": 'arg0["ACTIVE"]', "Process": 'arg0["COMPLETED"]',
                 "Suspend": 'arg0["SUSPEND"]', "Awake": 'arg0["ACTIVE"]'})
    for row in effects:
        audit.check("fsm_state_assignments", row["from_method"] + " predecessor remains unknown",
                    row["source_state"] is None
                    and row["edge_kind"] == "method_entry_to_state_assignment")
    for module in fsm["requested_modules"]:
        selected = [row for row in calls if Path(row["module"]).stem == module["module"]]
        audit.equal("fsm_core_projection", module["module"] + " projected call rows",
                    module["proven_call_edges"], selected)


def check_bindings_fsm(audit, elf, analysis, prototypes, strings, core, instruction_evidence):
    bindings = load("deep_static/hotgirl_gameapi_bindings_verified.json")
    fsm = load("deep_static/hotgirl_fsm_static.json")
    for label, document in (("bindings", bindings), ("fsm", fsm),
                            ("catalog", load("deep_static/hotgirl_gameapi_catalog.json"))):
        audit.equal("bindings_fsm", label + " artifact", document["artifact_sha256"], EXPECTED)
        null_host_addresses(audit, document, label)
    audit.equal("bindings_fsm", "binding count", len(bindings["verified_bindings"]),
                bindings["verified_binding_count"])
    audit.equal("bindings_fsm", "candidate count", len(bindings["candidate_identifiers"]),
                bindings["candidate_identifier_count"])
    game = "0x6d579bbbf6a4b235"
    for row in bindings["candidate_identifiers"]:
        ref = strings[(game, row["prototype"], row["string_index"])]
        audit.equal("bindings_candidates", row["name"], [row["name"], row["mvmp_offset"]],
                    [ref["text"], ref["offset"]])
    for row in bindings["verified_bindings"]:
        audit.check("proven_bindings", str(row.get("name", "binding")) + " structured proof",
                    evidence_refs(audit, row, elf, prototypes) > 0)
    game_proto = next(row for row in instruction_evidence["prototypes"]
                      if row["name_hash_u64"] == game and row["prototype"] == "root")
    walk = game_proto["boundary_walk"]
    expected_frontier = {
        "resource": game, "prototype": "root", "status": walk["status"], "stop_pc": walk["stop_pc"],
        "admitted_instruction_count": sum("proven_operation" in row for row in walk["instructions"]),
        "stop_header": walk["instructions"][-1],
        "evidence": {"path": "deep_static/hotgirl_mvmp_instruction_evidence.json",
                     "sha256": file_sha(local_path("deep_static/hotgirl_mvmp_instruction_evidence.json"))},
    }
    audit.equal("gameapi_frontier", "exact independently decoded instruction frontier",
                bindings["instruction_frontier"], expected_frontier)
    for row in fsm.get("goal_trigger_resources", []):
        key = row["name_hash_u64"]
        for label in row.get("labels", []):
            ref = strings[(key, label["prototype"], label["string_index"])]
            audit.equal("fsm_labels", key + "/" + str(label["offset"]),
                        [label["text"], label["offset"]], [ref["text"], ref["offset"]])
        for field in ("transition_edges", "primitive_calls"):
            for proven in row.get(field, []):
                check_proven_row(audit, "proven_fsm_rows", key + "/" + field,
                                 proven, elf, prototypes)
    for field in ("transition_edges", "state_enums"):
        for row in fsm.get(field, []):
            check_proven_row(audit, "proven_fsm_rows", "global/" + field,
                             row, elf, prototypes)
    autoai = next(r for r in analysis["resources"] if r["name_hash_u64"] == "0x7bc83700ebbd566f")
    words = {s["text"] for s in autoai["strings"]}
    for label in fsm["dispatcher"]["autoai_labels"]:
        audit.check("fsm_labels", "dispatcher/" + label, label in words)
    mpk = load("deep_static/hotgirl_mpk_chunks.json")
    mpk_rows = {row["name_hash_u64"]: row for row in mpk["chunks"]}
    mpk_strings = {
        (row["name_hash_u64"], s["prototype_offset"], s["constant_index"]): s
        for row in mpk["chunks"] for s in row["string_constants"]
    }
    resource_rows = {row["name_hash_u64"]: row for row in analysis["resources"]}
    mapping = load("deep_static/hotgirl_resource_name_map.json")["mappings"]
    resource_names = {row["name_hash_u64"]: row["resource_names"] for row in mapping}

    def literal(key, row, fmt):
        if fmt == "MPK":
            ref = mpk_strings[(key, row["prototype"], row["string_index"])]
            offset = int(ref["offset"], 0)
        else:
            audit.equal("fsm_module_literals", "MVMP format", fmt, "MVMP3")
            ref = strings[(key, row["prototype"], row["string_index"])]
            offset = ref["offset"]
        audit.equal("fsm_module_literals", key + "/" + str(row["offset"]),
                    [row["offset"], row["text"]], [offset, ref["text"]])

    modules = fsm["requested_modules"]
    audit.equal("fsm_modules", "unique requested modules",
                len({row["module"] for row in modules}), len(modules))
    for module in modules:
        observed = set()
        for row in module["resources"]:
            key, fmt = row["resource_hash"], row["format"]
            observed.add((key, fmt))
            expected_names = resource_names[key]
            audit.equal("fsm_modules", module["module"] + "/" + key + " names",
                        row["resource_names"], expected_names)
            count = (len(mpk_rows[key]["prototypes"]) if fmt == "MPK"
                     else resource_rows[key]["prototype_count"])
            audit.equal("fsm_modules", module["module"] + "/" + key + " prototype count",
                        row["prototype_count"], count)
            for entry in row["lifecycle_literals"] + row["primitive_literals"]:
                literal(key, entry, fmt)
        expected_resources = {
            (key, "MVMP3") for key, row in resource_rows.items()
            if any(Path(name).stem == module["module"] for name in row["resource_names"])
        } | {
            (row["name_hash_u64"], "MPK") for row in mapping
            if row["name_hash_u64"] in mpk_rows
            and any(Path(name).stem == module["module"] for name in row["resource_names"])
        }
        audit.equal("fsm_modules", module["module"] + " complete resource set",
                    observed, expected_resources)
        for field in ("proven_call_edges", "proven_transition_edges"):
            for row in module.get(field, []):
                check_proven_row(audit, "proven_fsm_rows", module["module"] + "/" + field,
                                 row, elf, prototypes)
    for command in fsm["layer3_command_evidence"]:
        observed = set()
        for row in command["literal_occurrences"]:
            key, fmt = row["resource"], row["format"]
            literal(key, row, fmt)
            audit.equal("layer3_literals", command["command"] + " text",
                        row["text"], command["command"])
            observed.add((key, fmt, row["prototype"], row["string_index"], row["offset"]))
        expected = {
            (key, "MVMP3", proto, index, row["offset"])
            for (key, proto, index), row in strings.items() if row["text"] == command["command"]
        } | {
            (key, "MPK", proto, index, int(row["offset"], 0))
            for (key, proto, index), row in mpk_strings.items() if row["text"] == command["command"]
        }
        audit.equal("layer3_literals", command["command"] + " complete literal occurrences",
                    observed, expected)
        if command.get("one_to_one_alignment_proven") is True:
            audit.check("layer3_literals", command["command"] + " structured alignment proof",
                        evidence_refs(audit, command, elf, prototypes) > 0)
    check_core_projection(audit, fsm, core)
    registry = load("deep_static/hotgirl_lua_bindings.json")
    from recover_hotgirl_strings import fnv1a
    string_catalog = load("deep_static/hotgirl_strings_catalog.json")
    audit.equal("native_callback_names", "native string artifact identity",
                string_catalog["sha256"], EXPECTED)
    expected = {
        "SendBroadcastJson": 0x5281ac, "SendActivityLog": 0x528262,
        "SendGameStatus": 0x528476, "SetTargetNPCIdx": 0x52850e,
        "logw": 0x64c5ec, "logc": 0x64cc06, "logf": 0x64cc12, "locale": 0x64d1bc,
        "getbase": 0x68c3f2, "readResource": 0x68caae, "executeScript": 0x68d3f0,
        "using": 0x7bffde, "declare": 0x7c0284, "reclass": 0x7c03d4,
    }
    pairs = registry["registrations"]
    audit.equal("native_callbacks", "fourteen registrations", len(pairs), 14)
    audit.equal("native_callbacks", "exact name-handler pairs",
                {p["name"]: int(p["handler_elf_va"], 0) for p in pairs}, expected)
    for row in pairs:
        audit.equal("native_callbacks", row["name"] + " Ghidra coordinate",
                    int(row["handler_ghidra_va"], 0), int(row["handler_elf_va"], 0) + 0x10000)
        name = row["decoded_name_evidence"]
        audit.equal("native_callbacks", row["name"] + " decoded name", name["text"], row["name"])
        matches = [source for source in string_catalog["strings"]
                   if all(source.get(key) == value for key, value in name.items())]
        audit.equal("native_callback_names", row["name"] + " unique decoder source", len(matches), 1)
        source = matches[0]
        # The decoder hashes the contiguous cache, including its terminal NUL.
        decoded = row["name"].encode(source["encoding"]) + b"\0"
        audit.equal("native_callback_names", row["name"] + " NUL-terminated byte length",
                    len(decoded), source["bytes"])
        audit.equal("native_callback_names", row["name"] + " NUL-terminated string identity",
                    sha(decoded), name["decoded_sha256"])
        checksum = hex(fnv1a(decoded))
        audit.equal("native_callback_names", row["name"] + " full-cache FNV",
                    checksum, name["fnv1a"])
        audit.check("native_callback_names", row["name"] + " decoder checksum comparison",
                    any(proof["values"] == [checksum, checksum]
                        and proof["hash_value"] == checksum
                        for proof in source["checksum_comparisons"]))
        audit.check("native_callbacks", row["name"] + " C/machine proof",
                    evidence_refs(audit, row, elf, prototypes) > 0)
        proof = row["handler_argument_C"]
        text = local_path(proof["path"]).read_text(encoding="utf-8").lower()
        audit.check("native_callbacks", row["name"] + " C handler address",
                    f"{int(row['handler_ghidra_va'], 0):08x}" in text)
    return bindings, fsm


def check_report_claims(audit):
    claims = load("deep_static/hotgirl_mvmp_report_claims.json")["claims"]
    report = REPORT.read_text(encoding="utf-8")
    audit.check("report_claims", "nonempty claim ledger", bool(claims))
    ids = set()
    documents = {}
    for row in claims:
        audit.check("report_claims", row["id"] + " unique ID", row["id"] not in ids)
        ids.add(row["id"])
        path = row["path"]
        if path not in documents:
            documents[path] = load(path)
        document = documents[path]
        actual = pointer(document, row["pointer"])
        audit.equal("report_claims", row["id"] + " exact source value", actual, row["expected"])
        token = row["report_token"]
        audit.check("report_claims", row["id"] + " report token",
                    isinstance(token, str) and bool(token) and token in report)
    return len(claims)


def parser_subprocess(audit):
    before = production_snapshot()
    process = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS / "disasm_hotgirl_mvmp.py"), "--self-test"],
        capture_output=True, text=True, timeout=240,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    after = production_snapshot()
    audit.equal("parser_self_test", "whole BASE hash/size/mtime unchanged", after, before)
    audit.equal("parser_self_test", "subprocess return code", process.returncode, 0)
    receipt = json.loads(process.stdout)
    audit.check("parser_self_test", "self-test passed", receipt.get("passed") is True)
    return {"command": [sys.executable, "-B", str(SCRIPTS / "disasm_hotgirl_mvmp.py"), "--self-test"],
            "receipt": receipt, "whole_base_files_before": len(before),
            "whole_base_files_after": len(after), "hash_and_metadata_unchanged": True,
            "stderr": process.stderr}


def artifact_inventory():
    excluded = {"ghidra-state", "projects", "runtime_cache", "__pycache__"}
    rows = []
    for path in sorted(BASE.rglob("*")):
        if not path.is_file() or path == RECEIPT or any(p in excluded for p in path.relative_to(BASE).parts):
            continue
        if path.suffix.lower() not in (".json", ".md"):
            continue
        rows.append({"path": path.relative_to(BASE).as_posix(), "bytes": path.stat().st_size,
                     "sha256": file_sha(path)})
    return rows


def check_inventory_snapshots(audit, inventory, before, after):
    excluded = {"ghidra-state", "projects", "runtime_cache", "__pycache__"}
    receipt_name = RECEIPT.relative_to(BASE).as_posix()
    expected_paths = {
        name for name in before
        if name != receipt_name and Path(name).suffix.lower() in (".json", ".md")
        and not any(part in excluded for part in Path(name).parts)
    }
    audit.equal("artifact_digest_inventory", "complete selected path set",
                {row["path"] for row in inventory}, expected_paths)
    audit.equal("artifact_digest_inventory", "unique inventory paths",
                len({row["path"] for row in inventory}), len(inventory))
    for row in inventory:
        name = row["path"]
        for label, snapshot in (("before", before), ("after", after)):
            audit.equal("artifact_digest_inventory", name + "/" + label + "/sha256",
                        row["sha256"], snapshot[name]["sha256"])
            audit.equal("artifact_digest_inventory", name + "/" + label + "/bytes",
                        row["bytes"], snapshot[name]["bytes"])


def check_report_validation_summary(audit, report, claims):
    group = "report_validation_summary"
    if group in audit.counts:
        raise ValueError("report validation summary must be checked exactly once")
    markers = re.findall(r"(?m)^<!-- VALIDATOR_SUMMARY (\{[^\r\n]*\}) -->$", report)
    if len(markers) != 1:
        raise ValueError("report requires exactly one VALIDATOR_SUMMARY JSON marker")
    current = json.loads(markers[0])
    groups = {**dict(audit.counts), group: 1}
    expected = {
        "passed": True,
        "check_count": sum(audit.counts.values()) + 1,
        "group_check_counts": groups,
        "report_claim_count": claims,
    }
    table = "\n".join([
        "| Validation group | Checks |",
        "|---|---:|",
        *(f"| `{name}` | {count} |" for name, count in groups.items()),
        f"| **Total** | **{expected['check_count']}** |",
        f"| Report claims | {claims} |",
    ])
    current_json = json.dumps(current, sort_keys=True)
    expected_json = json.dumps(expected, sort_keys=True)
    table_matches = report.count("\n" + table + "\n")
    if current_json != expected_json or table_matches != 1:
        declared_groups = current.get("group_check_counts", {})
        if not isinstance(declared_groups, dict):
            declared_groups = {}
        table_match = re.search(
            r"(?m)^\| Validation group \| Checks \|\n\|---\|---:\|\n((?:\|[^\n]*\|\n)+)",
            report,
        )
        table_rows = re.findall(r"(?m)^\| `([^`]+)` \| ([0-9]+) \|$",
                                table_match[1] if table_match else "")
        table_groups = {name: int(count) for name, count in table_rows}
        diagnostic = {
            "validation_summary_mismatch": True,
            "declared_total": current.get("check_count"),
            "executed_total": expected["check_count"],
            "declared_claims": current.get("report_claim_count"),
            "executed_claims": claims,
            "summary_json_matches": current_json == expected_json,
            "exact_table_matches": table_matches,
            "group_count_deltas": {
                name: {"declared": declared_groups.get(name), "executed": groups.get(name)}
                for name in sorted(set(declared_groups) | set(groups))
                if declared_groups.get(name) != groups.get(name)
            },
            "table_count_deltas": {
                name: {"report": table_groups.get(name), "executed": groups.get(name)}
                for name in sorted(set(table_groups) | set(groups))
                if table_groups.get(name) != groups.get(name)
            },
            "expected_group_order": list(groups),
            "report_group_order": [name for name, _ in table_rows],
        }
        print(json.dumps(diagnostic, sort_keys=True), file=sys.stderr)
    audit.equal(
        group, "current summary and human table match executed checks",
        (current_json, table_matches),
        (expected_json, 1),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true",
                        help="run parser regression subprocess with whole-BASE immutability checks; write nothing")
    parser.add_argument("--no-write", action="store_true", help="validate everything without writing a receipt")
    options = parser.parse_args()
    if not __debug__:
        raise ValueError("run with assertions enabled, without Python -O")
    audit = Audit()
    test = parser_subprocess(audit)
    if options.self_test:
        print(json.dumps({"passed": True, "groups": dict(audit.counts), "parser_self_test": test}, indent=2))
        return
    before = production_snapshot()
    elf = ELF(BASE / "elf_copies/libhotgirl-x86.so")
    audit.equal("original_binary", "full SHA-256", elf.sha, EXPECTED)
    analysis = load("deep_static/hotgirl_mvmp_analysis.json")
    audit.equal("original_binary", "MVMP analysis identity", analysis["artifact_sha256"], EXPECTED)
    _, prototypes, strings = check_streams(audit, analysis)
    instruction_evidence = check_instruction_decoder(audit, elf, analysis, prototypes)
    mpk = check_mpk(audit)
    check_mpk_native(audit, elf, mpk)
    core_evidence = check_mpk_core(audit, elf, mpk)
    manifest = check_manifest(audit)
    check_native(audit, elf, manifest)
    check_structures(audit, analysis, strings)
    bindings, fsm = check_bindings_fsm(audit, elf, analysis, prototypes, strings,
                                       core_evidence, instruction_evidence)
    claims = check_report_claims(audit)
    inventory = artifact_inventory()
    after = production_snapshot()
    audit.equal("validation_immutability", "all input hashes and metadata unchanged", after, before)
    check_inventory_snapshots(audit, inventory, before, after)
    audit.equal("original_binary", "full SHA-256 after validation",
                file_sha(BASE / "elf_copies/libhotgirl-x86.so"), EXPECTED)
    check_report_validation_summary(audit, REPORT.read_text(encoding="utf-8"), claims)
    result = {
        "schema": "hotgirl-mvmp-executor-validation-v2", "passed": True,
        "artifact_sha256": EXPECTED, "native_payload_execution": False,
        "Lua_execution": False, "VM_execution": False,
        "check_count": sum(audit.counts.values()), "group_check_counts": dict(audit.counts),
        "checks": audit.checks, "parser_self_test": test,
        "check_delivery": {
            "retained": len(audit.checks), "per_group_sample_limit": 128,
            "all_report_claim_checks_retained": True,
            "executed_check_stream_sha256": audit.commitment.hexdigest(),
            "omitted_sample_counts": {group: max(0, count - 128)
                                     for group, count in audit.counts.items()
                                     if count > 128 and group != "report_claims"},
        },
        "whole_base_validation_snapshot": {"files": len(before), "hash_and_metadata_unchanged": True},
        "report_claim_count": claims, "artifact_json_and_report_markdown": inventory,
        "artifact_inventory_exclusions": ["this receipt (circular)", "ghidra-state", "projects",
                                         "runtime_cache", "__pycache__", "non-JSON/non-Markdown"],
        "observed_counts": {"stream_json": 56, "stream_text": 56, "prototypes": len(prototypes),
                            "decoded_strings": len(strings), "mpk_chunks": 23, "C_exports": 20,
                            "native_instruction_prototypes": len(instruction_evidence["prototypes"]),
                            "mpk_core_modules": len(core_evidence["modules"]),
                            "mpk_core_method_bindings": sum(len(m["method_bindings"])
                                                            for m in core_evidence["modules"]),
                            "verified_gameapi_bindings": len(bindings["verified_bindings"]),
                            "global_fsm_edges": len(fsm.get("transition_edges", []))},
        "limitations": ["Validation confirms explicit retained facts and proof references.",
                        "It does not turn unresolved opcode semantics or absent host VAs into established facts."],
    }
    if not options.no_write:
        temporary = RECEIPT.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(result, ensure_ascii=True, indent=2), encoding="utf-8")
        temporary.replace(RECEIPT)
    print(json.dumps({key: result[key] for key in
                      ("passed", "check_count", "group_check_counts", "observed_counts",
                       "report_claim_count")}, indent=2))


if __name__ == "__main__":
    main()
