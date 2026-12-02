"""Read-only structural disassembler for the observed MVMP v3 serializer.

The native evidence currently proves serialization, constant decoding, and
closure construction. It does not prove a VM opcode format or instruction
semantics. This tool therefore emits raw typed values without assigning an
instruction encoding or executing them.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path

import sys
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from map_hotgirl_resource_names import lua_literal

ROOT = Path(__file__).resolve().parents[1] / "workspace" / "Mobot-layer4-analysis"
DEEP = ROOT / "deep_static"
OUT = ROOT / "resource_disasm"
RESOURCE_DIR = ROOT / "resource_decoded"


class ParseError(ValueError):
    pass


@dataclass(frozen=True)
class ParseLimits:
    max_stream_bytes: int = 32 * 1024 * 1024
    max_depth: int = 128
    max_prototypes: int = 10000
    max_collection_items: int = 1000000
    max_total_values: int = 1000000
    max_total_strings: int = 100000
    max_total_aux_items: int = 1000000
    max_blob_bytes: int = 32 * 1024 * 1024

    def __post_init__(self):
        for name, value in vars(self).items():
            if type(value) is not int or value < 0:
                raise ParseError(f"invalid nonnegative parser limit {name}")
        if self.max_depth > 128:
            raise ParseError("depth limit exceeds the observed native cap 128")


@dataclass
class ParseBudget:
    limits: ParseLimits
    used: dict[str, int] = field(default_factory=dict)

    def charge(self, category: str, amount: int) -> None:
        limit = getattr(self.limits, "max_" + category)
        total = self.used.get(category, 0) + amount
        if amount < 0 or total > limit:
            raise ParseError(f"parser budget exceeded: {category} ({total}>{limit})")
        self.used[category] = total


def u32(raw: bytes, pos: int) -> tuple[int, int]:
    blob, end = take(raw, pos, 4)
    return struct.unpack("<I", blob)[0], end


def take(raw: bytes, pos: int, n: int) -> tuple[bytes, int]:
    if type(pos) is not int or type(n) is not int:
        raise ParseError("stream offset and length must be integers")
    if pos < 0 or n < 0 or pos > len(raw) or n > len(raw)-pos:
        raise ParseError(f"range outside stream at 0x{pos:x}+{n}")
    return raw[pos:pos + n], pos + n


def bounded_count(raw: bytes, pos: int, width: int, budget: ParseBudget,
                  category: str | None = None) -> tuple[int, int]:
    n, end = u32(raw, pos)
    if n > budget.limits.max_collection_items or n > (len(raw)-end)//width:
        raise ParseError(f"invalid bounded count {n} at 0x{pos:x}")
    if category:
        budget.charge(category, n)
    return n, end


def tagged_value(raw: bytes, pos: int, budget: ParseBudget | None = None) -> tuple[dict, int]:
    start = pos
    tag_b, pos = take(raw, pos, 1)
    tag = tag_b[0]
    if tag in (3, 9):
        value, pos = u32(raw, pos)
        value = value if tag == 3 else -value
    elif tag in (4, 5):
        n, pos = u32(raw, pos)
        if budget is not None:
            budget.charge("blob_bytes", n)
        blob, pos = take(raw, pos, n)
        if tag == 4:
            try:
                value = float(blob.decode("ascii"))
            except (ValueError, UnicodeDecodeError) as exc:
                raise ParseError(f"non-numeric numeric-string at 0x{start:x}") from exc
        else:
            value = {"bytes_hex": blob.hex()}
    elif tag == 11:
        x, pos = u32(raw, pos)
        y, pos = u32(raw, pos)
        value = [x, y]
    elif tag in (0, 1, 2, 6, 7, 8, 10):
        value = {0: None, 1: False, 2: True}.get(tag)
    else:
        raise ParseError(f"unknown value tag {tag} at 0x{start:x}")
    return {"offset": start, "tag": tag, "value": value}, pos


def parse_proto(raw: bytes, pos: int, path: str, depth: int, rows: list[dict],
                budget: ParseBudget | None = None) -> int:
    if budget is None:
        budget = ParseBudget(ParseLimits())
    if depth < 0 or depth > budget.limits.max_depth:
        raise ParseError(f"prototype depth exceeds budget in {path}")
    budget.charge("prototypes", 1)
    start = pos
    ncode, pos = bounded_count(raw, pos, 1, budget, "total_values")
    code = []
    for index in range(ncode):
        value, pos = tagged_value(raw, pos, budget)
        code.append({"index": index, **value})

    nstr, pos = bounded_count(raw, pos, 4, budget, "total_strings")
    strings = []
    for index in range(nstr):
        length, pos = u32(raw, pos)
        budget.charge("blob_bytes", length)
        off = pos
        blob, pos = take(raw, pos, length)
        strings.append({
            "index": index, "offset": off, "bytes": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
        })

    ndebug, pos = bounded_count(raw, pos, 4, budget, "total_strings")
    debug = []
    for index in range(ndebug):
        length, pos = u32(raw, pos)
        budget.charge("blob_bytes", length)
        off = pos
        blob, pos = take(raw, pos, length)
        debug.append({"index": index, "offset": off, "bytes": len(blob),
                      "sha256": hashlib.sha256(blob).hexdigest()})

    nchild, pos = bounded_count(raw, pos, 4, budget)
    if nchild > budget.limits.max_prototypes-budget.used["prototypes"]:
        raise ParseError(f"child count exceeds prototype budget in {path}")
    children = []
    for index in range(nchild):
        pos = parse_proto(raw, pos, f"{path}.{index}", depth + 1, rows, budget)
        children.append(f"{path}.{index}")

    fields = []
    budget.charge("total_values", 7)
    for _ in range(7):
        field, pos = tagged_value(raw, pos, budget)
        fields.append(field)
    if any(f["tag"] not in (3, 4, 9) for f in fields[:2]):
        raise ParseError(f"non-numeric seed/parameter field in {path}")
    field_3c, pos = u32(raw, pos)
    reserved_offset = pos
    reserved, pos = u32(raw, pos)
    if reserved != 0:
        raise ParseError(f"reserved field is nonzero in {path}")
    field_74, pos = u32(raw, pos)
    npair, pos = bounded_count(raw, pos, 8, budget, "total_aux_items")
    pairs = []
    for _ in range(npair):
        pair, pos = take(raw, pos, 8)
        pairs.append(pair.hex())
    ntypes, pos = bounded_count(raw, pos, 1, budget)
    budget.charge("blob_bytes", ntypes)
    type_offset = pos
    types, pos = take(raw, pos, ntypes)
    flags, pos = u32(raw, pos)
    has_lines_offset = pos
    has_lines_b, pos = take(raw, pos, 1)
    has_lines = has_lines_b[0]
    if has_lines not in (0, 1):
        raise ParseError(f"invalid line-map presence in {path}")
    lines = []
    if has_lines:
        nlines, pos = bounded_count(raw, pos, 4, budget, "total_aux_items")
        if nlines != ncode:
            raise ParseError(f"line-map count mismatch in {path}")
        for _ in range(nlines):
            line, pos = u32(raw, pos)
            lines.append(line)
    extensions = []
    for marker in b"KLMNO":
        marker_offset = pos
        marker_b, pos = take(raw, pos, 1)
        if marker_b[0] != marker:
            raise ParseError(f"extension marker mismatch in {path}")
        present_b, pos = take(raw, pos, 1)
        present = present_b[0]
        if present not in (0, 1):
            raise ParseError(f"invalid extension presence in {path}")
        ext = {"marker": chr(marker), "offset": marker_offset, "present": bool(present)}
        if present:
            if marker == ord("K"):
                count, pos = bounded_count(raw, pos, 5, budget, "total_aux_items")
                if not 1 <= count <= 8:
                    raise ParseError(f"invalid K operator count in {path}")
                ops = []
                for _ in range(count):
                    tag_b, pos = take(raw, pos, 1)
                    operand, pos = u32(raw, pos)
                    if tag_b[0] >= 5:
                        raise ParseError(f"invalid K operator tag in {path}")
                    if tag_b[0] in (2, 3) and not 1 <= operand <= 31:
                        raise ParseError(f"invalid K shift operand in {path}")
                    ops.append({"tag": tag_b[0], "operand": operand})
                ext["operators"] = ops
            elif marker == ord("L"):
                a, pos = u32(raw, pos)
                b, pos = u32(raw, pos)
                ext["words"] = [a, b]
            elif marker == ord("N"):
                words = []
                for _ in range(4):
                    x, pos = u32(raw, pos)
                    words.append(x)
                ext["words"] = words
            elif marker == ord("O") and depth == 0:
                if marker_offset != len(raw)-99:
                    raise ParseError("root trailer is not in the native footer position")
                trailer, pos = take(raw, pos, 96)
                ext["trailer_sha256"] = hashlib.sha256(trailer).hexdigest()
            else:
                raise ParseError(f"unsupported extension {chr(marker)} in {path}")
        extensions.append(ext)
    if depth == 0 and not extensions[-1]["present"]:
        raise ParseError("root O trailer is required by the native header check")
    end, pos = take(raw, pos, 1)
    if end[0] != 5:
        raise ParseError(f"prototype end marker missing in {path}")

    rows.append({
        "path": path, "depth": depth, "start": start, "end_exclusive": pos,
        "instruction_value_count": ncode, "instruction_values": code,
        "string_count": nstr, "strings": strings,
        "debug_string_count": ndebug, "debug_strings": debug,
        "child_count": nchild, "children": children,
        "scalar_fields": fields, "field_3c": field_3c, "field_74": field_74,
        "reserved_offset": reserved_offset, "has_lines_offset": has_lines_offset,
        "pair_count": npair, "pairs_hex": pairs,
        "type_bytes_offset": type_offset, "type_bytes_hex": types.hex(),
        "flags": flags, "line_count": len(lines), "line_values": lines,
        "extensions": extensions,
    })
    return pos


def parse_stream(raw: bytes, *, limits: ParseLimits | None = None) -> list[dict]:
    limits = limits or ParseLimits()
    if len(raw) > limits.max_stream_bytes:
        raise ParseError("stream byte budget exceeded")
    if raw[:5] != b"MVMP\x03":
        raise ParseError("MVMP v3 header missing")
    rows: list[dict] = []
    end = parse_proto(raw, 5, "root", 0, rows, ParseBudget(limits))
    if end != len(raw):
        raise ParseError(f"unconsumed stream tail {len(raw) - end} bytes")
    return rows


def name_for_hash(analysis: dict, digest: str) -> list[str]:
    for row in analysis["resources"]:
        if row["name_hash_u64"] == digest:
            return row.get("resource_names", [])
    return []


def build_gameapi_bindings(analysis: dict, disassembled: list[dict]) -> dict:
    game = next(x for x in disassembled if x["name_hash_u64"] == "0x6d579bbbf6a4b235")
    names = []
    source = next(x for x in analysis["resources"]
                  if x["name_hash_u64"] == game["name_hash_u64"])
    for s in source["strings"]:
        if s["prototype"] == "root" and s.get("text") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s["text"]):
            names.append({
                "name": s["text"], "prototype": s["prototype"],
                "string_index": s["string_index"], "mvmp_offset": s["offset"],
                "c_type": None, "masked_x86_pattern": None,
                "offset_adjustment": None, "host_elf_va": None,
                "libhotgirl_handler_elf_va": None,
                "status": "bytecode_operand_association_unresolved",
                "evidence": "String is decoded, but no proven LOADK/SETTABLE/CALL operand graph is available.",
            })
    return {
        "schema": "hotgirl-gameapi-bindings-verified-v1",
        "artifact_sha256": analysis["artifact_sha256"],
        "resource": {
            "name_hash_u64": source["name_hash_u64"],
            "resource_names": source.get("resource_names", []),
            "decoded_sha256": source["decoded_sha256"],
            "decoded_bytes": source["decoded_bytes"],
        },
        "verified_binding_count": 0,
        "candidate_identifier_count": len(names),
        "verified_bindings": [],
        "candidate_identifiers": names,
        "native_callbacks_proven_in_libhotgirl": [
            {"name": "SendBroadcastJson", "elf_va": "0x5281ac"},
            {"name": "SendActivityLog", "elf_va": "0x528262"},
            {"name": "SendGameStatus", "elf_va": "0x528476"},
            {"name": "SetTargetNPCIdx", "elf_va": "0x52850e"},
        ],
        "limitations": [
            "No MVMP opcode semantics or operand roles are proven by the available native reader exports.",
            "Constant-pool membership and Lua string identity do not prove registration order.",
            "C type and masked pattern literals remain separate candidates; no 1:1 tuple is asserted.",
            "libMyGame.so is absent, so host ELF VAs remain null.",
        ],
    }


def build_fsm(analysis: dict) -> dict:
    lifecycle = re.compile(
        r"^(Activate|Awake|CheckExecution|HandleChatMessage|HandleMessage|Process|"
        r"Suspend|TaskCompleted|TaskError|Terminate|Update|TimerUpdate|"
        r"UpdateTaskQueue|InsertTaskQueue|GetActiveGoal|GetCurrentGoal)$",
        re.I,
    )
    rows = []
    for resource in analysis["resources"]:
        names = resource.get("resource_names", [])
        if not names:
            continue
        if any("/goals/" in n or "/triggers/" in n or n.endswith("/AutoAI.mpk") for n in names):
            labels = [s for s in resource.get("strings", []) if s.get("text") and lifecycle.match(s["text"])]
            rows.append({
                "resource_names": names, "name_hash_u64": resource["name_hash_u64"],
                "labels": [{"prototype": s["prototype"], "string_index": s["string_index"],
                            "offset": s["offset"], "text": s["text"]} for s in labels],
                "transition_edges": [],
                "primitive_calls": [],
                "evidence_status": "lifecycle_labels_only",
            })
    structures = []
    structure_resource = next(
        (r for r in analysis["resources"]
         if any("Structures.mpk" in n for n in r.get("resource_names", []))),
        None,
    )
    if structure_resource is not None:
        for s in structure_resource.get("strings", []):
            text = s.get("text") or ""
            if s.get("prototype") == "root" and ("typedef struct" in text or "#pragma pack" in text):
                structures.append({
                    "mvmp_offset": s["offset"],
                    "sha256": s["decoded_sha256"],
                    "declared_names": re.findall(
                        r"}\s*([A-Za-z_][A-Za-z0-9_]*)\s*;", text),
                    "text": text,
                    "evidence": "decoded root cdef literal in mpk/dev/Structures.mpk",
                })
    return {
        "schema": "hotgirl-autoai-fsm-static-v1",
        "artifact_sha256": analysis["artifact_sha256"],
        "dispatcher": {
            "run_vm_elf_va": "0xd673bd",
            "autoai_labels": [
                "TriggerManager", "GoalComposite", "ActivityManager",
                "UpdateTaskQueue", "InsertTaskQueue", "Update", "TimerUpdate",
                "ResetAllActivityStatus", "GetCurrentGoal", "GetGoalById",
                "GetActivityCheck", "GetActiveGoal",
            ],
            "status": "labels_and_prototype_membership_only",
        },
        "goal_trigger_resources": rows,
        "layer3_alignment": {
            "train": ["train_getpos", "TrainGoal.mpk"],
            "tree": ["tree_getpos", "tree_getAroundpos", "TreeCollectGoal.mpk",
                     "TreePosGoal.mpk", "TreeSearchGoal.mpk"],
            "seed": ["hatgiong_getpos", "TrongHatGiongGoal.mpk"],
            "bag": ["bag_getlist", "BaggageHandler.mpk"],
            "skill": ["UpgradeSkillGoal.mpk", "SkillHandler.mpk"],
            "quest": ["MainTaskGoal.mpk", "NhiemVuSuMonGoal.mpk", "NhiemVuPhuGoal.mpk"],
        },
        "transition_edges": [],
        "state_enums": [],
        "structures": {
            "status": "direct_cdef_literals",
            "resource": "mpk/dev/Structures.mpk",
            "declarations": structures,
            "limitations": [
                "Declarations are literal cdef text; runtime pointer validity and call-site use are unknown.",
                "No field semantics beyond explicit declaration/comment text are inferred.",
            ],
        },
        "limitations": [
            "String/lifecycle membership does not prove state transitions or priorities.",
            "No opcode semantics were assigned, so no Goal/Trigger call edge is claimed.",
            "No runtime, Lua, MVMP, or native payload execution occurred.",
        ],
    }


def render_text(row: dict) -> str:
    lines = [
        f"# {row['name_hash_u64']} {', '.join(row['resource_names']) or '(unresolved name)'}",
        f"stream_bytes={row['decoded_bytes']} sha256={row['decoded_sha256']}",
        "status=structural-only; opcode semantics unresolved",
        "",
    ]
    for proto in row["prototypes"]:
        lines.append(
            f"prototype {proto['path']} [{proto['start']:#x},{proto['end_exclusive']:#x}) "
            f"values={proto['instruction_value_count']} strings={proto['string_count']} "
            f"children={proto['child_count']}")
        for value in proto["instruction_values"]:
            lines.append(
                f"  v{value['index']:04d} offset={value['offset']:#x} "
                f"tag={value['tag']} value={value['value']!r}")
        lines.append("")
    for native in row.get("native_decoded_prototypes", []):
        lines.append(f"native_decode prototype={native['prototype']} source=0xd6c930")
        walk = native.get("boundary_walk", {})
        decoded = walk.get("instructions", []) or [native["first_instruction"]]
        for instruction in decoded:
            lines.append("  " + json.dumps(instruction, ensure_ascii=True, sort_keys=True))
        lines.append("  decode_boundary=" + json.dumps(
            {k: v for k, v in walk.items() if k != "instructions"}, ensure_ascii=True, sort_keys=True))
        lines.append("")
    return "\n".join(lines)


def production_snapshot() -> dict:
    """Hash every regular BASE file; a concurrent change fails the comparison."""
    entries = {}
    total_bytes = 0
    for path in sorted(ROOT.rglob("*")):
        if path.is_symlink():
            raise ParseError(f"self-test snapshot refuses symlink: {path}")
        if not path.is_file():
            continue
        before = path.stat()
        total_bytes += before.st_size
        if len(entries) >= 20000 or total_bytes > 4 * 1024 * 1024 * 1024:
            raise ParseError("whole-BASE snapshot budget exceeded")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        after = path.stat()
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ParseError(f"file changed during self-test snapshot: {path}")
        entries[path.relative_to(ROOT).as_posix()] = {
            "bytes": after.st_size, "mtime_ns": after.st_mtime_ns,
            "sha256": digest.hexdigest(),
        }
    return entries


def run_self_test() -> dict:
    """Return an in-memory receipt without creating or updating any artifact."""
    before = production_snapshot()
    receipt = {}
    try:
        receipt = parser_self_test()
    finally:
        after = production_snapshot()
        if before != after:
            changed = sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p))
            raise AssertionError(f"BASE changed during self-test (including concurrent writers): {changed[:20]}")
    receipt["read_only_check"] = {
        "scope": str(ROOT), "whole_tree_sha256_and_metadata_unchanged": True,
        "file_count": len(before), "bytes_hashed_per_snapshot": sum(v["bytes"] for v in before.values()),
        "snapshot_manifest_sha256": hashlib.sha256(
            json.dumps(before, sort_keys=True, separators=(",", ":")).encode("utf8")).hexdigest(),
    }
    return receipt


def parser_self_test() -> dict:
    if sys.flags.optimize:
        raise ParseError("self-test requires assertions enabled; do not use Python -O")
    from analyze_hotgirl_mvmp import Parser as ReferenceParser

    # Pinned shipped streams are small, single-prototype examples, not synthetic
    # opcode assumptions. The other parser has its own reader implementation.
    known = (
        ("a682f3478a830d15", 764, 78, 4,
         "b916ba3838156d502e1416005d7efa93ec3bd50d66baebad30fc30fde7fcfa2e",
         "4d7c6ca1bbd97e257a5b03abcd0596f7676dbb9625f8a06042909102f72f5eff"),
        ("f3dd7ad9402db727", 873, 95, 4,
         "6522295d3147d1a689232536a8b7398bed1806037d02569339158919ddc80a60",
         "f2114de2584825e1431f92edfe3090ade7c2e6ed823feea4c331047413484120"),
        ("250c889d2617f238", 2144, 276, 14,
         "41804fda7953b4c6c8e93128882ca7427af11277382384753c9a36e0805f884f",
         "882db26dc61834473bd3b3d0ddb763344a3ec49b891e9576cba523326bf6d049"),
    )
    examples = []
    for name, size, ncode, nstr, stream_digest, proto_digest in known:
        raw = (RESOURCE_DIR / f"{name}.mvmp").read_bytes()
        assert len(raw) == size
        assert hashlib.sha256(raw).hexdigest() == stream_digest
        parsed = parse_stream(raw)
        reference = ReferenceParser(raw).parse()
        assert len(parsed) == len(reference.nodes) == 1
        node, oracle = parsed[0], reference.nodes[0]
        assert node["instruction_value_count"] == ncode
        assert node["string_count"] == nstr
        for key in ("path", "start", "end_exclusive", "instruction_value_count",
                    "string_count", "debug_string_count", "child_count", "children",
                    "scalar_fields", "field_3c", "field_74", "pair_count",
                    "type_bytes_offset", "flags", "line_count"):
            assert node[key] == oracle[key], (name, key)
        tags = {}
        for value in node["instruction_values"]:
            tags[value["tag"]] = tags.get(value["tag"], 0) + 1
            assert set(value) == {"index", "offset", "tag", "value"}
        assert tags == oracle["instruction_tag_counts"]
        assert len(bytes.fromhex(node["type_bytes_hex"])) == oracle["type_bytes"]
        assert hashlib.sha256(raw[node["start"]:node["end_exclusive"]]).hexdigest() == proto_digest
        assert hashlib.sha256(raw[oracle["start"]:oracle["end_exclusive"]]).hexdigest() == proto_digest
        for string, other in zip(node["strings"], reference.strings, strict=True):
            assert (string["index"], string["offset"], string["bytes"], string["sha256"]) == (
                other["string_index"], other["offset"], other["bytes"], other["cipher_sha256"])
        for ext, other in zip(node["extensions"], oracle["extensions"], strict=True):
            assert ext["marker"] == other["marker"]
            assert ext["offset"] == other["offset"]
            assert ext["present"] == other["present"]
            for key in ("operators", "words", "trailer_sha256"):
                assert ext.get(key) == other.get(key)
        examples.append({"name_hash_u64": "0x"+name, "stream_bytes": size,
                         "stream_sha256": stream_digest, "prototype_sha256": proto_digest,
                         "instruction_values": ncode, "constant_strings": nstr,
                         "independent_parser_fields_counts_and_digests_match": True})

    raw = (RESOURCE_DIR / (known[0][0]+".mvmp")).read_bytes()
    node = parse_stream(raw)[0]
    rejected = []

    def reject(label, data, *, limits=None):
        try:
            parse_stream(data, limits=limits)
        except ParseError as exc:
            rejected.append({"case": label, "reason": str(exc)})
        else:
            raise AssertionError(f"invalid input accepted: {label}")

    def changed(offset, payload):
        data = bytearray(raw)
        data[offset:offset+len(payload)] = payload
        return bytes(data)

    reject("wrong_magic", b"XVMP"+raw[4:])
    reject("wrong_version", raw[:4]+b"\x04"+raw[5:])
    for cut in (0, 4, 8, len(raw)//2, len(raw)-1):
        reject(f"truncation_at_{cut}", raw[:cut])
    reject("trailing_byte", raw+b"\0")
    reject("unknown_value_tag", changed(node["instruction_values"][0]["offset"], b"\xff"))
    reject("reserved_nonzero", changed(node["reserved_offset"], struct.pack("<I", 1)))
    reject("wrong_end_marker", changed(len(raw)-1, b"\0"))
    reject("invalid_line_presence", changed(node["has_lines_offset"], b"\x02"))
    k_ext = node["extensions"][0]
    reject("wrong_extension_marker", changed(k_ext["offset"], b"X"))
    reject("invalid_extension_presence", changed(k_ext["offset"]+1, b"\x02"))
    reject("invalid_K_operator_count", changed(k_ext["offset"]+2, struct.pack("<I", 9)))
    reject("invalid_K_operator_tag", changed(k_ext["offset"]+6, b"\xff"))
    reject("invalid_K_shift_count", changed(k_ext["offset"]+6, b"\x02"+struct.pack("<I", 0)))
    reject("missing_root_trailer", changed(node["extensions"][-1]["offset"]+1, b"\0"))
    reject("oversized_instruction_count", changed(5, b"\xff"*4))
    reject("stream_budget", raw, limits=ParseLimits(max_stream_bytes=len(raw)-1))
    reject("prototype_budget", raw, limits=ParseLimits(max_prototypes=0))
    reject("value_budget", raw, limits=ParseLimits(max_total_values=1))
    reject("string_budget", raw, limits=ParseLimits(max_total_strings=0))
    reject("auxiliary_budget", raw, limits=ParseLimits(max_total_aux_items=0))
    reject("blob_budget", raw, limits=ParseLimits(max_blob_bytes=0))
    reject("collection_budget", raw, limits=ParseLimits(max_collection_items=1))
    nested = (RESOURCE_DIR / "a83d02f45534ad37.mvmp").read_bytes()
    reject("depth_budget", nested, limits=ParseLimits(max_depth=0))
    # Low-level helpers must reject negative positions rather than Python slicing
    # from the end of the file.
    for label, operation in (
        ("negative_take_position", lambda: take(raw, -1, 1)),
        ("negative_u32_position", lambda: u32(raw, -4)),
        ("negative_take_length", lambda: take(raw, 0, -1)),
    ):
        try:
            operation()
        except ParseError as exc:
            rejected.append({"case": label, "reason": str(exc)})
        else:
            raise AssertionError(f"invalid low-level range accepted: {label}")

    return {
        "schema": "hotgirl-mvmp-parser-self-test-v1", "passed": True,
        "mode": "read_only_before_main_generation",
        "known_answer_examples": examples, "rejection_count": len(rejected),
        "rejections": rejected, "native_payload_execution": False,
        "Lua_execution": False, "VM_execution": False,
    }


def main() -> None:
    if "--self-test" in sys.argv[1:]:
        print(json.dumps(run_self_test(), indent=2))
        return
    analysis = json.loads((DEEP / "hotgirl_mvmp_analysis.json").read_text(encoding="utf-8"))
    native_path = DEEP / "hotgirl_mvmp_instruction_evidence.json"
    native_rows = {}
    native_digest = None
    if native_path.exists():
        evidence_bytes = native_path.read_bytes()
        evidence = json.loads(evidence_bytes)
        if evidence["artifact_sha256"] != analysis["artifact_sha256"]:
            raise ParseError("native instruction evidence belongs to a different ELF")
        native_digest = hashlib.sha256(evidence_bytes).hexdigest()
        for item in evidence["prototypes"]:
            key = (item["name_hash_u64"], item["prototype"])
            if key in native_rows:
                raise ParseError("duplicate native prototype evidence")
            native_rows[key] = item
    OUT.mkdir(exist_ok=True)
    disassembled = []
    sources = {}
    for path in sorted(RESOURCE_DIR.glob("*.mvmp")):
        sources[path.stem] = path
    # AutoAI is stored as a wrapper record; recover only its literal compressed
    # bytes, matching the existing inert parser, so all 56 streams are emitted.
    for record in analysis["resources"]:
        digest = record["name_hash_u64"][2:]
        if digest in sources:
            continue
        wrapper = ROOT / "resource_recovered" / f"{digest}.bin"
        if wrapper.exists():
            sources[digest] = wrapper
    for digest, path in sorted(sources.items()):
        raw = path.read_bytes()
        if raw.startswith(b"do\nlocal _bc = "):
            off = raw.index(b'"')
            literal, end = lua_literal(raw, off)
            tail = raw[end:].strip()
            if tail != b"local _fn = mvm.run_vm_compressed(_bc)\n_fn()\nend":
                raise ParseError("unexpected MVMP wrapper suffix")
            dec = zlib.decompressobj(-15)
            raw = dec.decompress(literal, 32 * 1024 * 1024 + 1)
            if not dec.eof or dec.unused_data:
                raise ParseError("wrapper DEFLATE did not consume input exactly")
        try:
            prototypes = parse_stream(raw)
            status = "parsed_exactly"
            error = None
        except ParseError as exc:
            prototypes, status, error = [], "parse_failed", str(exc)
        names = name_for_hash(analysis, "0x" + digest)
        row = {
            "name_hash_u64": "0x" + digest, "resource_names": names,
            "resource_path": str(path.relative_to(ROOT)),
            "decoded_bytes": len(raw), "decoded_sha256": hashlib.sha256(raw).hexdigest(),
            "status": status, "error": error, "prototype_count": len(prototypes),
            "prototypes": prototypes,
            "opcode_semantics_status": "unresolved",
            "opcode_mapping": {str(i): None for i in range(28)},
            "native_dispatch_evidence": {
                "run_vm": "0xd673bd",
                "vm_executor": "0xd6c930",
                "vm_opcode_dispatch_table": "0x9624c",
                "typed_value_dispatch_table": "0x96124",
                "typed_value_dispatch_is_not_vm_opcode_table": True,
            },
        }
        decoded_prototypes = []
        for prototype in prototypes:
            native = native_rows.get(("0x" + digest, prototype["path"]))
            if native is None:
                continue
            if native.get("stream_sha256") != row["decoded_sha256"]:
                raise ParseError("native instruction evidence stream digest differs")
            decoded_prototypes.append({
                "prototype": prototype["path"],
                "first_instruction": native["first_instruction"],
                "boundary_walk": native.get("boundary_walk", {}),
            })
        if native_digest is not None:
            row["native_decoded_prototypes"] = decoded_prototypes
            row["native_instruction_evidence"] = {
                "path": native_path.relative_to(ROOT).as_posix(),
                "sha256": native_digest, "status": "partial_static_header_and_boundary_decode",
            }
        disassembled.append(row)
        (OUT / f"{digest}.json").write_text(json.dumps(row, indent=2), encoding="utf-8")
        (OUT / f"{digest}.txt").write_text(render_text(row), encoding="utf-8")

    print(json.dumps({"streams": len(disassembled),
                      "prototypes": sum(d["prototype_count"] for d in disassembled),
                      "structural_only": native_digest is None,
                      "native_partial_decode": native_digest is not None,
                      "reports_updated": False}, indent=2))


if __name__ == "__main__":
    main()
