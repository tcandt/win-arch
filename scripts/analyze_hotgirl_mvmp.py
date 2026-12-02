"""Bounded, inert MVMP serializer parsing and static constant-string recovery.

This is a byte reader, not an interpreter. It never invokes decoded opcodes,
Lua, native target code, or recovered function pointers.
"""
from __future__ import annotations

import collections
import argparse
import hashlib
import json
import math
import re
import struct
import sys

sys.dont_write_bytecode = True
from map_hotgirl_resource_names import lua_literal
from resolve_hotgirl_pic import BASE, ELF, save

MASK = 0xffffffff
SENSITIVE = re.compile(r"(?:password|authorization|bearer|token|secret|private.?key)\s*[:=]\s*\S+", re.I)
TASK = re.compile(r"activityTab|toolTab|train|tree|hatgiong|collect|bag|skill|faction|monster|npc|map|quest|move|path|task|goal|trigger|state", re.I)
API = re.compile(r"GameAPI|GetFunctionAddress|SendActivityLog|SendGameStatus|SetTargetNPCIdx|AddNpc|Execute_Script|ffi|cdef|declare|reclass|using|require|struct|typedef", re.I)


class ParseError(ValueError):
    pass


def rol32(v, n):
    return ((v << n) | (v >> (32-n))) & MASK


def decode_string(cipher, seed, index):
    # The original stream is the first state in ELF 0xd68ed2..0xd69057.
    state = math.fmod(seed*65537.0 + (index+1)*8191.0, 2147483648.0)
    out = bytearray()
    for j, c in enumerate(cipher):
        state = math.fmod(state*1103515245.0+12345.0, 2147483648.0)
        k1 = math.floor(state/65536.0) % 256
        state = math.fmod(state*1103515245.0+12345.0, 2147483648.0)
        k2 = math.floor(state/256.0) % 256
        key = (k1 + 3*k2 + (j+1)*7) % 256
        out.append(c ^ (key or 0xad))
    return bytes(out)


def text_view(raw):
    try:
        text = raw.decode("utf8")
    except UnicodeDecodeError:
        return None
    if any(ord(c) < 32 and c not in "\n\r\t" for c in text):
        return None
    return "[REDACTED]" if SENSITIVE.search(text) else text


def location(s):
    return {k: s[k] for k in ("prototype", "string_index", "offset", "bytes", "decoded_sha256", "text")}


def functional_group(text):
    # Token boundaries avoid false matches such as Compose/Pos and SelList/Sell.
    tokens = {t.lower() for t in re.findall(
        r"[A-Z]+(?=[A-Z][a-z]|$)|[A-Z]?[a-z]+|[0-9]+", text)}
    for group, words in (
        ("inventory_trade", {"item", "inventory", "trade", "shop", "buy", "sell", "money", "bag"}),
        ("skills_faction", {"skill", "faction", "property", "level"}),
        ("movement_map", {"move", "map", "pos", "path", "world"}),
        ("npc_combat", {"npc", "monster", "fight", "target", "horse"}),
        ("task_quest", {"task", "quest", "goal"}),
        ("network", {"net", "protocol", "command", "team"}),
        ("status", {"status", "loading", "revive", "time", "pk"}),
        ("login_ui", {"ui", "kui", "wnd", "login", "window", "windows", "server", "player"}),
        ("host_bridge", {"function", "script", "got", "core", "shell", "director", "init"}),
    ):
        if tokens & words:
            return group
    return "other"


def gameapi_catalog(resources, artifact_sha256):
    game = next(r for r in resources if r["name_hash_u64"] == "0x6d579bbbf6a4b235")
    roots = [s for s in game["strings"] if s["prototype"] == "root"]
    pattern = re.compile(r"(?:[0-9A-Fa-f]{2}|\?\?)(?:\s+(?:[0-9A-Fa-f]{2}|\?\?)){3,}")
    types = [s for s in game["strings"] if s["text"] and re.search(r"\(\s*\*\s*\)\s*\(", s["text"])]
    signatures = [s for s in roots if s["text"] and pattern.fullmatch(s["text"])]
    identifiers = []
    for i, s in enumerate(roots):
        text = s["text"] or ""
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", text):
            continue
        near = roots[max(0, i-2):i]+roots[i+1:i+3]
        role = ("host_symbol_candidate" if re.match(r"K[A-Z]|Lua[A-Z]|Ui[A-Z]|cocos2d_", text)
                or text in ("Execute_Script", "ToggleAutoFight") else "Lua_member_or_module_candidate")
        identifiers.append({
            **location(s), "role_candidate": role, "functional_group": functional_group(text),
            "host_elf_va": None, "libhotgirl_handler_elf_va": None,
            "neighbor_pattern_candidates": [location(x) for x in near if x["text"] and pattern.fullmatch(x["text"])],
            "neighbor_type_candidates": [location(x) for x in near if x in types],
            "association_confidence": "constant-pool adjacency only; declaration object operands not reconstructed",
        })
    groups = []
    for proto in game["prototypes"]:
        strings = [s for s in game["strings"] if s["prototype"] == proto["path"]]
        textset = {s["text"] for s in strings}
        if textset & {"ffi", "cast", "GetFunctionAddress", "SetTargetNPCIdx"}:
            groups.append({
                "prototype": proto["path"], "start": proto["start"], "end_exclusive": proto["end_exclusive"],
                "strings": [location(s) for s in strings],
                "qualification": "same-prototype constant membership; no VM call order claimed",
            })
    result = {
        "schema": "hotgirl-gameapi-static-v1", "artifact_sha256": artifact_sha256,
        "resource": {"name": "mpk/GameAPI.mpk", "name_hash_u64": game["name_hash_u64"],
                     "mvmp_sha256": game["decoded_sha256"], "bytes": game["decoded_bytes"]},
        "native_payload_execution": False, "VM_execution": False,
        "root_prototype": {"instruction_values": 6730, "direct_children": 61},
        "root_identifier_count": len(identifiers), "masked_pattern_count": len(signatures),
        "function_pointer_type_occurrences": len(types),
        "root_identifiers": identifiers,
        "masked_pattern_literals": [location(s) for s in signatures],
        "function_pointer_type_literals": [location(s) for s in types],
        "cooccurring_api_method_groups": groups,
        "limitations": [
            "Decoded names and C type spellings are observed static literals.",
            "Functional groups are name-token classifications, not proven behavior or call edges.",
            "Interned constant-pool order alone does not prove name-pattern-type descriptor pairing.",
            "Own Lua method names and host target names remain candidates without decoded VM operands.",
            "Host function addresses and libhotgirl handler addresses are unknown; null does not mean zero.",
            "libMyGame.so is absent from the selected elf_copies artifact set.",
            "No function pointer was resolved or invoked; no signature scan against a live process occurred.",
        ],
    }
    save(BASE/"deep_static/hotgirl_gameapi_catalog.json", result)


class Parser:
    def __init__(self, raw):
        if raw[:5] != b"MVMP\x03":
            raise ParseError("requires observed MVMP version 3")
        self.raw, self.pos = raw, 5
        self.nodes, self.strings = [], []

    def take(self, n):
        if n < 0 or n > len(self.raw)-self.pos:
            raise ParseError(f"range exceeds input at {self.pos:#x}: {n}")
        start = self.pos
        self.pos += n
        return self.raw[start:self.pos]

    def byte(self):
        return self.take(1)[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def count(self, width=1):
        n = self.u32()
        if n > 1000000 or n*width > len(self.raw)-self.pos:
            raise ParseError(f"invalid bounded count {n} at {self.pos-4:#x}")
        return n

    def string(self):
        n = self.count()
        off = self.pos
        return {"offset": off, "bytes": self.take(n)}

    def value(self):
        off = self.pos
        tag = self.byte()
        if tag == 3:
            val = self.u32()
        elif tag == 9:
            val = -self.u32()
        elif tag == 4:
            val = self.string()
            try:
                val = float(val["bytes"].decode("ascii"))
            except (ValueError, UnicodeDecodeError):
                raise ParseError(f"non-numeric numeric-string at {off:#x}")
        elif tag == 5:
            val = self.string()
        elif tag == 11:
            val = [self.u32(), self.u32()]
        elif tag in (0, 1, 2, 6, 7, 8, 10):
            val = {1: False, 2: True}.get(tag)
        else:
            raise ParseError(f"unknown value tag {tag} at {off:#x}")
        return {"offset": off, "tag": tag, "value": val}

    def prototype(self, path="root", depth=0):
        if depth > 128 or len(self.nodes) > 100000:
            raise ParseError("prototype budget exceeded")
        start = self.pos
        row = {"path": path, "start": start}
        self.nodes.append(row)
        ncode = self.count()
        code = [self.value() for _ in range(ncode)]
        nstr = self.count(4)
        strings = [self.string() for _ in range(nstr)]
        ndebug = self.count(4)
        debug = [self.string() for _ in range(ndebug)]
        nchild = self.count(4)
        children = [self.prototype(f"{path}.{i}", depth+1) for i in range(nchild)]
        fields = [self.value() for _ in range(7)]
        if any(f["tag"] not in (3, 4, 9) for f in (fields[0], fields[1])):
            raise ParseError(f"non-numeric seed/parameter count in {path}")
        scalar = [f["value"] for f in fields]
        vararg = bool(scalar[2])
        seed = scalar[0] - math.fmod(ncode*7.0+scalar[1]*13.0+(31.0 if vararg else 0), 1048576.0)
        field3c = self.u32()
        reserved = self.u32()
        if reserved != 0:
            raise ParseError(f"nonzero reserved field in {path}")
        field74 = self.u32()
        npair = self.count(8)
        pairs = [self.take(8) for _ in range(npair)]
        ntypes = self.count()
        types_offset = self.pos
        self.take(ntypes)
        flags = self.u32()
        has_lines = self.byte()
        if has_lines not in (0, 1):
            raise ParseError(f"bad line-map flag in {path}")
        nlines = 0
        if has_lines:
            nlines = self.count(4)
            if nlines != ncode:
                raise ParseError(f"line-map count mismatch in {path}")
            self.take(4*nlines)
        extensions = []
        for marker in b"KLMNO":
            off = self.pos
            if self.byte() != marker:
                raise ParseError(f"extension {chr(marker)} mismatch at {off:#x}")
            present = self.byte()
            if present not in (0, 1):
                raise ParseError(f"invalid extension presence at {off:#x}")
            ext = {"marker": chr(marker), "offset": off, "present": bool(present)}
            if present:
                if marker == ord("K"):
                    n = self.count(5)
                    if not 1 <= n <= 8:
                        raise ParseError("invalid K operator chain length")
                    ext["operators"] = [{"tag": self.byte(), "operand": self.u32()} for _ in range(n)]
                    if any(o["tag"] >= 5 for o in ext["operators"]):
                        raise ParseError("invalid K operator")
                elif marker == ord("L"):
                    ext["words"] = [self.u32(), self.u32()]
                elif marker == ord("N"):
                    ext["words"] = [self.u32() for _ in range(4)]
                elif marker == ord("O") and depth == 0:
                    ext["trailer_bytes"] = 96
                    ext["trailer_sha256"] = hashlib.sha256(self.take(96)).hexdigest()
                else:
                    raise ParseError(f"unsupported extension {chr(marker)} in {path}")
            extensions.append(ext)
        if self.byte() != 5:
            raise ParseError(f"missing prototype end marker in {path}")
        row.update({
            "end_exclusive": self.pos, "instruction_value_count": ncode,
            "instruction_tag_counts": dict(collections.Counter(v["tag"] for v in code)),
            "string_count": nstr, "debug_string_count": ndebug,
            "child_count": nchild, "children": [c["path"] for c in children],
            "scalar_fields": [{"offset": f["offset"], "tag": f["tag"], "value": f["value"]} for f in fields],
            "serialized_seed": scalar[0], "string_seed": seed,
            "parameter_count": scalar[1], "vararg": vararg, "field_3c": field3c,
            "field_74": field74, "pair_count": npair, "type_bytes": ntypes,
            "type_bytes_offset": types_offset, "flags": flags,
            "line_count": nlines, "extensions": extensions,
        })
        # Only original constant strings are decoded; instructions remain inert.
        for i, s in enumerate(strings):
            runtime_index = nstr-1-i if flags & 8 else i
            raw = decode_string(s["bytes"], seed, runtime_index)
            self.strings.append({
                "prototype": path, "string_index": i, "offset": s["offset"],
                "index_after_serialized_reversal": runtime_index,
                "bytes": len(raw), "cipher_sha256": hashlib.sha256(s["bytes"]).hexdigest(),
                "decoded_sha256": hashlib.sha256(raw).hexdigest(), "text": text_view(raw),
                "printable_utf8": text_view(raw) is not None,
            })
        return row

    def parse(self):
        self.prototype()
        if self.pos != len(self.raw):
            raise ParseError(f"unconsumed tail {len(self.raw)-self.pos} bytes")
        return self


def main():
    import zlib

    args = argparse.ArgumentParser()
    args.add_argument("--self-test", action="store_true")
    options = args.parse_args()
    archive = json.loads((BASE/"deep_static/hotgirl_embedded_archive.json").read_text(encoding="utf8"))
    mapping = json.loads((BASE/"deep_static/hotgirl_resource_name_map.json").read_text(encoding="utf8"))
    names = {m["name_hash_u64"]: m["resource_names"] for m in mapping["mappings"]}
    rows = []
    for rec in archive["records"]:
        path = BASE/rec["path"]
        raw = path.read_bytes()
        method = None
        if raw.startswith(b"do\nlocal _bc = "):
            off = raw.index(b'"')
            literal, end = lua_literal(raw, off)
            if raw[end:].strip() != b"local _fn = mvm.run_vm_compressed(_bc)\n_fn()\nend":
                raise ParseError("unexpected AutoAI wrapper suffix")
            dec = zlib.decompressobj(-15)
            raw = dec.decompress(literal, 32*1024*1024+1)
            if not dec.eof or dec.unused_data or len(raw) > 32*1024*1024:
                raise ParseError("AutoAI raw-DEFLATE did not consume input exactly")
            method = "literal AutoAI wrapper plus bounded raw-DEFLATE"
        elif raw.startswith(b"local AutoAI = using("):
            candidates = [BASE/"resource_decoded"/(path.stem+ext) for ext in (".mvmp", ".lua")]
            view = next((p for p in candidates if p.exists()), None)
            if view:
                raw = view.read_bytes()
                method = "existing static raw-DEFLATE view"
        if not raw.startswith(b"MVMP"):
            continue
        row = {
            "name_hash_u64": rec["name_hash_u64"], "resource_names": names.get(rec["name_hash_u64"], []),
            "resource_path": rec["path"], "decoded_bytes": len(raw),
            "decoded_sha256": hashlib.sha256(raw).hexdigest(), "decode_method": method,
        }
        try:
            p = Parser(raw).parse()
            row.update({
                "status": "parsed_exactly", "consumed_bytes": p.pos, "prototype_count": len(p.nodes),
                "string_count": len(p.strings), "printable_utf8_count": sum(s["printable_utf8"] for s in p.strings),
                "prototypes": p.nodes, "strings": p.strings,
                "task_name_candidates": [s for s in p.strings if s["text"] and TASK.search(s["text"])],
                "api_candidates": [s for s in p.strings if s["text"] and API.search(s["text"])],
                "ffi_function_pointer_type_literals": [s for s in p.strings if s["text"] and re.search(r"\(\s*\*\s*\)\s*\(", s["text"])],
            })
            if options.self_test:
                for changed in (raw[:4]+b"\x04"+raw[5:], raw[:-1]):
                    try:
                        Parser(changed).parse()
                    except ParseError:
                        pass
                    else:
                        raise AssertionError("changed version/truncation was accepted")
        except ParseError as exc:
            row.update({"status": "parse_failed", "error": str(exc)})
        rows.append(row)
    evidence = {
        "prototype_parser": "0xd6985d", "value_reader": "0xd6ab88",
        "u32_reader": "0xd6aade", "string_reader": "0xd6af4f",
        "constant_string_preparation": "0xd68c60",
        "tag_dispatch_table": hex(0xea78f0-0xe117cc),
        "string_lcg_sites": ["0xd68ed2", "0xd68fbd", "0xd69020", "0xd69059", "0xd69112", "0xd692ca"],
        "numeric_constants": {"instruction_multiplier": 7, "parameter_multiplier": 13,
                              "vararg_multiplier": 31, "seed_modulus": 1048576,
                              "seed_multiplier": 65537, "string_index_multiplier": 8191, "lcg_multiplier": 1103515245,
                              "lcg_increment": 12345, "lcg_modulus": 2147483648,
                              "zero_key_substitute": 173},
    }
    native = ELF(BASE/"elf_copies/libhotgirl-x86.so")
    evidence_dir = BASE/"deep_static/mvmp_native_readers"
    evidence_dir.mkdir(exist_ok=True)
    reader_rows = []
    for start in (0xd673bd, 0xd68c60, 0xd6985d, 0xd6aade, 0xd6ab88, 0xd6af4f):
        stop = next(a for a in native.starts if a > start)
        code = native.read_file(start, stop-start)
        destination = evidence_dir/f"{start:08x}.asm"
        destination.write_text("\n".join(f"{a:#x}: {mn} {op}" for a, n, mn, op in
                                        native.decoder.disasm_lite(code, start))+"\n", encoding="ascii")
        reader_rows.append({"elf_va": hex(start), "end_exclusive": hex(stop),
                            "body_sha256": hashlib.sha256(code).hexdigest(),
                            "path": str(destination.relative_to(BASE))})
    evidence["reader_assembly"] = reader_rows
    result = {
        "schema": "hotgirl-mvmp-static-v1", "artifact_sha256": archive["artifact_sha256"],
        "native_payload_execution": False, "Lua_execution": False, "VM_execution": False,
        "method": "bounded byte parser translated from static native reader; original constant-string XOR stream only",
        "native_evidence": evidence, "resource_count": len(rows),
        "parsed_exactly_count": sum(r["status"] == "parsed_exactly" for r in rows),
        "string_count": sum(r.get("string_count", 0) for r in rows),
        "printable_utf8_count": sum(r.get("printable_utf8_count", 0) for r in rows),
        "resources": rows,
        "limitations": [
            "No instruction dispatch, recovered Lua function, VM or native target code has been executed.",
            "Prototype fields retain native offsets where source-level semantics are not established.",
            "Decoded constant names establish embedded vocabulary, not executed API calls or task control-flow.",
            "MVMP trailer cryptographic verification is not implemented by this parser.",
        ],
    }
    textdir = BASE/"resource_constant_strings"
    textdir.mkdir(exist_ok=True)
    for row in rows:
        if row["status"] != "parsed_exactly":
            continue
        dest = textdir/(row["name_hash_u64"][2:]+".txt")
        lines = ["# MVMP constant strings; decoded data only, not source code",
                 "# Columns: prototype | serialized string index | decoded MVMP byte offset | JSON string"]
        lines.extend(f"{s['prototype']} | {s['string_index']} | {s['offset']:#x} | "+json.dumps(s["text"], ensure_ascii=True)
                     for s in row["strings"])
        dest.write_text("\n".join(lines)+"\n", encoding="ascii")
        row["constant_string_view"] = str(dest.relative_to(BASE))
    if options.self_test:
        game = next(r for r in rows if r["name_hash_u64"] == "0x6d579bbbf6a4b235")
        known = next(s for s in game["strings"] if s["prototype"] == "root" and s["string_index"] == 0)
        assert known["offset"] == 0x8383 and known["text"] == "declare"
        assert decode_string(bytes.fromhex("a939150d1c6963"), 206582, 0) == b"declare"
        assert len(rows) == 56 and all(r["status"] == "parsed_exactly" for r in rows)
        checks = {"passed": True, "resource_exact_boundary_checks": len(rows),
                  "version_and_truncation_rejections": 2*len(rows),
                  "constant_known_answer": {"resource": game["name_hash_u64"], "offset": "0x8383",
                                            "cipher_hex": "a939150d1c6963", "decoded": "declare"},
                  "scope": "static parser regression and negative input tests; no target execution or emulation"}
        result["self_test"] = checks
    save(BASE/"deep_static/hotgirl_mvmp_analysis.json", result)
    gameapi_catalog(rows, archive["artifact_sha256"])
    print(json.dumps({k: v for k, v in result.items() if k not in ("resources",)}, indent=2))
    for r in rows:
        print(r["name_hash_u64"], r["resource_names"], r["status"],
              r.get("prototype_count"), r.get("string_count"), r.get("printable_utf8_count"), r.get("error", ""))


if __name__ == "__main__":
    main()
