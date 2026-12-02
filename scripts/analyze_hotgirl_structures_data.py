"""Inert cdef layout, recovered resource data and bounded filename-hash audit."""
from __future__ import annotations

import ast
import collections
import csv
import hashlib
import io
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from resolve_hotgirl_pic import BASE, save
from map_hotgirl_resource_names import name_hash

STRUCTURES = "0x519243b508261a55"
UNKNOWN = "0xfae4cc9b905e4a15"
DECL = re.compile(r"\btypedef\s+struct(?:\s+\w+)?\s*\{(.*?)\}\s*(\w+)\s*;", re.S)
COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
FIELD = re.compile(r"^(?P<type>[\w\s*]+?)\s*(?P<name>\w+)\s*(?:\[(?P<count>[^\]]+)\])?$")
NAME = re.compile(r"[A-Za-z0-9_./-]{1,160}")
PRIMITIVES = {
    "char": 1, "signed char": 1, "unsigned char": 1, "bool": 1,
    "int8_t": 1, "uint8_t": 1, "short": 2, "int16_t": 2, "uint16_t": 2,
    "int": 4, "unsigned int": 4, "long": 4, "uintptr_t": 4, "intptr_t": 4,
    "int32_t": 4, "uint32_t": 4, "float": 4,
    "int64_t": 8, "uint64_t": 8, "double": 8,
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def load(name):
    return json.loads((BASE/"deep_static"/name).read_text(encoding="utf8"))


def arithmetic(text):
    node = ast.parse(text, mode="eval").body
    def visit(n):
        if isinstance(n, ast.Constant) and type(n.value) is int:
            return n.value
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Sub, ast.Mult)):
            a, b = visit(n.left), visit(n.right)
            return a+b if isinstance(n.op, ast.Add) else a-b if isinstance(n.op, ast.Sub) else a*b
        raise ValueError(f"unadmitted dimension expression {text!r}")
    result = visit(node)
    if not 0 <= result <= 0x1000000:
        raise ValueError("array dimension outside budget")
    return result


def struct_blocks(mvmp):
    blocks, coverage = [], []
    for resource in mvmp["resources"]:
        if resource["status"] != "parsed_exactly":
            raise ValueError("unparsed MVMP resource cannot support full literal scan")
        scanned = {s["prototype"] for s in resource["strings"]}
        coverage.append({
            "resource": resource["name_hash_u64"], "names": resource["resource_names"],
            "prototype_count": resource["prototype_count"], "string_count": len(resource["strings"]),
            "prototypes_with_strings": len(scanned),
        })
        for s in resource["strings"]:
            text = s.get("text") or ""
            if not DECL.search(text):
                continue
            block = {
                "resource": resource["name_hash_u64"], "resource_names": resource["resource_names"],
                "prototype": s["prototype"], "string_index": s["string_index"],
                "mvmp_offset": hex(s["offset"]), "bytes": s["bytes"],
                "sha256": s["decoded_sha256"], "text": text,
                "scope": "Structures" if resource["name_hash_u64"] == STRUCTURES else "supplemental_cdef_literal",
                "declarations": [],
            }
            for match in DECL.finditer(text):
                body, name = match.groups()
                clean = COMMENT.sub(lambda m: " "*(m.end()-m.start()), body)
                fields = []
                for member in re.finditer(r"([^;]+);", clean):
                    declaration = member.group(1).strip()
                    if not declaration:
                        continue
                    parsed = FIELD.fullmatch(declaration)
                    if not parsed:
                        raise ValueError(f"unparsed field {name}: {declaration!r}")
                    kind = " ".join(parsed["type"].split())
                    if not kind or kind[-1].isalnum() is False and not kind.endswith("*"):
                        raise ValueError("invalid field type")
                    # Same-width comments preserve offsets, so field comments can be read
                    # from the original declaration line without altering literal bytes.
                    field_start = member.start(1)+len(member.group(1))-len(member.group(1).lstrip())
                    semi = member.end()-1
                    line_end = body.find("\n", semi)
                    if line_end < 0:
                        line_end = len(body)
                    suffix = body[semi+1:line_end]
                    comments = COMMENT.findall(suffix)
                    dimensions = parsed["count"]
                    fields.append({
                        "name": parsed["name"], "type": kind,
                        "array_expression": dimensions,
                        "element_count": arithmetic(dimensions) if dimensions else 1,
                        "literal_declaration": body[field_start:semi+1],
                        "trailing_comments": comments,
                    })
                block["declarations"].append({
                    "name": name, "literal_offset_in_string": match.start(),
                    "literal": match.group(0), "fields": fields,
                    "comments": COMMENT.findall(body), "pack": 1,
                })
            blocks.append(block)
    return blocks, coverage


def layouts(blocks):
    rows = [decl for block in blocks for decl in block["declarations"]]
    known = dict(PRIMITIVES)
    pending = list(rows)
    while pending:
        progress = False
        for row in pending[:]:
            offset = 0
            for field in row["fields"]:
                kind = field["type"]
                size = 4 if "*" in kind else known.get(kind)
                if size is None:
                    break
                field.update(offset=offset, offset_hex=hex(offset),
                             element_bytes=size, bytes=size*field["element_count"])
                expected = []
                for comment in field["trailing_comments"]:
                    match = re.match(r"(?:/\*|//)\s*(?:offset\s+(\d+)|(0[xX][0-9a-fA-F]+))", comment)
                    if match:
                        expected.append(int(match.group(1), 10) if match.group(1) else int(match.group(2), 0))
                field["comment_offsets"] = expected
                field["comment_offset_mismatch"] = any(x != offset for x in expected)
                offset += field["bytes"]
            else:
                row.update(bytes=offset, size_hex=hex(offset), alignment=1)
                # Forward references are admitted only when all declarations of the
                # dependent name agree. No field uses the conflicting KPlayer alias.
                if row["name"] not in known:
                    known[row["name"]] = offset
                elif known[row["name"]] != offset:
                    known.pop(row["name"], None)
                pending.remove(row)
                progress = True
        if not progress:
            raise ValueError(f"unresolved layout dependencies: {[r['name'] for r in pending]}")
    counts = collections.Counter(row["name"] for row in rows)
    duplicates = [
        {"name": name, "declaration_count": n,
         "sizes": [r["bytes"] for r in rows if r["name"] == name],
         "compatible_layouts": len({json.dumps(r["fields"], sort_keys=True) for r in rows if r["name"] == name}) == 1}
        for name, n in counts.items() if n > 1
    ]
    return duplicates


def ini_rows(raw):
    sections, assignments, other = [], [], []
    current = None
    for number, line in enumerate(raw.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith((b";", b"#")):
            continue
        if line.startswith(b"[") and line.endswith(b"]"):
            current = line[1:-1].decode("ascii")
            sections.append({"line": number, "name": current})
        elif b"=" in line:
            key, value = line.split(b"=", 1)
            assignments.append({"section": current, "line": number,
                                "key": key.decode("ascii"), "value_hex": value.hex()})
        else:
            other.append({"line": number, "bytes_hex": line.hex()})
    return sections, assignments, other


def resource_data(mapping):
    selected = ("resources/map_list.ini", "resources/npc_search.ini", "resources/F11_right.txt")
    out = []
    for name in selected:
        row = next(r for r in mapping["mappings"] if name in r["resource_names"])
        raw = (BASE/row["resource_path"]).read_bytes()
        record = {"name": name, "name_hash_u64": row["name_hash_u64"],
                  "path": row["resource_path"], "bytes": len(raw), "sha256": digest(raw),
                  "line_count": len(raw.splitlines()), "encoding": "original bytes; mixed legacy text not normalized",
                  "hash_name_match": name_hash(name) == int(row["name_hash_u64"], 0)}
        if name.endswith(".ini"):
            sections, assignments, other = ini_rows(raw)
            keys = collections.Counter((r["section"], r["key"]) for r in assignments)
            record.update(section_count=len(sections), sections=sections,
                          assignment_count=len(assignments),
                          duplicate_keys=[{"section": k[0], "key": k[1], "count": n}
                                          for k, n in keys.items() if n > 1],
                          unparsed_lines=other, assignments=assignments)
            if name.endswith("map_list.ini"):
                parsed = collections.defaultdict(dict)
                suffixes = collections.Counter()
                for r in assignments:
                    m = re.fullmatch(r"(\d+)(?:_(\w+))?", r["key"])
                    if m:
                        suffix = m[2] or "<map_path>"
                        parsed[int(m[1])][suffix] = r
                        suffixes[suffix] += 1
                record.update(map_id_count=len(parsed), map_ids=sorted(parsed),
                              map_path_entry_count=sum("<map_path>" in r for r in parsed.values()),
                              field_suffix_counts=dict(suffixes),
                              role="map-ID lookup, display-name/path/position and per-map resource configuration")
            else:
                npcs = collections.defaultdict(dict)
                suffixes = collections.Counter()
                for r in assignments:
                    m = re.fullmatch(r"(\d+)(cn|py|pos)", r["key"])
                    if m:
                        npcs[(r["section"], int(m[1]))][m[2]] = r
                        suffixes[m[2]] += 1
                record.update(npc_entry_count=len(npcs), field_suffix_counts=dict(suffixes),
                              entries_per_map=dict(collections.Counter(k[0] for k in npcs)),
                              unclassified_keys=[r for r in assignments if not re.fullmatch(r"\d+(cn|py|pos)", r["key"])],
                              incomplete_entries=[{"map": k[0], "index": k[1], "fields": sorted(v)}
                                                  for k, v in npcs.items() if set(v) != {"cn", "py", "pos"}],
                              role="map-section NPC search catalog: visible name bytes, pinyin/search abbreviation, coordinates")
        else:
            rows = list(csv.reader(io.StringIO(raw.decode("latin1")), delimiter="\t"))
            header = rows[0]
            body = [r for r in rows[1:] if r]
            widths = collections.Counter(map(len, body))
            ids = collections.Counter(r[0] for r in body)
            mothers = collections.Counter(r[1] for r in body if len(r) >= 2)
            links = re.findall(rb"<ActionPoint=([^,>]+),([^>]+)>", raw)
            record.update(header=header, data_row_count=len(body), column_count=len(header),
                          data_column_width_counts=dict(widths), unique_task_ids=len(ids),
                          duplicate_task_ids=[{"id": i, "count": n} for i, n in ids.items() if n > 1],
                          mother_id_counts=[{"id": k, "count": n} for k, n in mothers.items()],
                          empty_mother_id_count=mothers[""], actionpoint_count=len(links),
                          actionpoint_command_counts=dict(collections.Counter(
                              c.decode("ascii", "backslashreplace") for _, c in links)),
                          role="task-ID/MotherID lookup and textual objective/description catalog with ActionPoint markup")
        out.append(record)
    return out


def unknown_names(mvmp, mapping):
    sources = collections.defaultdict(list)
    for resource in mvmp["resources"]:
        for s in resource["strings"]:
            if s.get("text") and NAME.fullmatch(s["text"]):
                sources[s["text"]].append({
                    "source": "MVMP", "resource": resource["name_hash_u64"],
                    "prototype": s["prototype"], "string_index": s["string_index"], "offset": hex(s["offset"])})
    native = load("hotgirl_strings_catalog.json")
    for s in native["strings"]:
        if s.get("text") and NAME.fullmatch(s["text"]):
            sources[s["text"]].append({"source": "native_string_catalog",
                                      "blob_elf_va": s.get("source"),
                                      **{k: v for k, v in s.items() if k in ("caller", "call_site", "decoder")}})
    native_plain = json.loads((BASE/"native_analysis.json").read_text(encoding="utf8"))
    if native_plain["sha256"] != mvmp["artifact_sha256"]:
        raise ValueError("native literal evidence belongs to a different artifact")
    for s in native_plain["strings"]:
        if s.get("text") and NAME.fullmatch(s["text"]):
            sources[s["text"]].append({"source": "native_plaintext_string",
                                      "section": s["section"], "elf_va": hex(s["va"]),
                                      "file_offset": hex(s["offset"])})
    mpk = load("hotgirl_mpk_chunks.json")
    for chunk in mpk["chunks"]:
        for s in chunk.get("string_constants", []):
            if NAME.fullmatch(s["text"]):
                sources[s["text"]].append({"source": "MPK", "resource": chunk["name_hash_u64"],
                                          "prototype": s["prototype_offset"], "offset": s["offset"]})
    candidates = {}
    for text, origin in sorted(sources.items()):
        candidates.setdefault(text, {"name": text, "derivation": "exact_observed_string",
                                     "source_text": text, "source_occurrences": len(origin), "source_examples": origin[:3]})
        plain = text.removesuffix(".lua").removesuffix(".mpk").removeprefix("lua/").removeprefix("mpk/")
        for folder in ("", "core/", "dev/", "goals/", "triggers/"):
            for root, ext in (("lua/", ".lua"), ("mpk/", ".mpk")):
                name = root+folder+plain+ext
                candidates.setdefault(name, {"name": name, "derivation": "observed_loader_directory_extension_vocabulary",
                                             "source_text": text, "source_occurrences": len(origin),
                                             "source_examples": origin[:3]})
    target = int(UNKNOWN, 0)
    rows = []
    for candidate in candidates.values():
        h = name_hash(candidate["name"])
        rows.append({**candidate, "name_hash_u64": hex(h), "matches_unknown": h == target})
    unknown = next(c for c in mpk["chunks"] if c["name_hash_u64"] == UNKNOWN)
    path = BASE/unknown["path"]
    return {
        "target_name_hash_u64": UNKNOWN, "path": unknown["path"],
        "bytes": path.stat().st_size, "sha256": digest(path.read_bytes()),
        "constant_strings": unknown["string_constants"],
        "candidate_count": len(rows), "candidate_match_count": sum(r["matches_unknown"] for r in rows),
        "matched_candidates": [r for r in rows if r["matches_unknown"]],
        "assigned_name": None,
        "module_shape_inference": "small patched MPK registering declare/using/reclass/locale/logc/logw helper vocabulary",
        "qualification": "Only exact observed strings and observed loader path transformations were hashed. Name remains unassigned; semantic similarity is not filename evidence.",
        "candidates": rows,
    }


def make_report(result):
    s = result["structures_summary"]
    lines = ["# Structures and Resource Data", "",
             "Static literal/layout audit only. No native payload, Lua or VM execution.", "",
             f"Structures: **{s['literal_blocks']} literal blocks**, **{s['struct_declarations']} declarations**, "
             f"**{s['unique_struct_names']} unique names** across all {s['prototype_count']} prototypes "
             f"({s['constant_strings_scanned']} constant strings scanned).",
             "All typedef-struct constants across every parsed MVMP resource were also scanned; supplemental layouts are listed separately.", "",
             "Offsets below use x86 ILP32, 4-byte pointers and pack=1. These are declarations observed in embedded literals, "
             "not a claim that every cdef succeeded or that the absent host game binary matches these layouts.", "",
             "## Declaration Inventory", "",
             "| Scope | Resource | Prototype / String | Type | Bytes |", "|---|---|---|---|---:|"]
    for block in result["literal_blocks"]:
        for row in block["declarations"]:
            lines.append(f"| {block['scope']} | `{block['resource']}` | `{block['prototype']}` / {block['string_index']} | `{row['name']}` | {row['bytes']} |")
    lines.extend(["", "## Contradictions and Original Spellings", "",
                  "The two `KPlayer` declarations are retained independently: one exposes `CurrentExp` at `0x48c0`, "
                  "the other exposes `TargetNpcIdx` at calculated offset `0xb9ac`. They cannot be merged into one canonical typedef.",
                  "The `TargetNpcIdx` literal comment says `0xB9A8C`; that disagrees with declaration arithmetic and is retained as a comment typo.",
                  "Spellings including `SkilInfo`, `nChanel`, `Descriptiton` and `_padDescriptiton` are preserved. "
                  "Comments referring to host builds 10369/10384 are source annotations, not a new native-host validation.", ""])
    lines.extend(["## Resource Data", "",
                  "| Name | Bytes | Structural Counts | SHA-256 |", "|---|---:|---|---|"])
    for d in result["data_resources"]:
        count = (f"{d['section_count']} sections; {d['map_id_count']} map IDs; {d['assignment_count']} assignments"
                 if "map_id_count" in d else f"{d['section_count']} map sections; {d['npc_entry_count']} NPC entries; {d['assignment_count']} assignments"
                 if "npc_entry_count" in d else f"{d['data_row_count']} rows; {d['column_count']} columns; {d['actionpoint_count']} ActionPoint tags")
        lines.append(f"| `{d['name']}` | {d['bytes']} | {count} | `{d['sha256']}` |")
    for d in result["data_resources"]:
        lines.extend(["", f"`{d['name']}`: {d['role']}. Original legacy bytes remain in `{d['path']}`; no lossy recoding was applied.", ""])
        if d.get("unclassified_keys"):
            lines.append("Original nonstandard keys are retained: "+", ".join(
                f"section `{r['section']}` / `{r['key']}` (line {r['line']})" for r in d["unclassified_keys"])+
                         ". The missing `py` entries are not silently renamed.")
        if "data_row_count" in d:
            lines.append(f"All {d['data_row_count']} rows have four columns and unique task IDs; "
                         f"{d['empty_mother_id_count']} MotherID fields are blank. "
                         "ActionPoint commands preserve their original spacing: "+
                         ", ".join(f"`{name}` {count}" for name, count in d["actionpoint_command_counts"].items())+".")
    u = result["unknown_resource"]
    lines.extend(["## Unnamed Resource", "",
                  f"`{UNKNOWN}`: {u['bytes']} bytes, SHA-256 `{u['sha256']}`. "
                  f"{u['candidate_count']} evidence-derived candidates hashed; {u['candidate_match_count']} match.",
                  "The six observed constants are `declare`, `using`, `reclass`, `locale`, `logc`, `logw`. "
                  "The content suggests a helper/global-registration stub; its filename remains unknown. "
                  "Every tested name, hash and source example is retained in the JSON.", "",
                  "## Complete Cdef Literals and Layouts", ""])
    for block in result["literal_blocks"]:
        lines.extend([f"### {block['scope']}: {block['prototype']} string {block['string_index']}", "",
                      f"Resource `{block['resource']}`; MVMP string offset `{block['mvmp_offset']}`; literal SHA-256 `{block['sha256']}`.", "",
                      "```c", block["text"].rstrip(), "```", ""])
        for row in block["declarations"]:
            lines.extend([f"`{row['name']}`: {row['bytes']} bytes, alignment 1.", "",
                          "| Field | Type | Offset | Bytes | Comment Offset Mismatch |",
                          "|---|---|---:|---:|---|"])
            for f in row["fields"]:
                kind = f["type"]+(f"[{f['array_expression']}]" if f["array_expression"] else "")
                lines.append(f"| `{f['name']}` | `{kind}` | `{f['offset_hex']}` | {f['bytes']} | {'yes' if f['comment_offset_mismatch'] else ''} |")
            lines.append("")
    lines.extend(["## Coverage", "",
                  f"The input has {result['coverage']['resource_count']} parsed MVMP resources, "
                  f"{result['coverage']['prototype_count']} prototypes and {result['coverage']['string_count']} strings. "
                  "The scan includes every string in every prototype; prototypes without strings are counted separately. "
                  "The full cdef literal is preserved even when comments or duplicate typedefs conflict.",
                  "JSON carries input digests, exact literal locations, field arithmetic, raw INI value hex and all candidate hashes.", ""])
    return "\n".join(lines)


def main():
    mvmp = load("hotgirl_mvmp_analysis.json")
    mapping = load("hotgirl_resource_name_map.json")
    blocks, coverage = struct_blocks(mvmp)
    duplicates = layouts(blocks)
    own = [b for b in blocks if b["scope"] == "Structures"]
    own_decls = [d for b in own for d in b["declarations"]]
    original = next(r for r in mvmp["resources"] if r["name_hash_u64"] == STRUCTURES)
    result = {
        "schema": "hotgirl-structures-data-static-v1", "artifact_sha256": mvmp["artifact_sha256"],
        "native_payload_execution": False, "Lua_execution": False, "VM_execution": False,
        "input_digests": {name: digest((BASE/"deep_static"/name).read_bytes()) for name in
                         ("hotgirl_mvmp_analysis.json", "hotgirl_resource_name_map.json",
                          "hotgirl_mpk_chunks.json", "hotgirl_strings_catalog.json")},
        "native_plaintext_evidence_sha256": digest((BASE/"native_analysis.json").read_bytes()),
        "abi": {"architecture": "x86", "pointer_bytes": 4, "int_bytes": 4, "long_bytes": 4,
                "bool_bytes": 1, "pack": 1, "authority": "explicit analysis model for literal layouts"},
        "structures_summary": {"resource": STRUCTURES, "names": original["resource_names"],
                               "prototype_count": original["prototype_count"],
                               "constant_strings_scanned": len(original["strings"]),
                               "literal_blocks": len(own), "struct_declarations": len(own_decls),
                               "unique_struct_names": len({d["name"] for d in own_decls})},
        "coverage": {"resource_count": len(coverage), "prototype_count": sum(r["prototype_count"] for r in coverage),
                     "string_count": sum(r["string_count"] for r in coverage), "resources": coverage},
        "literal_block_count_all_resources": len(blocks),
        "struct_declaration_count_all_resources": sum(len(b["declarations"]) for b in blocks),
        "literal_blocks": blocks, "duplicate_struct_names": duplicates,
        "comment_offset_mismatches": [
            {"resource": b["resource"], "prototype": b["prototype"], "string_index": b["string_index"],
             "struct": d["name"], "field": f["name"], "calculated_offset": f["offset_hex"],
             "comment_offsets": [hex(x) for x in f["comment_offsets"]], "comments": f["trailing_comments"]}
            for b in blocks for d in b["declarations"] for f in d["fields"] if f["comment_offset_mismatch"]],
        "data_resources": resource_data(mapping), "unknown_resource": unknown_names(mvmp, mapping),
        "limitations": [
            "Literal presence and computed ABI offsets do not prove execution, successful ffi.cdef registration or host-native compatibility.",
            "The duplicate KPlayer definitions are incompatible; no canonical definition is invented.",
            "Comment spellings and offsets are preserved, including typos and historical build annotations.",
            "Legacy data text remains original bytes; Latin-1 is used only as a reversible TSV delimiter view.",
            "Filename hash misses are bounded to observed strings and loader transformations; they do not establish absence of a name.",
        ],
    }
    dest = BASE/"deep_static/hotgirl_structures_and_data.json"
    save(dest, result)
    report = BASE/"reports/STRUCTURES_AND_RESOURCE_DATA.md"
    report.write_text(make_report(result), encoding="utf8")
    print(json.dumps({"output": str(dest), "report": str(report), "structures": result["structures_summary"],
                      "all_literal_blocks": len(blocks), "duplicate_structs": duplicates,
                      "comment_mismatches": result["comment_offset_mismatches"],
                      "data": [{k: d[k] for k in ("name", "bytes", "sha256")} for d in result["data_resources"]],
                      "unknown_candidates": result["unknown_resource"]["candidate_count"],
                      "unknown_matches": result["unknown_resource"]["candidate_match_count"]}, indent=2))


if __name__ == "__main__":
    main()
