"""Resolve archive name hashes and unwrap literal raw-DEFLATE Lua wrappers."""
import collections
import hashlib
import json
import re
import sys
import zlib

sys.dont_write_bytecode = True
from resolve_hotgirl_pic import BASE, save


def lua_literal(raw, start):
    quote = raw[start]
    out = bytearray()
    i = start+1
    escapes = {ord("a"): 7, ord("b"): 8, ord("f"): 12, ord("n"): 10,
               ord("r"): 13, ord("t"): 9, ord("v"): 11}
    while i < len(raw):
        c = raw[i]
        i += 1
        if c == quote:
            return bytes(out), i
        if c != 92:
            out.append(c)
            continue
        c = raw[i]
        i += 1
        if 48 <= c <= 57:
            digits = bytes([c])
            while len(digits) < 3 and i < len(raw) and 48 <= raw[i] <= 57:
                digits += bytes([raw[i]])
                i += 1
            value = int(digits)
            if value > 255:
                raise ValueError("Lua decimal escape out of byte range")
            out.append(value)
        elif c in escapes:
            out.append(escapes[c])
        elif c in (34, 39, 92):
            out.append(c)
        else:
            raise ValueError(f"unsupported Lua escape {c}")
    raise ValueError("unterminated quoted literal")


def name_hash(name):
    return int.from_bytes(hashlib.blake2b(name.lower().encode("utf8"), digest_size=8).digest(), "little")


def main():
    archive = json.loads((BASE/"deep_static/hotgirl_embedded_archive.json").read_text(encoding="utf8"))
    catalog = json.loads((BASE/"deep_static/hotgirl_strings_catalog.json").read_text(encoding="utf8"))
    candidates = {s["text"] for s in catalog["strings"] if s.get("text") and s["text"] != "[REDACTED]"}
    mpk_path = BASE/"deep_static/hotgirl_mpk_chunks.json"
    if mpk_path.exists():
        mpk = json.loads(mpk_path.read_text(encoding="utf8"))
        candidates.update(s["text"] for chunk in mpk["chunks"] for s in chunk.get("string_constants", []))
    mvmp_path = BASE/"deep_static/hotgirl_mvmp_analysis.json"
    if mvmp_path.exists():
        mvmp = json.loads(mvmp_path.read_text(encoding="utf8"))
        candidates.update(s["text"] for resource in mvmp["resources"] for s in resource.get("strings", [])
                          if s.get("text") and s["text"] != "[REDACTED]")
    wrapper_rows = []
    views = {}
    viewdir = BASE/"resource_decoded"
    viewdir.mkdir(exist_ok=True)
    for row in archive["records"]:
        p = BASE/row["path"]
        raw = p.read_bytes()
        match = re.fullmatch(rb'local AutoAI = using\("AutoAI"\); return AutoAI\["Deflate"\]\(AutoAI, (.*)\)', raw, re.S)
        if match:
            literal, stop = lua_literal(raw, match.start(1))
            if stop != match.end(1):
                raise ValueError("wrapper contains additional non-literal expressions")
            dec = zlib.decompressobj(-15)
            result = dec.decompress(literal, 32*1024*1024+1)
            if len(result) > 32*1024*1024 or not dec.eof or dec.unused_data:
                raise ValueError("raw-DEFLATE exact consumption failed")
            if not result.startswith(b"MVMP"):
                raise ValueError("unexpected literal-DEFLATE result magic")
            dest = viewdir/(p.stem+".mvmp")
            dest.write_bytes(result)
            views[row["name_hash_u64"]] = result
            wrapper_rows.append({
                "name_hash_u64": row["name_hash_u64"], "wrapper_path": row["path"],
                "compressed_literal_bytes": len(literal), "decoded_bytes": len(result),
                "sha256": hashlib.sha256(result).hexdigest(), "path": str(dest.relative_to(BASE)),
                "method": "parse one quoted Lua byte literal, then zlib raw DEFLATE; no Lua evaluation",
            })
        else:
            views[row["name_hash_u64"]] = raw
        text = views[row["name_hash_u64"]].decode("utf8", "replace")
        candidates.update(re.findall(r'(?:using|require)\s*\(\s*["\']([A-Za-z0-9_./-]+)["\']', text))
        candidates.update(re.findall(r'["\']((?:lua|mpk)/[A-Za-z0-9_./-]+)["\']', text))
    # Expand only the loader's observed directory/extension vocabulary.
    expanded = set(candidates)
    for name in candidates:
        if len(name) > 160 or not re.fullmatch(r"[A-Za-z0-9_./-]+", name):
            continue
        plain = name.removesuffix(".lua").removesuffix(".mpk").removeprefix("lua/").removeprefix("mpk/")
        for folder in ("", "core/", "dev/", "goals/", "triggers/"):
            for root, ext in (("lua/", ".lua"), ("mpk/", ".mpk")):
                expanded.add(root+folder+plain+ext)
    lookup = collections.defaultdict(list)
    for name in sorted(expanded):
        lookup[name_hash(name)].append(name)
    mappings = []
    for row in archive["records"]:
        names = lookup[int(row["name_hash_u64"], 16)]
        mappings.append({
            "name_hash_u64": row["name_hash_u64"], "resource_names": names,
            "hash_match": bool(names), "record_elf_va": row["record_elf_va"],
            "resource_path": row["path"], "prefix_hex": row["prefix_hex"],
            "decoded_view": next((w["path"] for w in wrapper_rows if w["name_hash_u64"] == row["name_hash_u64"]), None),
        })
    result = {
        "artifact_sha256": archive["artifact_sha256"], "native_payload_execution": False,
        "name_hash_algorithm": "BLAKE2b-64(lowercase ASCII/UTF-8 resource name), interpreted little-endian",
        "name_hash_evidence": {"function": "0x6e1074", "hash_call": "0x6e121c",
                               "output_bytes_argument": 8, "ASCII_lowercase_loop": ["0x6e114c", "0x6e11f7"]},
        "record_count": len(mappings), "matched_count": sum(m["hash_match"] for m in mappings),
        "candidate_names_tested": len(expanded), "literal_deflate_wrapper_count": len(wrapper_rows),
        "wrappers": wrapper_rows, "mappings": mappings,
        "limitations": ["Names are static dictionary matches to 64-bit hashes; collisions remain possible",
                        "MPK instruction streams have not been executed"],
    }
    save(BASE/"deep_static/hotgirl_resource_name_map.json", result)
    print(json.dumps({k: v for k, v in result.items() if k not in ("wrappers", "mappings")}, indent=2))
    for row in mappings:
        if row["hash_match"]:
            print(row["name_hash_u64"], row["resource_names"], row["decoded_view"])


if __name__ == "__main__":
    main()
