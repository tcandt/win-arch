"""Offline inventory and bounded MPK/PE inspection. Never loads target code."""

import argparse
from collections import Counter
import configparser
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET
import zlib

import pefile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def entropy(data):
    size = len(data)
    return -sum((n / size) * math.log2(n / size) for n in Counter(data).values()) if size else 0


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=True), encoding="utf-8")


SENSITIVE = re.compile(r"account|user|login|pass|token|secret|key|auth|cookie|email|phone|remote|license|serial|device", re.I)


def redact(value, mask_all=False, key=""):
    if isinstance(value, dict):
        return {k: redact(v, mask_all or bool(SENSITIVE.search(str(k))), str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, mask_all, key) for v in value]
    if mask_all and value is not None:
        return {"redacted": True, "type": type(value).__name__}
    if isinstance(value, str) and (re.search(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}", value, re.I)
                                  or re.search(r"(?i)bearer\s+\S+|https?://[^ ]+[?&](?:token|key|auth)=", value)):
        return {"redacted": True, "type": "str"}
    return value


def configs(root, files):
    result = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        if path.suffix.lower() not in (".json", ".ini", ".xml"):
            continue
        if path.name != "manifest.json" and not any(p.lower() in ("settings", "userdata") for p in path.parts):
            continue
        row = {"path": rel, "sha256": sha(path.read_bytes())}
        try:
            text = path.read_text(encoding="utf-8-sig")
            if path.suffix.lower() == ".json":
                value = json.loads(text)
            elif path.suffix.lower() == ".ini":
                parser = configparser.ConfigParser(interpolation=None)
                parser.read_string(text)
                value = {s: dict(parser[s]) for s in parser.sections()}
            else:
                # XML is parsed only, never resolved through an external loader.
                def project(node):
                    return {"tag": node.tag, "attributes": redact(node.attrib, True),
                            "text": "[REDACTED]" if node.text and node.text.strip() else None,
                            "children": [project(c) for c in node]}
                value = project(ET.fromstring(text))
            row["content"] = redact(value, "account" in path.name.lower())
        except Exception as exc:
            row["parse_error_type"] = type(exc).__name__
        result.append(row)
    return result


def mpk_profile(path):
    data = path.read_bytes()
    result = {"path": str(path.resolve()), "bytes": len(data), "sha256": sha(data),
              "header_256_hex": data[:256].hex(), "footer_256_hex": data[-256:].hex(),
              "entropy": {"whole": entropy(data), "block_size": 65536,
                          "blocks": [{"offset": i, "bytes": len(data[i:i+65536]),
                                      "entropy": entropy(data[i:i+65536])}
                                     for i in range(0, len(data), 65536)]}}
    signatures = {"zip_local": b"PK\x03\x04", "zip_eocd": b"PK\x05\x06",
                  "zlib_789c": b"\x78\x9c", "zlib_78da": b"\x78\xda",
                  "lzma_alone_candidate": b"\x5d\0\0", "xz": b"\xfd7zXZ\0",
                  "zstd": b"\x28\xb5\x2f\xfd", "sqlite": b"SQLite format 3\0",
                  "png": b"\x89PNG\r\n\x1a\n", "lua": b"\x1bLua", "luajit": b"\x1bLJ",
                  "mz": b"MZ"}
    result["signature_candidates"] = {}
    for name, signature in signatures.items():
        offsets = [m.start() for m in re.finditer(re.escape(signature), data)]
        result["signature_candidates"][name] = {"count": len(offsets), "offsets": offsets}
    pe_offsets = []
    for offset in result["signature_candidates"]["mz"]["offsets"]:
        if offset + 64 <= len(data):
            nt = offset + struct.unpack_from("<I", data, offset + 60)[0]
            if nt + 24 <= len(data) and data[nt:nt+4] == b"PE\0\0":
                pe_offsets.append(offset)
    result["validated_pe_headers"] = pe_offsets
    zlib_candidates = []
    for name in ("zlib_789c", "zlib_78da"):
        for offset in result["signature_candidates"][name]["offsets"]:
            try:
                obj = zlib.decompressobj()
                output = obj.decompress(data[offset:offset+1048576], 1048576)
                if obj.eof:
                    zlib_candidates.append({"offset": offset, "output_bytes": len(output),
                                            "consumed_bytes": min(1048576, len(data)-offset)-len(obj.unused_data)})
            except zlib.error:
                pass
    result["bounded_complete_zlib_streams"] = zlib_candidates
    if data[:4] == b"MPK\0" and len(data) >= 28:
        version, unknown, stride, count, table, payload = struct.unpack_from("<6I", data, 4)
        result["header_fields"] = dict(version=version, unknown_08=unknown, record_size=stride,
                                       record_count=count, table_offset=table, payload_offset=payload)
        if stride == 40 and count <= 100000 and table + stride * count <= len(data):
            entries = []
            for index in range(count):
                start = table + index * stride
                name_hash = struct.unpack_from("<Q", data, start)[0]
                flags, usize, csize, relative = struct.unpack_from("<4I", data, start+24)
                absolute = payload + relative
                entries.append({"index": index, "name_hash_candidate": f"0x{name_hash:016x}",
                                "opaque_16_hex": data[start+8:start+24].hex(), "flags": flags,
                                "size_field_28": usize, "stored_size": csize,
                                "relative_offset": relative, "absolute_offset": absolute,
                                "in_bounds": absolute <= len(data) and csize <= len(data)-absolute,
                                "sample_16_hex": data[absolute:absolute+min(16,csize)].hex()})
            result["entries"] = entries
            spans = sorted((e["absolute_offset"], e["absolute_offset"]+e["stored_size"]) for e in entries)
            result["geometry"] = {"table_ends_at_payload": table+stride*count == payload,
                                  "all_entries_in_bounds": all(e["in_bounds"] for e in entries),
                                  "first_payload_at_declared_start": bool(spans) and spans[0][0] == payload,
                                  "gapless": all(a[1] == b[0] for a,b in zip(spans,spans[1:])),
                                  "last_payload_at_eof": bool(spans) and spans[-1][1] == len(data)}
    return result


def pe_profile(path):
    data = path.read_bytes()
    pe = pefile.PE(data=data)
    sections = [{"name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
                 "va": hex(pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress),
                 "rva": hex(s.VirtualAddress), "virtual_size": s.Misc_VirtualSize,
                 "raw_offset": s.PointerToRawData, "raw_size": s.SizeOfRawData,
                 "entropy": entropy(s.get_data()),
                 "fnv_seed_occurrences": s.get_data().count(bytes.fromhex("c59d1c81")),
                 "fnv_multiplier_occurrences": s.get_data().count(bytes.fromhex("93010001"))}
                for s in pe.sections]
    imports = [{"dll": d.dll.decode("ascii", "replace"),
                "symbols": [{"name": i.name.decode("ascii","replace") if i.name else None,
                             "ordinal": i.ordinal, "iat_va": hex(i.address)} for i in d.imports]}
               for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])]
    return {"path": str(path.resolve()), "sha256": sha(data), "bytes": len(data),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase), "machine": hex(pe.FILE_HEADER.Machine),
            "entry_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint), "sections": sections,
            "imports": imports, "export_count": len(getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    out = args.output_dir.resolve()
    if out == root or root in out.parents:
        parser.error("outputs must be outside the target directory")
    out.mkdir(parents=True, exist_ok=True)
    paths = sorted(root.rglob("*"))
    if any(p.is_symlink() for p in paths):
        parser.error("symlink requires explicit scope review")
    files = [p for p in paths if p.is_file()]
    inventory = [{"path": p.relative_to(root).as_posix(), "kind": "file" if p.is_file() else "directory",
                  **({"bytes": p.stat().st_size, "sha256": sha(p.read_bytes())} if p.is_file() else {})}
                 for p in paths]
    save(out/"inventory.json", {"root": str(root), "entries": inventory})
    save(out/"configs_redacted.json", configs(root, files))
    mpk = mpk_profile(root/"Mobot.mpk")
    save(out/"mpk_structure.json", mpk)
    pe = pe_profile(root/"AutoKHT.exe")
    save(out/"pe_static.json", pe)
    print(json.dumps({"file_count": len(files), "directory_count": len(paths)-len(files),
                      "mpk_sha256": mpk["sha256"], "mpk_header": mpk.get("header_fields"),
                      "mpk_geometry": mpk.get("geometry"), "mpk_entropy": mpk["entropy"]["whole"],
                      "signature_counts": {k: v["count"] for k,v in mpk["signature_candidates"].items()},
                      "validated_pe_headers": mpk["validated_pe_headers"],
                      "complete_zlib_streams": mpk["bounded_complete_zlib_streams"],
                      "pe_sha256": pe["sha256"], "fnv_by_section": [
                          {k:s[k] for k in ("name","fnv_seed_occurrences","fnv_multiplier_occurrences")}
                          for s in pe["sections"]]}, indent=2))


if __name__ == "__main__":
    main()
