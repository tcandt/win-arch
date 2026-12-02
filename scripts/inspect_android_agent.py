#!/usr/bin/env python3
"""Read-only static inspection for the Mobot Android agent payloads.

This script intentionally never imports or executes an APK/ELF.  It uses only
stdlib modules and Capstone when available for bounded disassembly.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

sys.dont_write_bytecode = True
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
except Exception:  # pragma: no cover
    Cs = None
    CS_ARCH_X86 = CS_MODE_32 = None


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def read_uleb(data: bytes, off: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while off < len(data):
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, off
        shift += 7
    return result, off


def read_sleb(data: bytes, off: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    size = 32
    while off < len(data):
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            if shift < size and b & 0x40:
                result |= -(1 << shift)
            return result, off
    return result, off


def decode_mutf8(data: bytes, off: int) -> Tuple[str, int]:
    length, p = read_uleb(data, off)
    units = []
    while p < len(data) and data[p]:
        a = data[p]
        if a < 0x80:
            units.append(a)
            p += 1
        elif a & 0xE0 == 0xC0:
            units.append(((a & 31) << 6) | (data[p + 1] & 63))
            p += 2
        elif a & 0xF0 == 0xE0:
            units.append(((a & 15) << 12) | ((data[p + 1] & 63) << 6) | (data[p + 2] & 63))
            p += 3
        else:
            raise ValueError("Invalid MUTF-8 sequence")
    if len(units) != length:
        raise ValueError("DEX string UTF-16 length mismatch")
    return struct.pack("<" + "H" * len(units), *units).decode("utf-16le", "surrogatepass"), p + 1


def parse_axml(data: bytes) -> Dict[str, Any]:
    """Decode enough binary AXML for package/components/permissions."""
    out: Dict[str, Any] = {"format": "binary-axml", "strings": [], "events": []}
    if not data.startswith(struct.pack("<I", 0x00080003)):
        try:
            text = data.decode("utf-8", "replace")
            return {"format": "text-xml", "text": text}
        except Exception:
            return {"format": "unknown", "size": len(data)}
    if len(data) < 8:
        return out
    # The XML root header occupies the first 8 bytes.  The string-pool
    # chunk normally follows at offset 8 and carries its own relative offsets.
    sp = 8
    if sp + 28 > len(data):
        return out
    _, sp_hdr, sp_size = struct.unpack_from("<HHI", data, sp)
    string_count = struct.unpack_from("<I", data, sp + 8)[0]
    style_count = struct.unpack_from("<I", data, sp + 12)[0]
    flags = struct.unpack_from("<I", data, sp + 16)[0]
    strings_rel = struct.unpack_from("<I", data, sp + 20)[0]
    strings_off = sp + strings_rel
    utf8 = bool(flags & 0x100)
    offsets_off = sp + sp_hdr
    strings: List[str] = []
    for i in range(string_count):
        p = strings_off + struct.unpack_from("<I", data, offsets_off + 4 * i)[0]
        try:
            if utf8:
                _, p = read_uleb(data, p)
                n, p = read_uleb(data, p)
                raw = data[p:p + n]
                strings.append(raw.decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", data, p)[0]
                raw = data[p + 2:p + 2 + n * 2]
                strings.append(raw.decode("utf-16le", "replace"))
        except Exception:
            strings.append("")
    out["strings"] = strings
    p = sp + sp_size
    stack: List[str] = []
    while p + 8 <= len(data):
        typ, hdr_size, size = struct.unpack_from("<HHI", data, p)
        if not size or p + size > len(data):
            break
        name = None
        if typ in (0x0102, 0x0103) and p + 24 <= len(data):
            name_idx = struct.unpack_from("<I", data, p + 20)[0]
            name = strings[name_idx] if name_idx < len(strings) else None
        if typ == 0x0102:  # START_TAG
            attr_count = struct.unpack_from("<H", data, p + 28)[0] if p + 30 <= len(data) else 0
            attrs = {}
            attr_start, attr_size = struct.unpack_from("<HH", data, p + 24)
            attr_off = p + 16 + attr_start
            for i in range(attr_count):
                q = attr_off + i * attr_size
                if q + 20 > p + size:
                    break
                ns, an, raw_idx, typed, val = struct.unpack_from("<IIIII", data, q)
                key = strings[an] if an < len(strings) else str(an)
                if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
                    value = strings[raw_idx]
                else:
                    vtype = (typed >> 24) & 0xFF
                    if vtype == 0x03 and val < len(strings):
                        value = strings[val]
                    elif vtype == 0x10:
                        value = str(val)
                    elif vtype == 0x12:
                        value = bool(val)
                    else:
                        value = f"0x{val:x}"
                attrs[key] = value
            out["events"].append({"event": "start", "name": name, "attrs": attrs})
            stack.append(name or "")
        elif typ == 0x0103:
            out["events"].append({"event": "end", "name": name})
            if stack:
                stack.pop()
        p += size
    manifest = {"package": None, "permissions": [], "components": []}
    for e in out["events"]:
        if e.get("event") != "start":
            continue
        n = e.get("name")
        a = e.get("attrs", {})
        if n == "manifest":
            manifest["package"] = a.get("package")
        elif n == "uses-permission":
            if "name" in a:
                manifest["permissions"].append(a["name"])
        elif n in ("activity", "activity-alias", "service", "receiver", "provider"):
            manifest["components"].append({"type": n, **a})
    out["manifest"] = manifest
    return out


def parse_dex(data: bytes) -> Dict[str, Any]:
    if len(data) < 112 or data[:4] != b"dex\n":
        return {"format": "not-dex", "size": len(data)}
    hdr = struct.unpack_from("<8sI20s20I", data, 0)
    fields = {
        "file_size": hdr[3], "header_size": hdr[4], "endian_tag": hdr[5],
        "link_size": hdr[6], "link_off": hdr[7], "map_off": hdr[8],
        "string_ids_size": hdr[9], "string_ids_off": hdr[10],
        "type_ids_size": hdr[11], "type_ids_off": hdr[12],
        "proto_ids_size": hdr[13], "proto_ids_off": hdr[14],
        "field_ids_size": hdr[15], "field_ids_off": hdr[16],
        "method_ids_size": hdr[17], "method_ids_off": hdr[18],
        "class_defs_size": hdr[19], "class_defs_off": hdr[20],
        "data_size": hdr[21], "data_off": hdr[22],
    }
    strings: List[str] = []
    for i in range(fields["string_ids_size"]):
        off = struct.unpack_from("<I", data, fields["string_ids_off"] + i * 4)[0]
        s, _ = decode_mutf8(data, off)
        strings.append(s)
    types = []
    for i in range(fields["type_ids_size"]):
        idx = struct.unpack_from("<I", data, fields["type_ids_off"] + i * 4)[0]
        types.append(strings[idx] if idx < len(strings) else f"<str:{idx}>")

    def proto_desc(proto_idx: int) -> str:
        po = fields["proto_ids_off"] + proto_idx * 12
        if po + 12 > len(data):
            return "?"
        ret_idx, params_off = struct.unpack_from("<II", data, po + 4)
        ret = types[ret_idx] if ret_idx < len(types) else "?"
        params = []
        if params_off:
            n = struct.unpack_from("<I", data, params_off)[0]
            for j in range(n):
                tid = struct.unpack_from("<H", data, params_off + 4 + j * 2)[0]
                params.append(types[tid] if tid < len(types) else "?")
        return "(" + "".join(params) + ")" + ret

    fields_rows = []
    for i in range(fields["field_ids_size"]):
        cidx, tidx, nidx = struct.unpack_from("<HHI", data, fields["field_ids_off"] + i * 8)
        fields_rows.append({"class": types[cidx] if cidx < len(types) else "?", "type": types[tidx] if tidx < len(types) else "?", "name": strings[nidx] if nidx < len(strings) else "?"})
    methods_rows = []
    for i in range(fields["method_ids_size"]):
        cidx, pidx, nidx = struct.unpack_from("<HHI", data, fields["method_ids_off"] + i * 8)
        methods_rows.append({"class": types[cidx] if cidx < len(types) else "?", "proto": proto_desc(pidx), "name": strings[nidx] if nidx < len(strings) else "?"})

    wanted = re.compile(r"^L(?:com/mobot|com/lody/whale|de/robv/android/xposed)/")
    classes = []
    for i in range(fields["class_defs_size"]):
        q = fields["class_defs_off"] + i * 32
        class_idx, access, super_idx, interfaces_off, source_idx, annotations_off, class_data_off, static_values_off = struct.unpack_from("<8I", data, q)
        row = {"descriptor": types[class_idx] if class_idx < len(types) else "?", "access_flags": access, "super": types[super_idx] if super_idx < len(types) else None, "methods": [], "fields": []}
        if class_data_off:
            p = class_data_off
            sf, p = read_uleb(data, p)
            inf, p = read_uleb(data, p)
            dm, p = read_uleb(data, p)
            vm, p = read_uleb(data, p)
            counts = [sf, inf, dm, vm]
            for kind, count in enumerate(counts[:2]):
                fidx = 0
                for _ in range(count):
                    diff, p = read_uleb(data, p)
                    af, p = read_uleb(data, p)
                    fidx += diff
                    if fidx < len(fields_rows):
                        row["fields"].append({"kind": "static" if kind == 0 else "instance", **fields_rows[fidx], "access_flags": af})
            for kind, count in enumerate(counts[2:]):
                midx = 0
                for _ in range(count):
                    diff, p = read_uleb(data, p)
                    af, p = read_uleb(data, p)
                    code_off, p = read_uleb(data, p)
                    midx += diff
                    if midx < len(methods_rows):
                        m = {"kind": "direct" if kind == 0 else "virtual", **methods_rows[midx], "access_flags": af, "code_off": code_off}
                        if code_off and code_off + 16 <= len(data):
                            regs, ins, outs, tries, dbg, insns = struct.unpack_from("<HHHHII", data, code_off)
                            m["code"] = {"registers": regs, "ins": ins, "outs": outs, "tries": tries, "debug_off": dbg, "insns_size": insns, "insns_off": code_off + 16}
                            units = min(insns, 2048)
                            words = struct.unpack_from("<" + "H" * units, data, code_off + 16) if code_off + 16 + units * 2 <= len(data) else ()
                            m["bytecode_hex"] = "".join(f"{x:04x}" for x in words)
                        row["methods"].append(m)
        if wanted.search(row["descriptor"]) or row["descriptor"].startswith("Lcom/mobot"):
            classes.append(row)
    target_strings = [s for s in strings if any(k in s.lower() for k in ("whale", "xposed", "hotgirl", "ghost", "login", "monster", "item_sell", "tp_store", "blacklist", "hctn", "lua", "rpc", "ipc", "autokht"))]
    return {"format": "dex", "header": fields, "string_count": len(strings), "strings": strings, "target_strings": target_strings, "fields": fields_rows, "methods": methods_rows, "classes": classes}


def parse_elf(data: bytes, disasm_offsets: Optional[List[int]] = None) -> Dict[str, Any]:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return {"format": "not-elf", "size": len(data)}
    cls, endian = data[4], data[5]
    if cls != 1 or endian != 1:
        return {"format": "elf", "class": cls, "endian": endian, "note": "parser focuses on ELF32 little-endian", "size": len(data)}
    e = struct.unpack_from("<16sHHIIIIIHHHHHH", data, 0)
    _, typ, mach, ver, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = e
    out: Dict[str, Any] = {"format": "ELF32", "machine": mach, "entry": entry, "section_count": shnum, "sections": [], "symbols": [], "imports": [], "exports": [], "strings": [], "lua_chunks": []}
    sections = []
    for i in range(shnum):
        q = shoff + i * shentsize
        name, stype, sflags, addr, off, size, link, info, align, entsize = struct.unpack_from("<IIIIIIIIII", data, q)
        sections.append({"index": i, "name_off": name, "type": stype, "flags": sflags, "addr": addr, "offset": off, "size": size, "link": link, "info": info, "align": align, "entsize": entsize})
    if shstrndx < len(sections):
        ss = sections[shstrndx]
        shstr = data[ss["offset"]:ss["offset"] + ss["size"]]
        for s in sections:
            n = s["name_off"]
            end = shstr.find(b"\0", n)
            s["name"] = shstr[n:end].decode("utf-8", "replace") if n < len(shstr) else ""
    else:
        shstr = b""
    for s in sections:
        blob = b"" if s["type"] == 8 else data[s["offset"]:s["offset"] + s["size"]]
        out["sections"].append({k: s[k] for k in ("index", "name", "type", "flags", "addr", "offset", "size", "align", "entsize")} | {"entropy": round(entropy(blob), 6) if blob else None, "file_bytes": len(blob), "sha256": sha256(blob) if blob else None})
        if s.get("name") in (".rodata", ".data", ".dynstr", ".comment", ".data.rel.ro"):
            for m in re.finditer(rb"[^\x00-\x08\x0b-\x1f\x7f]{5,}", blob):
                try:
                    text = m.group().decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if any(c.isprintable() for c in text):
                    out["strings"].append({"section": s.get("name", ""), "offset": s["offset"] + m.start(), "va": s["addr"] + m.start(), "text": text, "byte_length": len(m.group())})
        p = 0
        while True:
            p = blob.find(b"\x1bLua", p)
            if p < 0:
                break
            out["lua_chunks"].append({"section": s.get("name", ""), "offset": s["offset"] + p, "va": s["addr"] + p, "header_hex": blob[p:p + 32].hex(), "available": min(len(blob) - p, 1 << 20)})
            p += 4
    # Symbol tables, including dynsym and symtab.
    for s in sections:
        if s["type"] not in (2, 11) or not s["entsize"] or s["link"] >= len(sections):
            continue
        strsec = sections[s["link"]]
        strtab = data[strsec["offset"]:strsec["offset"] + strsec["size"]]
        n = s["size"] // s["entsize"]
        for i in range(n):
            q = s["offset"] + i * s["entsize"]
            if q + 16 > len(data):
                break
            st_name, value, size, info, other, shndx = struct.unpack_from("<IIIBBH", data, q)
            end = strtab.find(b"\0", st_name)
            name = strtab[st_name:end].decode("utf-8", "replace") if st_name < len(strtab) else ""
            bind, stype = info >> 4, info & 0xF
            row = {"table": s.get("name", ""), "index": i, "name": name, "value": value, "size": size, "bind": bind, "type": stype, "shndx": shndx}
            out["symbols"].append(row)
            if s["type"] == 11:
                (out["imports"] if shndx == 0 else out["exports"]).append(row)
    needles = ("jni", "lua", "luaL_", "hotgirl", "ghost", "monster", "item_sell", "tp_store", "blacklist", "hctn", "rpc", "ipc", "autokht", "login", "xposed", "whale", "hp", "mp", "gold", "silver", "map", "quest", "skill")
    out["interesting_strings"] = [x for x in out["strings"] if any(n in x["text"].lower() for n in needles)]
    if Cs and disasm_offsets:
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = False
        out["disassembly"] = []
        for off in disasm_offsets:
            chunk = data[off:off + 2560]
            insns = [{"address": i.address, "mnemonic": i.mnemonic, "op_str": i.op_str, "bytes": i.bytes.hex()} for i in md.disasm(chunk, off)][:400]
            out["disassembly"].append({"file_offset": off, "instructions": insns})
    return out


def inspect_jsons(src_dir: Path) -> Dict[str, Any]:
    result = {}
    for name in ("blacklist_monster.json", "hctn_monster.json", "item_sell.json", "tp_store.json"):
        p = src_dir / name
        if not p.exists():
            continue
        b = p.read_bytes()
        try:
            result[name] = {"sha256": sha256(b), "bytes": len(b), "value": json.loads(b.decode("utf-8-sig"))}
        except Exception as exc:
            result[name] = {"sha256": sha256(b), "bytes": len(b), "error": str(exc)}
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--payload-dir", required=True)
    ap.add_argument("--output-dir", required=True)
    ap.add_argument("--login-apk", required=True)
    ap.add_argument("--hotgirl", required=True)
    ap.add_argument("--ghostengine", required=True)
    ap.add_argument("--entry01", required=True)
    args = ap.parse_args()
    payload_dir = Path(args.payload_dir)
    out_dir = Path(args.output_dir).resolve()
    source_dir = payload_dir.resolve()
    if out_dir == source_dir or out_dir.is_relative_to(source_dir):
        raise ValueError("Output may not be inside the source payload directory")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "embedded_lua").mkdir(exist_ok=True)
    apk_path = Path(args.login_apk)
    apk_bytes = apk_path.read_bytes()
    apk_meta = {"path": str(apk_path), "sha256": sha256(apk_bytes), "bytes": len(apk_bytes)}
    with zipfile.ZipFile(apk_path) as z:
        names = z.namelist()
        apk_meta["zip_entries"] = names
        manifest = parse_axml(z.read("AndroidManifest.xml")) if "AndroidManifest.xml" in names else {}
        dex_rows = []
        for n in names:
            if n.startswith("classes") and n.endswith(".dex"):
                dex_rows.append({"name": n, "sha256": sha256(z.read(n)), "analysis": parse_dex(z.read(n))})
        apk_meta["manifest"] = manifest
        apk_meta["dex"] = dex_rows
    elf_meta = {}
    for key, path, offs in (
        ("libhotgirl-x86.so", Path(args.hotgirl), []),
        ("libghostengine.so", Path(args.ghostengine), []),
        ("entry_01", Path(args.entry01), [0xB80]),
    ):
        b = path.read_bytes()
        parsed = parse_elf(b, offs)
        # Copy Lua chunks boundedly so their bytes stay separately reviewable.
        for idx, ch in enumerate(parsed.get("lua_chunks", [])):
            start = ch["offset"]
            blob = b[start:start + ch["available"]]
            lp = out_dir / "embedded_lua" / f"{key.replace('.', '_')}_{idx:03d}_{start:x}.bin"
            lp.write_bytes(blob)
            ch["output"] = str(lp)
            ch["sha256"] = sha256(blob)
        elf_meta[key] = {"path": str(path), "sha256": sha256(b), "bytes": len(b), "analysis": parsed}
    result = {
        "scope": {"read_only": True, "native_execution": False, "source_modified": False, "date": "2026-12-01"},
        "artifacts": {"apk": apk_meta, "elf": elf_meta},
        "config_json": inspect_jsons(payload_dir),
    }
    (out_dir / "static_analysis.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    # Small, human-readable inventory for quick review.
    lines = ["# Layer 4 static inspection", "", "Read-only: yes", "Native execution: no", ""]
    lines.append("## Artifacts")
    for k, v in elf_meta.items():
        lines.append(f"- {k}: {v['bytes']} bytes, SHA-256 `{v['sha256']}`")
    lines.append(f"- login.apk: {apk_meta['bytes']} bytes, SHA-256 `{apk_meta['sha256']}`")
    lines.append("")
    lines.append("## Manifest")
    lines.append(json.dumps(apk_meta.get("manifest", {}).get("manifest", {}), ensure_ascii=False, indent=2))
    lines.append("")
    lines.append("## Configurations")
    for name, row in result["config_json"].items():
        lines.append(f"- {name}: {row['bytes']} bytes, SHA-256 `{row['sha256']}`")
    (out_dir / "inventory.md").write_text("\n".join(lines), encoding="utf-8")
    # Use the independently validated Dalvik decoder for instruction references.
    # This invokes only our parser, not any code from the APK.
    from inspect_mobot_dex import inspect
    with zipfile.ZipFile(apk_path) as z:
        detailed_dex = [{"name": n, **inspect(z.read(n))} for n in z.namelist()
                        if re.fullmatch(r"classes\d*\.dex", n)]
    (out_dir / "dex_analysis.json").write_text(json.dumps({
        "apk": {"path": str(apk_path.resolve()), "sha256": sha256(apk_bytes), "bytes": len(apk_bytes)},
        "scope": "static byte parsing, no target execution",
        "manifest": manifest, "dex": detailed_dex,
    }, ensure_ascii=True, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
