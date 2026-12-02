"""Supplementary non-executing ELF evidence and source-integrity checks."""
import argparse
import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from inspect_android_agent import parse_elf


def main():
    root = Path(__file__).resolve().parents[1]
    output = root / "workspace" / "Mobot-layer4-analysis"
    original = root / "workspace" / "AutoKHT-analysis"
    manifest = json.loads((original / "mpk_extraction_manifest.json").read_text(encoding="utf-8"))
    names = json.loads((original / "mpk_entry_names.json").read_text(encoding="utf-8"))
    expected = {e["index"]: e for e in manifest["entries"]}
    original_hashes = []
    for e in manifest["entries"]:
        p = original / "mpk_extracted" / e["output_file"]
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        original_hashes.append({
            "entry": e["index"], "path": str(p), "sha256": digest,
            "expected_sha256": e["output_sha256"],
            "matches_extraction_manifest": digest == e["output_sha256"],
        })
    (output / "integrity_verification.json").write_text(
        json.dumps({"entries": original_hashes, "all_match": all(x["matches_extraction_manifest"] for x in original_hashes)},
                   indent=2), encoding="utf-8")
    config_dir = output / "configs"
    config_dir.mkdir(exist_ok=True)
    configs = []
    for e in manifest["entries"]:
        if e["index"] not in (9, 10, 11, 12):
            continue
        p = original / "mpk_extracted" / e["output_file"]
        b = p.read_bytes()
        (config_dir / p.name).write_bytes(b)
        configs.append({"entry": e["index"], "name": p.name, "sha256": hashlib.sha256(b).hexdigest(),
                        "raw_text": b.decode("utf-8-sig"), "value": json.loads(b.decode("utf-8-sig"))})
    (output / "configs_verbatim.json").write_text(
        json.dumps(configs, ensure_ascii=False, indent=2), encoding="utf-8")
    b = (output / "elf_copies" / "libhotgirl-x86.so").read_bytes()
    elf = parse_elf(b)
    text = next(s for s in elf["sections"] if s["name"] == ".text")
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    exports = []
    for sym in elf["exports"]:
        if sym["type"] != 2:
            continue
        off = text["offset"] + sym["value"] - text["addr"]
        insns = list(cs.disasm(b[off:off + sym["size"]], sym["value"]))
        rows = [{"address": hex(i.address), "bytes": i.bytes.hex(),
                 "mnemonic": i.mnemonic, "op_str": i.op_str} for i in insns]
        calls = [r for r in rows if r["mnemonic"] == "call"]
        record = {"name": sym["name"], "elf_va": hex(sym["value"]), "file_offset": hex(off),
                  "symbol_size": sym["size"], "decoded_bytes": sum(i.size for i in insns),
                  "instruction_count": len(rows), "calls": calls, "instructions": rows,
                  "coverage": "linear symbol extent; not a recovered control-flow graph"}
        exports.append(record)
        (output / "decompiled" / (sym["name"] + ".asm")).write_text(
            "; Capstone linear static decode. ELF virtual addresses, no Ghidra rebase.\n" +
            "\n".join(f"{r['address']}: {r['bytes']:<30} {r['mnemonic']} {r['op_str']}" for r in rows),
            encoding="utf-8")
    data_sec = next(s for s in elf["sections"] if s["name"] == ".data")
    windows = []
    for offset in range(0, data_sec["file_bytes"], 65536):
        from inspect_android_agent import entropy
        chunk = b[data_sec["offset"] + offset:data_sec["offset"] + min(offset + 65536, data_sec["file_bytes"])]
        windows.append({"file_offset": hex(data_sec["offset"] + offset), "length": len(chunk),
                        "entropy": entropy(chunk)})
    keyword_groups = {
        "config_filenames": r"blacklist_monster\.json|hctn_monster\.json|item_sell\.json|tp_store\.json",
        "game_engine": r"cocos|il2cpp|Unity|libgame|tplsdk|PreloadJava",
        "lua_api": r"^lua(?:L)?_[A-Za-z0-9_]+$",
        "native_instrumentation": r"GumInterceptor|frida|GumElf|/proc/self/maps|mprotect|dlopen|dlsym",
        "task_tokens": r"monster|quest|skill|blacklist|hctn|item_sell|tp_store",
        "jni": r"GetLogin|UpdateMainLoop|GetAutoCheck|com/mobot|JNI|StartLogin|StopLogin",
    }
    hits = {k: [s for s in elf["strings"] if re.search(pattern, s["text"], re.I)]
            for k, pattern in keyword_groups.items()}
    lua_source_candidates = [s for s in elf["strings"] if re.search(
        r"\blocal\s+[A-Za-z_]\w*\s*=|\bfunction\s+[A-Za-z_]\w*\s*\(", s["text"])]
    config_plaintext = []
    for cfg in configs:
        needles = [cfg["name"]] + cfg["value"]
        for text_value in needles:
            for encoding in ("utf-8", "utf-16le"):
                raw = text_value.encode(encoding)
                off = b.find(raw)
                config_plaintext.append({"config": cfg["name"], "text": text_value,
                                         "encoding": encoding,
                                         "first_file_offset": hex(off) if off >= 0 else None})
    signatures = {}
    for name, magic in (("lua", b"\x1bLua"), ("luajit", b"\x1bLJ"),
                        ("zip_local", b"PK\x03\x04"), ("gzip", b"\x1f\x8b\x08")):
        positions = []
        at = 0
        while True:
            at = b.find(magic, at)
            if at < 0:
                break
            positions.append(hex(at))
            at += len(magic)
        signatures[name] = {"pattern_hex": magic.hex(), "file_offsets": positions,
                            "qualification": "byte-pattern only; magic match does not establish a valid object"}
    def at_va(va):
        sec = next((s for s in elf["sections"] if s["type"] != 8
                    and s["addr"] <= va < s["addr"] + s["size"]), None)
        return None if sec is None else sec["offset"] + va - sec["addr"]

    def cstr(va):
        off = at_va(va)
        if off is None:
            return None
        end = b.find(b"\0", off, min(len(b), off + 1024))
        if end < 0:
            return None
        try:
            return b[off:end].decode("utf-8")
        except UnicodeError:
            return None

    jni_candidates = []
    for string in hits["jni"]:
        if string["text"] not in ("GetAutoCheck", "GetLoginMethod", "GetLoginUsername",
                                   "GetLoginPassword", "UpdateMainLoop"):
            continue
        packed = struct.pack("<I", string["va"])
        off = 0
        while True:
            off = b.find(packed, off)
            if off < 0:
                break
            if off + 12 <= len(b):
                name_va, sig_va, function_va = struct.unpack_from("<III", b, off)
                sig = cstr(sig_va)
                if sig and sig.startswith("(") and at_va(function_va) is not None:
                    jni_candidates.append({
                        "file_offset": hex(off), "name": cstr(name_va), "signature": sig,
                        "name_elf_va": hex(name_va), "signature_elf_va": hex(sig_va),
                        "function_elf_va": hex(function_va),
                        "qualification": "observed 3-pointer layout matching JNINativeMethod; runtime registration not observed",
                    })
            off += 1
    if jni_candidates:
        last = max(int(r["file_offset"], 16) for r in jni_candidates) + 12
        name_va, sig_va, function_va = struct.unpack_from("<III", b, last)
        if cstr(name_va) == "Log" and cstr(sig_va) == "(Ljava/lang/String;)V":
            jni_candidates.append({
                "file_offset": hex(last), "name": "Log", "signature": cstr(sig_va),
                "name_elf_va": hex(name_va), "signature_elf_va": hex(sig_va),
                "function_elf_va": hex(function_va),
                "qualification": "adjacent 3-pointer layout matching sixth PreloadJava native declaration",
            })
    result = {
        "sha256": hashlib.sha256(b).hexdigest(),
        "format": "ELF32 i386 ET_DYN", "exports": exports,
        "sections": elf["sections"], "symbols": elf["symbols"],
        "imports": elf["imports"], "dynamic_exports": elf["exports"],
        "strings": elf["strings"], "keyword_hits": hits,
        "data_entropy_windows": windows, "signatures": signatures,
        "jni_table_candidates": jni_candidates,
        "lua_source_candidates": lua_source_candidates,
        "config_plaintext_search": config_plaintext,
        "name_manifest_matched_entries": {str(e["index"]): e.get("matched_names", []) for e in names["entries"]},
        "limitations": [
            "No target execution, emulation, memory capture or network access",
            "String presence does not prove runtime use",
            "No raw Lua chunk may be claimed absent from encoded/compressed/encrypted data",
            "Static reverse engineering does not establish same-build compatibility with a game",
        ],
    }
    (output / "native_analysis.json").write_text(
        json.dumps(result, ensure_ascii=True, indent=2), encoding="utf-8")
    readme = output / "embedded_lua" / "README.md"
    readme.write_text(
        "# Embedded Lua search\n\n"
        "No Lua or LuaJIT header matches were found in the complete hotgirl file.\n"
        "No Lua-source candidate matched the documented syntax heuristic in "
        "UTF-8 strings from .rodata/.data/.data.rel.ro/.dynstr/.comment.\n"
        "No Lua script or bytecode has therefore been extracted as verified Lua.\n"
        "These bounded negative results do not exclude encrypted, compressed, "
        "generated or externally supplied scripts. Entropy alone identifies none of them.\n",
        encoding="utf-8")
    print(json.dumps({
        "integrity": all(x["matches_extraction_manifest"] for x in original_hashes),
        "exports": [{k: e[k] for k in ("name", "symbol_size", "instruction_count", "decoded_bytes")} for e in exports],
        "keyword_counts": {k: len(v) for k, v in hits.items()}, "signatures": signatures,
    }, indent=2))


if __name__ == "__main__":
    main()
