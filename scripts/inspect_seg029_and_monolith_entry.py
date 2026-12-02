"""Read-only relocation map for seg_029 and the following high-entropy monolith."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
from elf_structural_common import DEEP, OUT, TARGET, EXPECTED, ELF, engine

SEG29_LO, SEG29_HI = 0xEB8E20, 0xEBE210
SEG30_LO, SEG30_HI = 0xEBE210, 0x11F9D21
BOUNDARY_LO, BOUNDARY_HI = 0xEBE180, 0xEBE210
SEG30_SIZE = SEG30_HI - SEG30_LO


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def provenance(script, inputs):
    paths = [TARGET, Path(script), OUT / "deep_static/data_segment_profile.json",
             OUT / "deep_static/text_to_data_xrefs.json"]
    return dict(schema_version=1, generated_at_utc=datetime.now(timezone.utc).isoformat(),
                coordinate_system="ELF_VA zero-based; end exclusive; no Ghidra image-base adjustment",
                script=dict(path=str(Path(script).resolve()), sha256=sha(script)),
                inputs=[dict(path=str(p.resolve()), sha256=sha(p)) for p in paths],
                self_test_passed=True)


def target_section(elf, va):
    for s in elf.sections:
        if s["addr"] <= va < s["addr"] + s["size"]:
            return s["name"]
    return "outside_elf_image"


def symbol_name(elf, symtab, index):
    table = elf.sections[symtab]
    if table["entsize"] != 16 or (index + 1) * 16 > table["size"]:
        return None
    name = struct.unpack_from("<I", elf.raw, table["offset"] + index * 16)[0]
    strings = elf.blob(elf.sections[table["link"]])
    end = strings.find(b"\0", name)
    return strings[name:end].decode("utf-8", errors="replace") if 0 <= name < end else None


def relocated_target(elf, offset, rel, bias=0):
    addend = int.from_bytes(elf.read(offset, 4), "little")
    if rel["type"] == 8 and rel["symbol"] == 0:
        return (addend + bias) & 0xFFFFFFFF, dict(kind="R_386_RELATIVE", addend=hex(addend))
    if rel["type"] == 1:
        symtab = elf.sections[rel["symtab"]]
        if rel["symbol"] * 16 + 16 > symtab["size"]:
            return None, dict(kind="R_386_32", symbol_name=None, addend=hex(addend),
                              reason="symbol_index_out_of_bounds")
        _, value, _, info, _, section_index = struct.unpack_from(
            "<IIIBBH", elf.raw, symtab["offset"] + rel["symbol"] * 16)
        name = symbol_name(elf, rel["symtab"], rel["symbol"])
        if section_index == 0:
            return None, dict(kind="R_386_32", symbol_name=name, addend=hex(addend),
                              reason="undefined_symbol")
        return (value + addend + bias) & 0xFFFFFFFF, dict(
            kind="R_386_32", symbol_name=name, addend=hex(addend))
    return None, dict(kind=f"R_386_type_{rel['type']}", addend=hex(addend),
                      reason="unsupported_relocation_type")


def self_test():
    class Fixture:
        def __init__(self, addend):
            self.addend = addend
        def read(self, va, size):
            assert va == 0x1000 and size == 4
            return struct.pack("<I", self.addend)
        sections = []
        relocations = {}
    f = Fixture(0x2000)
    e = object.__new__(ELF)
    e.read = f.read
    assert relocated_target(e, 0x1000, {"type": 8, "symbol": 0})[0] == 0x2000
    assert target_section(type("E", (), {"sections": [
        {"name": ".text", "addr": 0x1000, "size": 0x100}]}), 0x1050) == ".text"
    assert target_section(type("E", (), {"sections": [
        {"name": ".text", "addr": 0x1000, "size": 0x100}]}), 0x2000) == "outside_elf_image"
    return dict(passed=True, cases=["relative_text", "section_lookup", "outside_image"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    raw = TARGET.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED:
        raise ValueError("ELF SHA-256 mismatch")
    elf = ELF(raw)
    profile = json.loads((DEEP / "data_segment_profile.json").read_text(encoding="utf-8"))
    xref_doc = json.loads((DEEP / "text_to_data_xrefs.json").read_text(encoding="utf-8"))
    seg29 = next(s for s in profile["segments"] if s["segment_id"] == "seg_029")
    seg30 = next(s for s in profile["segments"] if s["segment_id"] == "seg_030")
    assert int(seg29["start_va"], 16) == SEG29_LO and int(seg29["end_va"], 16) == SEG29_HI
    assert int(seg30["start_va"], 16) == SEG30_LO and int(seg30["end_va"], 16) == SEG30_HI
    selected = []
    for offset, rel in sorted(elf.relocations.items()):
        if SEG29_LO <= offset < SEG29_HI and rel["table"] == ".rel.dyn":
            target, facts = relocated_target(elf, offset, rel)
            selected.append(dict(r_offset=hex(offset), r_offset_section=target_section(elf, offset),
                                 r_type=rel["type"], symbol_index=rel["symbol"],
                                 symbol_name=symbol_name(elf, rel["symtab"], rel["symbol"]),
                                 target_va=hex(target) if target is not None else None,
                                 target_section=target_section(elf, target)
                                 if target is not None else "unresolved",
                                 offset_in_seg030=hex(target - SEG30_LO)
                                 if target is not None and SEG30_LO <= target < SEG30_HI else None,
                                 relocation=facts))
    assert len(selected) == 1088, len(selected)
    target_distribution = Counter(x["target_section"] for x in selected)
    target_groups = []
    for target_section_name in (".text", ".rodata", ".data", ".bss", "outside_elf_image",
                                "unresolved"):
        target_groups.append(dict(section=target_section_name,
                                  count=target_distribution[target_section_name]))
    dense = []
    run = []
    for row in selected:
        off = int(row["r_offset"], 16)
        if not run or off - int(run[-1]["r_offset"], 16) <= 4:
            run.append(row)
        else:
            if len(run) >= 4:
                dense.append(run)
            run = [row]
    if len(run) >= 4:
        dense.append(run)
    dense_ranges = []
    for rows in dense:
        dense_ranges.append(dict(start_va=rows[0]["r_offset"],
                                 end_va=hex(int(rows[-1]["r_offset"], 16) + 4),
                                 count=len(rows),
                                 target_section_mix=dict(Counter(r["target_section"] for r in rows))))
    all_seg30 = []
    for offset, rel in sorted(elf.relocations.items()):
        if rel["table"] != ".rel.dyn":
            continue
        target, facts = relocated_target(elf, offset, rel)
        if target is not None and SEG30_LO <= target < SEG30_HI:
            all_seg30.append(dict(r_offset=hex(offset), r_offset_section=target_section(elf, offset),
                                  r_type=rel["type"], target_va=hex(target),
                                  offset_in_seg030=hex(target - SEG30_LO),
                                  symbol_name=symbol_name(elf, rel["symtab"], rel["symbol"]),
                                  relocation=facts))
    boundary_xrefs = [x for x in xref_doc["xrefs"]
                      if BOUNDARY_LO <= int(x["target_va"], 16) < BOUNDARY_HI]
    boundary = []
    for va in range(0xEBE1C0, 0xEBE220, 4):
        raw_word = elf.read(va, 4)
        rel = elf.relocations.get(va)
        boundary.append(dict(va=hex(va), word_hex=raw_word.hex(),
                             word_u32=hex(int.from_bytes(raw_word, "little")),
                             relocation=dict(type=rel["type"], symbol=rel["symbol"],
                                             table=rel["table"]) if rel else None))
    seg29_words = []
    data = elf.blob(elf.by_name[".data"])
    start = SEG29_LO - elf.by_name[".data"]["addr"]
    end = SEG29_HI - elf.by_name[".data"]["addr"]
    for pos in range(start - start % 4, end - 3, 4):
        value = int.from_bytes(data[pos:pos + 4], "little")
        if value in (SEG30_LO, SEG30_SIZE):
            seg29_words.append(dict(va=hex(elf.by_name[".data"]["addr"] + pos),
                                    word_hex=data[pos:pos + 4].hex(), value=hex(value),
                                    matches="seg030_start" if value == SEG30_LO else "seg030_size"))
    result = dict(sha256=digest, self_tests=tests, segment=seg29, next_segment=seg30,
                  seg029_relocations=selected, seg029_relocation_count=len(selected),
                  target_distribution=target_groups, dense_relocation_ranges=dense_ranges,
                  whole_image_seg030_relocations=dict(total=len(all_seg30),
                                                      rows=all_seg30[:50],
                                                      truncated=len(all_seg30) > 50),
                  boundary=dict(range_start=hex(0xEBE1C0),
                                range_end=hex(0xEBE220),
                                xrefs=boundary_xrefs, words=boundary,
                                seg029_matching_words=seg29_words),
                  checks=dict(elf_sha_before=digest,
                              seg029_count_is_1088=len(selected) == 1088,
                              boundary_dump_bytes=sum(4 for _ in boundary),
                              input_unchanged=hashlib.sha256(TARGET.read_bytes()).hexdigest() == digest,
                              native_payload_execution=False),
                  limitations=[
                      "Relocation targets are calculated at zero load bias; runtime addresses add load bias.",
                      "R_386_32 undefined symbols remain unresolved rather than guessed.",
                      "Dense runs are relocation-offset clusters, not proven vtables or descriptor tables.",
                      "A target in seg_030 proves a static relocation relationship, not runtime reachability."])
    result["provenance"] = provenance(__file__, [
        DEEP / "data_segment_profile.json", DEEP / "text_to_data_xrefs.json"])
    (DEEP / "seg029_reloc_map.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(json.dumps(dict(seg029=1088, distribution=target_distribution,
                          whole_image_seg030=len(all_seg30),
                          boundary_xrefs=len(boundary_xrefs), matching_words=len(seg29_words))))


if __name__ == "__main__":
    main()
