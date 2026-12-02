"""Read-only ELF section/REL/word and bounded instruction context at the data boundary."""
import argparse
from collections import Counter
import json
import struct
import sys

sys.dont_write_bytecode = True
from blind_spot_closure_common import *
from elf_structural_common import fde_ranges, load, engine, cfg
from resolve_elf_pic_bss import Rejected
from map_text_to_data_refs import scan
from capstone.x86 import X86_OP_MEM

DESTINATIONS = (0xea59e8, 0xea59a8)
SITES = (0xe69b2b, 0xe69b51, 0xe69b77)


def owner(elf, va, size=1):
    try:
        return elf.section(va, size)["name"]
    except Rejected:
        return None


def section_summary(section):
    return dict(name=section["name"], start_va=hex(section["addr"]),
                end_va=hex(section["addr"]+section["size"]),
                size=section["size"], type=section["type"], flags=section["flags"])


def relocation(elf, va):
    rel = elf.relocations.get(va)
    if rel is None:
        return None
    addend = int.from_bytes(elf.read(va, 4), "little")
    return dict(table=rel["table"], type=rel["type"], symbol_index=rel["symbol"],
                raw_addend_u32=hex(addend),
                relative_target_va=hex(addend) if rel["type"] == 8 and not rel["symbol"] else None,
                relative_target_section=owner(elf, addend)
                if rel["type"] == 8 and not rel["symbol"] else None)


def words(elf, lo, hi):
    return [dict(cell_va=hex(va), raw_u32=hex(int.from_bytes(elf.read(va, 4), "little")),
                 relocation=relocation(elf, va))
            for va in range(lo, hi, 4)]


def self_test():
    elf = ELF(TARGET.read_bytes())
    cases = []
    for name in (".data.rel.ro", ".got", ".data", ".bss"):
        section = elf.by_name[name]
        lo, hi = section["addr"], section["addr"]+section["size"]
        assert owner(elf, lo) == name
        assert owner(elf, hi-1) == name
        assert owner(elf, hi) != name
        assert owner(elf, hi-1, 2) != name
        cases.append(dict(section=name, start=hex(lo), end_exclusive=hex(hi)))
    assert all(owner(elf, va, 4) == ".data.rel.ro" for va in DESTINATIONS)
    return dict(passed=True, cases=cases, rejects_cross_section_range=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    elf, baseline = begin(["monolith_boundary_context.json"])
    fdes, fde_info = fde_ranges(elf)
    targets = []
    for va in DESTINATIONS:
        section = elf.section(va, 4)
        lo, hi = max(section["addr"], va-32), min(section["addr"]+section["size"], va+64)
        sources = []
        for cell, rel in elf.relocations.items():
            if rel["type"] == 8 and rel["symbol"] == 0:
                if int.from_bytes(elf.read(cell, 4), "little") == va:
                    sources.append(dict(cell_va=hex(cell), section=owner(elf, cell, 4),
                                        relocation=relocation(elf, cell)))
        symbols = []
        symbol_tables = []
        for table in elf.sections:
            if table["type"] not in (2, 11):
                continue
            if table["entsize"] != 16 or table["size"] % 16:
                raise ValueError("Invalid ELF32 symbol table")
            symbol_tables.append(dict(name=table["name"], count=table["size"]//16))
            for index, (_, value, size, info, other, shndx) in enumerate(
                    struct.iter_unpack("<IIIBBH", elf.blob(table))):
                if shndx and (value == va or size and value <= va < value+size):
                    symbols.append(dict(table=table["name"], index=index, value_va=hex(value),
                                        size=size, binding=info>>4, type=info&15,
                                        visibility=other&3, section_index=shndx,
                                        match="exact" if value == va else "containing"))
        table_words = words(elf, lo, hi)
        targets.append(dict(target_va=hex(va), section=section_summary(section),
                            relative_relocation_sources=sources, symbol_tables=symbol_tables,
                            matching_symbols=symbols,
                            neighborhood=dict(start_va=hex(lo), end_va=hex(hi), stride=4,
                                              words=table_words,
                                              relocation_count=sum(w["relocation"] is not None
                                                                   for w in table_words)),
                            interpretation="Relocated pointer-word neighborhood; source-level object extent unknown"))
    cluster = words(elf, 0xebe180, 0xebe200)
    distribution = Counter(w["relocation"]["relative_target_section"] or "unresolved"
                           for w in cluster if w["relocation"])
    old = load("text_to_data_xrefs.json")
    functions, site_owners = {}, []
    for site in SITES:
        candidates = [r for r in fdes if r["start"] <= site < r["end"]]
        if not candidates:
            raise ValueError("Requested site has no established FDE extent")
        scope = min(candidates, key=lambda r: r["end"]-r["start"])
        lo, hi = scope["start"], scope["end"]
        site_owners.append(dict(insn_va=hex(site), boundary_source="eh_frame_FDE",
                               start_va=hex(lo), end_va=hex(hi), fde_va=hex(scope["fde_va"])))
        if lo in functions:
            continue
        facts, code, _ = cfg(elf, lo, fdes, {})
        assert not facts["unresolved_edges"]
        refs, anomalies, stops, setups, consumed = scan(
            elf, lo, hi, "eh_frame_FDE", hex(scope["fde_va"]), {})
        assert consumed == hi-lo
        accesses = []
        for ins in code:
            memory = [dict(base=ins.reg_name(o.mem.base) if o.mem.base else None,
                           index=ins.reg_name(o.mem.index) if o.mem.index else None,
                           scale=o.mem.scale, displacement=o.mem.disp,
                           width=o.size, access=o.access)
                      for o in ins.operands if o.type == X86_OP_MEM]
            if memory:
                accesses.append(dict(insn_va=hex(ins.address), opcode=bytes(ins.bytes).hex(),
                                     mnemonic=ins.mnemonic, operands=ins.op_str, memory=memory,
                                     resolved_data_refs=[r for r in refs if int(r["insn_va"],16)
                                                         == ins.address]))
        functions[lo] = dict(start_va=hex(lo), end_va=hex(hi),
                             fde_va=hex(scope["fde_va"]), boundary_source="eh_frame_FDE",
                             cfg=facts, instruction_count=len(code),
                             instructions=[dict(insn_va=hex(i.address), opcode=bytes(i.bytes).hex(),
                                                mnemonic=i.mnemonic, operands=i.op_str) for i in code],
                             memory_accesses=accesses, pic_refs=refs, pic_setup_count=setups,
                             anomalous_pic_bases=anomalies, stop_counts=stops,
                             boundary_refs=[r for r in refs if int(r["target_va"],16)
                                            in (0xebe200, 0xebe208)],
                             refs_beyond_ebe1fc=[r for r in refs
                                                 if int(r["target_va"],16)>0xebe1fc],
                             indexed_memory_operands=sum(bool(m["index"]) for a in accesses
                                                         for m in a["memory"]),
                             prior_site_xrefs=[r for r in old["xrefs"]
                                               if lo <= int(r["insn_va"],16)<hi])
    result = dict(sha256=EXPECTED, self_tests=tests, target_contexts=targets,
                  adjacent_cluster=dict(start_va="0xebe180", end_va="0xebe200",
                                        stride=4, words=cluster,
                                        relocation_count=sum(w["relocation"] is not None for w in cluster),
                                        target_section_counts=dict(distribution)),
                  physical_boundary_words=words(elf, 0xebe1f8, 0xebe218),
                  site_owners=site_owners, functions=list(functions.values()),
                  fde_inventory=fde_info,
                  limitations=["FDE extents are unwind declarations, not source-function authority.",
                               "RELATIVE addends identify static targets at zero bias; no dynamic loading.",
                               "Pointer words do not prove a vtable or callable interface.",
                               "Block-local PIC model does not resolve arbitrary runtime pointer arithmetic.",
                               "Symbol indices are reported without extracting string contents."])
    write_new("monolith_boundary_context.json", result, __file__,
              [ROOT/"scripts/map_text_to_data_refs.py", DEEP/"text_to_data_xrefs.json",
               DEEP/"seg029_reloc_map.json"], baseline)
    print(json.dumps(dict(target_sections={r["target_va"]: r["section"]["name"] for r in targets},
                          function_count=len(functions),
                          boundary_refs=sum(len(f["boundary_refs"]) for f in functions.values()),
                          indexed_memory_operands=sum(f["indexed_memory_operands"]
                                                      for f in functions.values()),
                          adjacent_relocation_count=result["adjacent_cluster"]["relocation_count"])))


if __name__ == "__main__":
    main()
