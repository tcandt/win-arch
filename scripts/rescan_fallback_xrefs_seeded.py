"""Read-only seed/resync scan of the entire non-FDE i386 .text population."""
import argparse
import bisect
from collections import Counter, defaultdict
import json
import re
import struct
import sys

sys.dont_write_bytecode = True
from blind_spot_closure_common import *
from elf_structural_common import engine, fde_ranges, load
from map_text_to_data_refs import scan, DATA_LO, DATA_HI


def decode_resync(raw, base, seeds):
    """Partition into decoded islands and explicit short-step padding/error gaps."""
    hi = base + len(raw)
    points = sorted(p for p in seeds if base <= p < hi)
    islands, skips, calls = [], [], []
    md = engine()
    pc = base
    while pc < hi:
        index = bisect.bisect_right(points, pc)
        limit = points[index] if index < len(points) else hi
        end, interruption = pc, None
        for va, size, mnemonic, operands in md.disasm_lite(raw[pc-base:limit-base], pc):
            if mnemonic in ("int3", "nop") or raw[va-base:va-base+size] == bytes(size):
                interruption = (va, va+size)
                break
            end = va + size
            if mnemonic == "call" and raw[va-base] == 0xE8 and size == 5:
                target = (end + struct.unpack_from("<i", raw, va-base+1)[0]) & 0xFFFFFFFF
                calls.append((va, target))
            if mnemonic.startswith("ret") or mnemonic in ("ud2", "hlt", "int", "sysenter"):
                break
        if end > pc:
            islands.append([pc, end])
            pc = end
            continue
        if interruption and interruption[0] == pc:
            next_pc = min(limit, interruption[1])
            reason = "padding"
        else:
            next_pc = min(limit, (pc+16) & ~15, hi)
            if next_pc <= pc: next_pc = min(hi, pc+1)
            reason = "undecodable_resync_to_alignment_or_seed"
        skips.append(dict(start_va=hex(pc), end_va=hex(next_pc), bytes=next_pc-pc,
                          reason=reason))
        pc = next_pc
    return islands, skips, calls


def self_test():
    base, got, dest = 0x1000, 0xEA78F0, 0xEB7DEC
    pc = base+16
    body = b"\xe8\0\0\0\0\x58\x05" + struct.pack("<I", got-(pc+5))
    body += b"\x80\xb0" + struct.pack("<i", dest-got) + b"\x7f\xc3"
    raw = b"\x0f"*16 + body
    islands, skips, _ = decode_resync(raw, base, {pc})
    class Fixture:
        relocations = {}
        def read(self, va, size): return raw[va-base:va-base+size]
    refs = [r for lo, hi in islands
            for r in scan(Fixture(), lo, hi, "synthetic", "test", {})[0]]
    assert len(refs) == 1 and int(refs[0]["target_va"],16) == dest
    assert skips and all(s["bytes"] <= 16 for s in skips)
    assert union_size(islands)+sum(s["bytes"] for s in skips) == len(raw)
    return dict(passed=True, cases=["invalid_prefix", "pic_xref_after_seed", "short_resync",
                                    "exact_partition"], observed_xrefs=len(refs))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    if (DEEP/"fallback_xrefs_seeded.json").exists():
        raise FileExistsError("Refusing to overwrite fallback_xrefs_seeded.json")
    manifest_source = DEEP/"data_writes_bias_algebra.json"
    if manifest_source.exists():
        # Use the earliest closure-pass snapshot. Newly created, externally
        # locked analysis projects are outside this pre-existing-file manifest.
        baseline = json.loads(manifest_source.read_text(encoding="utf-8"))[
            "preservation"]["prior_file_hashes"]
        assert baseline[str(TARGET.resolve())] == sha(TARGET) == EXPECTED
        elf = ELF(TARGET.read_bytes())
    else:
        elf, baseline = begin(["fallback_xrefs_seeded.json"])
    inputs = [ROOT/"scripts/map_text_to_data_refs.py",
              *[DEEP/n for n in ("text_to_data_xrefs.json", "initializer_inventory.json",
                                 "seg029_reloc_map.json", "init_array_tail_classification.json")]]
    if manifest_source.exists():
        inputs.append(manifest_source)
    input_hashes = {str(p.resolve()): sha(p) for p in
                    [TARGET, Path(__file__), ROOT/"scripts/blind_spot_closure_common.py",
                     ROOT/"scripts/elf_structural_common.py",
                     ROOT/"scripts/resolve_elf_pic_bss.py", *inputs]}
    old, inv, segmap, tail = (load(n) for n in (
        "text_to_data_xrefs.json", "initializer_inventory.json",
        "seg029_reloc_map.json", "init_array_tail_classification.json"))
    fdes, _ = fde_ranges(elf)
    text = elf.by_name[".text"]
    lo, hi = text["addr"], text["addr"]+text["size"]
    occupied = merge_ranges([[r["start"],r["end"]] for r in fdes
                             if lo <= r["start"] and r["end"] <= hi])
    fallback, cursor = [], lo
    for a,b in occupied:
        if cursor<a: fallback.append([cursor,a])
        cursor=max(cursor,b)
    if cursor<hi: fallback.append([cursor,hi])
    starts=[a for a,_ in fallback]
    def in_fallback(va):
        n=bisect.bisect_right(starts,va)-1
        return n>=0 and va<fallback[n][1]
    origins=defaultdict(list)
    for r in inv["arrays"][".init_array"]["rows"]:
        origins[int(r["raw_pointer_addend"],16)].append(
            dict(kind="init_array",slot_index=r["slot_index"]))
    reloc_text=[r for r in segmap["seg029_relocations"] if r["target_section"]==".text"]
    assert len(reloc_text)==235
    for r in reloc_text:
        origins[int(r["target_va"],16)].append(dict(kind="seg029_relocation",r_offset=r["r_offset"]))
    signatures=set()
    for a,b in fallback:
        chunk=elf.read(a,b-a)
        for pattern in (b"\x55\x89\xe5",b"\x55\x8b\xec",b"\xe8\0\0\0\0"):
            for m in re.finditer(re.escape(pattern),chunk):
                if pattern[0]==0xe8 and (m.end()>=len(chunk) or not 0x58<=chunk[m.end()]<=0x5f):
                    continue
                signatures.add(a+m.start())
    seeds=set(origins)|signatures
    all_calls,rounds=set(),[]
    for round_index in range(6):
        islands,skips,calls=[],[],[]
        for a,b in fallback:
            regions,missing,found=decode_resync(elf.read(a,b-a),a,seeds)
            islands.extend(regions); skips.extend(missing); calls.extend(found)
        new_targets=set()
        for site,target in calls:
            if in_fallback(target) and target!=site+5:
                all_calls.add((site,target))
                if target not in origins:
                    origins[target].append(dict(kind="decoded_call_rel32",call_site_va=hex(site),
                                               authority="syntactic target; runtime reachability unknown"))
                if target not in seeds: new_targets.add(target)
        rounds.append(dict(round=round_index+1,new_call_seeds=len(new_targets),
                           decoded_bytes=union_size(islands)))
        if not new_targets: break
        seeds.update(new_targets)
    else:
        raise ValueError("Call-seed discovery did not stabilize")
    refs,anomalies,stops,setups=[],[],Counter(),0
    cache={}
    for n,(a,b) in enumerate(islands):
        local,unusual,ended,count,consumed=scan(
            elf,a,b,"seeded_resync_fallback",f"island_{a:x}",cache)
        assert consumed==b-a
        refs.extend(local); anomalies.extend(unusual); stops.update(ended); setups+=count
        if n and n%5000==0:
            print(json.dumps(dict(progress_islands=n,total=len(islands))),flush=True)
    def key(r): return r["insn_va"],r["target_va"],r["kind"],r.get("field_of")
    old_keys={key(r) for r in old["xrefs"]}
    added=list({key(r):r for r in refs if key(r) not in old_keys}.values())
    combined={key(r):r for r in old["xrefs"]}
    combined.update({key(r):r for r in refs})
    targets=sorted({int(r["target_va"],16) for r in combined.values()})
    gaps=sorted([dict(start_va=hex(a),end_va=hex(b),gap_bytes=b-a)
                 for a,b in zip(targets,targets[1:])],
                key=lambda r:r["gap_bytes"],reverse=True)[:10]
    extent_gaps = sorted(
        [dict(start_va=hex(a), end_va=hex(b), gap_bytes=b-a,
              kind="leading" if a == DATA_LO else "trailing" if b == DATA_HI else "inter_target")
         for a,b in zip([DATA_LO,*targets], [*targets,DATA_HI]) if b>a],
        key=lambda r:r["gap_bytes"], reverse=True)[:10]
    recovery={}
    for slot in (214,223):
        r=next(r for r in tail["records"] if r["slot_index"]==slot)
        expected={(w["insn_va"],w["target_va"]) for w in r["data_writes"]}
        found={(r["insn_va"],r["target_va"]) for r in refs if r["kind"]=="direct_write"}
        recovery[str(slot)]=dict(expected=len(expected),recovered=len(expected&found),
                                 all_exact_store_sites_recovered=expected<=found)
    assert recovery["214"]["recovered"]==28 and recovery["223"]["recovered"]==25
    old_ranges=[[int(f["start_va"],16),int(f["start_va"],16)+f["decoded_bytes"]]
                for f in old["functions"] if f["boundary_source"]=="linear_fallback"]
    old_size=union_size(old_ranges); total=sum(b-a for a,b in fallback); decoded=union_size(islands)
    assert total==4476169 and old_size==3829533
    assert decoded+sum(s["bytes"] for s in skips)==total
    combined_bytes=union_size(old_ranges+islands)
    matches=[]
    ro=elf.by_name[".rodata"]
    for sname,a,b in ((".data",0xEB8E20,0xEBE200),(".rodata",ro["addr"],ro["addr"]+ro["size"])):
        for at in range((a+3)&~3,b-3,4):
            v=int.from_bytes(elf.read(at,4),"little")
            if v in (0xEBE200,0xEBE208,0x33BB21,0x33BB19):
                matches.append(dict(section=sname,va=hex(at),word_u32=hex(v)))
    mono_new=[r for r in added if 0xEBE200<=int(r["target_va"],16)<DATA_HI]
    mono_all=[r for r in combined.values() if 0xEBE200<=int(r["target_va"],16)<DATA_HI]
    result=dict(
        sha256=EXPECTED,self_tests=tests,
        verified_seeds=[dict(seed_va=hex(a),origins=v,in_fallback=in_fallback(a))
                        for a,v in sorted(origins.items())],
        seed_summary=dict(init_array_entries=274,seg029_text_records=235,
                          unique_origin_seeds=len(origins),fallback_call_sites=len(all_calls),
                          signature_candidates=len(signatures),discovery_rounds=rounds),
        coverage=dict(fallback_bytes=total,old_decoded_bytes=old_size,old_undecoded_bytes=total-old_size,
                      new_decoded_union_bytes=decoded,new_padding_or_undecoded_bytes=total-decoded,
                      union_old_and_new_bytes=combined_bytes,
                      recovered_beyond_old_bytes=combined_bytes-old_size,
                      still_uncovered_after_union=total-combined_bytes),
        decoded_islands=[dict(start_va=hex(a),end_va=hex(b),bytes=b-a) for a,b in islands],
        skipped_ranges=skips,slot_recovery=recovery,new_xrefs=added,new_xref_count=len(added),
        combined_xref_count=len(combined),new_kind_counts=dict(Counter(r["kind"] for r in added)),
        indexed_array_base_count=sum(r.get("indexed_array_base",False) for r in added),
        anomalous_pic_bases=anomalies,pic_setup_count=setups,stop_counts=dict(stops),
        top10_target_gaps=gaps,
        top10_gaps_including_section_boundaries=extent_gaps,
        monolith_boundary=dict(start_va="0xebe200",end_va=hex(DATA_HI),
                               new_xref_count=len(mono_new),new_xrefs=mono_new,
                               combined_xref_count=len(mono_all),
                               exact_ebe200_count=sum(r["target_va"]=="0xebe200" for r in combined.values()),
                               exact_ebe208_count=sum(r["target_va"]=="0xebe208" for r in combined.values())),
        marker_word_scan=dict(values=["0xebe200","0xebe208","0x33bb21","0x33bb19"],matches=matches,
                              ranges=[["0xeb8e20","0xebe200"],[hex(ro["addr"]),hex(ro["addr"]+ro["size"])]]),
        limitations=["Decoded coverage is syntactic, not a reachability proof.",
                     "Signature and call seeds remain candidates, unlike array/relocation provenance.",
                     "Padding and decode errors are accounted separately.",
                     "No observed PIC xref does not prove no computed or indirect access."])
    assert all(sha(p) == h for p,h in input_hashes.items()), "Analysis input changed during scan"
    try:
        write_new("fallback_xrefs_seeded.json", result, __file__, inputs, baseline)
    except ValueError as exc:
        if not str(exc).startswith("Existing artifact changed:"):
            raise
        # Preserve completed evidence when unrelated concurrent edits prevent a
        # global invariance assertion. Direct inputs must still match exactly.
        assert all(sha(p) == h for p,h in input_hashes.items())
        changes = [dict(path=p, before=h, after=sha(p) if Path(p).is_file() else None)
                   for p,h in baseline.items() if not Path(p).is_file() or sha(p) != h]
        result["preservation"] = dict(
            existing_files_checked=len(baseline), all_prior_files_unchanged=False,
            direct_analysis_inputs_unchanged=True, changed_prior_files=changes,
            prior_file_hashes=baseline, elf_sha_before=EXPECTED, elf_sha_after=sha(TARGET),
            qualification="Concurrent filesystem drift observed; no global preservation pass claimed.")
        result["provenance"] = provenance(__file__, inputs)
        with (DEEP/"fallback_xrefs_seeded.json").open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, ensure_ascii=True)
            stream.write("\n")
    print(json.dumps(dict(coverage=result["coverage"],slot_recovery=recovery,
                          new_xrefs=len(added),combined_xrefs=len(combined),
                          monolith_new_xrefs=len(mono_new),marker_matches=len(matches))))


if __name__=="__main__":
    main()
