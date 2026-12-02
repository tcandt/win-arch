"""Conservative, block-local PIC-proven .text-to-.data reference inventory."""
import argparse
from collections import Counter
import bisect
import json
import sys

sys.dont_write_bytecode = True
from elf_structural_common import *
from capstone import CS_GRP_JUMP, CS_GRP_RET, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
from resolve_elf_pic_bss import Arithmetic

GOT = 0xEA78F0
DATA_LO, DATA_HI = 0xEA8D80, 0x11F9D21


def parent(name):
    try: return Arithmetic.register(name)[0]
    except Rejected: return name


def thunk_register(elf, target):
    try:
        code = list(engine().disasm(elf.read(target, 8), target, count=2))
    except Rejected:
        return None
    if len(code) != 2 or code[0].mnemonic != "mov" or code[1].mnemonic != "ret":
        return None
    operands = code[0].operands
    if len(operands) != 2: return None
    a, b = operands
    if (a.type == X86_OP_REG and a.size == 4 and b.type == X86_OP_MEM
            and code[0].reg_name(b.mem.base) == "esp" and not b.mem.index
            and not b.mem.disp and not b.mem.segment and not code[1].operands):
        return code[0].reg_name(a.reg)
    return None


def scan(elf, lo, hi, source, function_id, thunk_cache):
    raw = elf.read(lo, hi - lo)
    leaders = {lo}
    md = engine()
    # Reset at direct branch targets and fallthroughs; never merge uncertain state.
    for i in md.disasm(raw, lo):
        if i.group(CS_GRP_JUMP) or i.mnemonic.startswith("loop"):
            if i.operands and i.operands[0].type == X86_OP_IMM:
                leaders.add(i.operands[0].imm & 0xFFFFFFFF)
            leaders.add(i.address + i.size)
        if i.group(CS_GRP_RET): leaders.add(i.address + i.size)
    regs, refs, anomalies, stops = {}, [], [], Counter()
    setup_count, consumed, expected_pc, pending = 0, 0, lo, None
    def emit(ins, target, kind, proof, indexed=False, scale=None, **more):
        if DATA_LO <= target < DATA_HI:
            refs.append(dict(insn_va=hex(ins.address), target_va=hex(target),
                             kind=kind, function_id=function_id, boundary_source=source,
                             pic_proof=proof, indexed_array_base=indexed,
                             scale=scale, **more))
    for i in md.disasm(raw, lo):
        if i.address != expected_pc:
            stops["undecodable_gap"] += 1
            regs.clear()
            pending = None
        if i.address in leaders and i.address != lo:
            regs.clear()
            pending = None
        expected_pc = i.address + i.size
        consumed += i.size
        for key in list(regs):
            if regs[key]["kind"] == "object":
                regs[key]["age"] += 1
                if regs[key]["age"] > 4:
                    del regs[key]
        old = {r: dict(v) for r, v in regs.items()}
        generated = {}
        # Handle memory accesses only if the base has a proven PC/GOT chain.
        for operand in i.operands:
            if operand.type != X86_OP_MEM or operand.mem.segment:
                continue
            m = operand.mem
            base_reg = parent(i.reg_name(m.base)) if m.base else None
            value = old.get(base_reg)
            if value is None:
                continue
            target = (value["value"] + m.disp) & 0xFFFFFFFF
            indexed = bool(m.index)
            kind = "addr_take" if i.mnemonic == "lea" else (
                "direct_write" if operand.access & CS_AC_WRITE else "direct_read")
            if value["kind"] == "pic":
                emit(i, target, kind, value["proof"], indexed, m.scale if indexed else None,
                     width=operand.size, field_of=None,
                     reads_memory=bool(operand.access & CS_AC_READ) and i.mnemonic != "lea",
                     writes_memory=bool(operand.access & CS_AC_WRITE))
                if (i.mnemonic == "lea" and i.operands[0].type == X86_OP_REG
                        and i.operands[0].size == 4 and DATA_LO <= target < DATA_HI):
                    generated[parent(i.reg_name(i.operands[0].reg))] = dict(
                        kind="object", value=target, age=0, root=target, proof=value["proof"])
                if (i.mnemonic == "mov" and len(i.operands) == 2
                        and i.operands[0].type == X86_OP_REG and operand == i.operands[1]
                        and operand.size == 4 and not indexed):
                    try:
                        cell_section = elf.section(target, 4)["name"]
                        if cell_section == ".got" and target in elf.relocations:
                            destination = elf.relocated_word(target, 0).number
                            if destination is not None and DATA_LO <= destination < DATA_HI:
                                emit(i, destination, "got_indirect_ref", value["proof"],
                                     got_cell_va=hex(target), width=4, field_of=None)
                                generated[parent(i.reg_name(i.operands[0].reg))] = dict(
                                    kind="object", value=destination, age=0, root=destination,
                                    proof=value["proof"])
                    except Rejected:
                        stops["unresolved_got_binding"] += 1
            elif value["kind"] == "object":
                emit(i, target, kind, value["proof"], indexed, m.scale if indexed else None,
                     width=operand.size, field_of=hex(value["root"]),
                     qualification="field access within four instructions; not a new object boundary")
        # Kill all architectural writes, including subregisters.
        try:
            _, written = i.regs_access()
        except Exception:
            written = []
        for reg_id in written:
            reg = parent(i.reg_name(reg_id))
            if old.get(reg, {}).get("kind") == "pic":
                stops["pic_register_overwrite"] += 1
            regs.pop(reg, None)
        if i.mnemonic == "call":
            for r in ("eax", "ecx", "edx"): regs.pop(r, None)
            pending = None
            if i.operands and i.operands[0].type == X86_OP_IMM:
                target = i.operands[0].imm & 0xFFFFFFFF
                if target == expected_pc:
                    pending = dict(return_pc=expected_pc, call_va=hex(i.address))
                else:
                    if target not in thunk_cache:
                        thunk_cache[target] = thunk_register(elf, target)
                    register = thunk_cache[target]
                    if register:
                        generated[register] = dict(kind="pc", value=expected_pc,
                                                   proof=[hex(i.address), hex(target)])
        elif i.mnemonic == "pop":
            if pending and i.operands[0].type == X86_OP_REG and i.operands[0].size == 4:
                generated[parent(i.reg_name(i.operands[0].reg))] = dict(
                    kind="pc", value=pending["return_pc"], proof=[pending["call_va"], hex(i.address)])
            pending = None
        else:
            pending = None
        if (i.mnemonic == "add" and len(i.operands) == 2
                and i.operands[0].type == X86_OP_REG and i.operands[0].size == 4
                and i.operands[1].type == X86_OP_IMM):
            register = parent(i.reg_name(i.operands[0].reg))
            before = old.get(register)
            if before and before["kind"] == "pc":
                basis = (before["value"] + i.operands[1].imm) & 0xFFFFFFFF
                proof = before["proof"] + [hex(i.address)]
                if basis == GOT:
                    generated[register] = dict(kind="pic", value=basis, proof=proof)
                    setup_count += 1
                else:
                    anomalies.append(dict(insn_va=hex(i.address), basis_va=hex(basis),
                                          register=register, pic_proof=proof,
                                          function_id=function_id))
        if (i.mnemonic == "mov" and len(i.operands) == 2
                and i.operands[0].type == X86_OP_REG and i.operands[1].type == X86_OP_REG):
            source_reg = parent(i.reg_name(i.operands[1].reg))
            if source_reg in old and i.operands[0].size == i.operands[1].size == 4:
                generated[parent(i.reg_name(i.operands[0].reg))] = dict(old[source_reg])
        # A spill is an explicit conservative stop; no stack reload inference.
        spill = None
        if i.mnemonic == "push" and i.operands[0].type == X86_OP_REG:
            spill = parent(i.reg_name(i.operands[0].reg))
        elif (i.mnemonic == "mov" and i.operands[0].type == X86_OP_MEM
              and i.operands[1].type == X86_OP_REG):
            spill = parent(i.reg_name(i.operands[1].reg))
        if spill and old.get(spill, {}).get("kind") == "pic":
            regs.pop(spill, None)
            generated.pop(spill, None)
            stops["pic_stack_or_memory_spill"] += 1
        regs.update(generated)
    return refs, anomalies, dict(stops), setup_count, consumed


def self_test():
    class Fixture:
        relocations = {0xEA6000: dict(type=8)}
        def __init__(self, body):
            self.body = body
        def read(self, va, size):
            if va == 0xEA6000: return struct.pack("<I", DATA_LO + 0x80)
            if 0x1000 <= va < 0x1100:
                return (self.body + bytes(256))[va - 0x1000:va - 0x1000 + size]
            raise Rejected("fixture outside image")
        def section(self, va, size=1):
            if va == 0xEA6000: return dict(name=".got")
            raise Rejected("fixture outside image")
        def relocated_word(self, va, bias):
            from resolve_elf_pic_bss import Value
            return Value(DATA_LO + 0x80)
    # call-next; pop ebx; add ebx, GOT - return_pc
    prefix = b"\xe8\0\0\0\0\x5b\x81\xc3" + struct.pack("<I", GOT - 0x1005)
    lea = b"\x8d\x83" + struct.pack("<i", DATA_LO - GOT)
    indexed = b"\x8b\x84\x8b" + struct.pack("<i", DATA_LO + 0x20 - GOT)
    indirect = b"\x8b\x83" + struct.pack("<i", 0xEA6000 - GOT)
    for body, wanted in ((prefix + lea + b"\xc3", "addr_take"),
                         (prefix + indirect + b"\xc3", "got_indirect_ref"),
                         (prefix + indexed + b"\xc3", "direct_read")):
        f = Fixture(body)
        refs, _, _, _, _ = scan(f, 0x1000, 0x1000 + len(body), "synthetic", "test", {})
        assert any(r["kind"] == wanted for r in refs), wanted
        if body.endswith(indexed + b"\xc3"): assert refs[0]["indexed_array_base"]
    for kill in (b"\x31\xdb", b"\x53"):
        body = prefix + kill + lea + b"\xc3"
        refs, _, stops, _, _ = scan(Fixture(body), 0x1000, 0x1000 + len(body), "synthetic", "test", {})
        assert not refs and stops
    body = prefix[:8] + struct.pack("<I", GOT + 4 - 0x1005) + lea + b"\xc3"
    refs, anomalies, _, _, _ = scan(Fixture(body), 0x1000, 0x1000 + len(body), "synthetic", "test", {})
    assert not refs and anomalies
    return dict(passed=True, cases=["gotoff_lea", "got_indirect", "indexed_table",
                                    "overwrite_kill", "spill_kill", "anomalous_basis"])


def quantiles(values):
    values = sorted(values)
    if not values: return None
    def q(p):
        pos = (len(values) - 1) * p
        low = int(pos)
        return values[low] + (values[min(low + 1, len(values) - 1)] - values[low]) * (pos - low)
    return dict(min=values[0], p25=q(.25), median=q(.5), p75=q(.75), p95=q(.95), max=values[-1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    elf, snapshots = start()
    profile, tail = load("data_segment_profile.json"), load("init_array_tail_classification.json")
    ranges, fde_info = fde_ranges(elf)
    text = elf.by_name[".text"]
    text_lo, text_hi = text["addr"], text["addr"] + text["size"]
    fdes = [r for r in ranges if text_lo <= r["start"] and r["end"] <= text_hi]
    ranges_union = merge_ranges([[r["start"], r["end"]] for r in fdes])
    tasks = [(r["start"], r["end"], "eh_frame_FDE", f"fde_{r['fde_va']:x}") for r in fdes]
    gaps, cursor = [], text_lo
    for lo, hi in ranges_union:
        if cursor < lo: gaps.append((cursor, lo))
        cursor = max(cursor, hi)
    if cursor < text_hi: gaps.append((cursor, text_hi))
    for n, (lo, hi) in enumerate(gaps):
        for start_va in range(lo, hi, 65536):
            tasks.append((start_va, min(hi, start_va + 65536), "linear_fallback",
                          f"fallback_{n}_{start_va:x}"))
    refs, anomalies, functions, stops, thunk_cache = [], [], [], Counter(), {}
    consumed = Counter()
    for n, (lo, hi, source, identity) in enumerate(tasks):
        local, unusual, ended, setups, size = scan(elf, lo, hi, source, identity, thunk_cache)
        refs.extend(local)
        anomalies.extend(unusual)
        stops.update(ended)
        consumed[source] += size
        functions.append(dict(function_id=identity, start_va=hex(lo), end_va=hex(hi),
                              boundary_source=source, pic_setup_count=setups,
                              xref_count=len(local), decoded_bytes=size, span_bytes=hi - lo))
        if n and n % 1000 == 0:
            print(json.dumps(dict(progress_functions=n, total=len(tasks))), flush=True)
    # Overlapping FDEs can report one site twice; retain its scope identities.
    unique, duplicates = {}, 0
    for row in refs:
        key = (row["insn_va"], row["target_va"], row["kind"], row.get("field_of"))
        if key in unique:
            duplicates += 1
            unique[key].setdefault("additional_function_scopes", []).append(row["function_id"])
        else:
            unique[key] = row
    refs = list(unique.values())
    targets = sorted({int(r["target_va"], 16) for r in refs})
    pair_gaps = [(b - a, a, b) for a, b in zip(targets, targets[1:])]
    coarse = profile["coarse_windows"]
    def mean_entropy(lo, hi):
        total = weight = 0
        for window in coarse:
            a = DATA_LO + window["data_offset"]
            b = a + window["length"]
            overlap = max(0, min(hi, b) - max(lo, a))
            total += overlap * window["entropy"]
            weight += overlap
        return total / weight if weight else None
    largest = [dict(start_va=hex(lo), end_va=hex(hi), gap_bytes=size,
                    avg_entropy=mean_entropy(lo, hi),
                    entropy_method="overlap-weighted prior 4096-byte-window entropy")
               for size, lo, hi in sorted(pair_gaps, reverse=True)[:25]]
    boundary_gaps = ([dict(kind="leading", start_va=hex(DATA_LO), end_va=hex(targets[0]),
                          gap_bytes=targets[0] - DATA_LO,
                          avg_entropy=mean_entropy(DATA_LO, targets[0])),
                      dict(kind="trailing", start_va=hex(targets[-1]), end_va=hex(DATA_HI),
                           gap_bytes=DATA_HI - targets[-1],
                           avg_entropy=mean_entropy(targets[-1], DATA_HI))]
                     if targets else [])
    per_window = Counter((int(r["target_va"], 16) - DATA_LO) // 4096 for r in refs)
    density = {}
    for label, selected in (
            ("low_mid_18", [w for w in coarse if w["band"] < 3]),
            ("high_831", [w for w in coarse if w["band"] == 3])):
        count = sum(per_window[w["index"]] for w in selected)
        density[label] = dict(window_count=len(selected), xref_count=count,
                              mean_xrefs_per_window=count / len(selected))
    marks = [(w["target_va"], r["slot_index"]) for r in tail["records"]
             for w in r.get("data_writes", [])] + [("0xee8f5f", None)]
    nearest = []
    for value, slot in dict.fromkeys(marks):
        mark = int(value, 16)
        index = bisect.bisect_left(targets, mark)
        candidates = targets[max(0, index - 1):index + 1]
        match = min(candidates, key=lambda x: abs(x - mark)) if candidates else None
        nearest.append(dict(mark_va=value, initializer_slot=slot,
                            nearest_target_va=hex(match) if match is not None else None,
                            distance=abs(match - mark) if match is not None else None))
    fde_functions = [f for f in functions if f["boundary_source"] == "eh_frame_FDE"]
    established = sum(f["pic_setup_count"] > 0 for f in fde_functions)
    result = dict(sha256=EXPECTED, self_tests=tests, xrefs=refs,
                  unique_target_vas=[hex(x) for x in targets], target_gap_quantiles=quantiles(
                      [size for size, _, _ in pair_gaps]),
                  top25_gaps=largest, boundary_gaps=boundary_gaps, coarse_window_density=density,
                  nearest_to_initializer_writes_and_mpk=nearest,
                  functions=functions, anomalous_pic_bases=anomalies,
                  recognized_thunks=[dict(va=hex(va), register=reg)
                                     for va, reg in sorted(thunk_cache.items()) if reg],
                  fde_inventory=fde_info,
                  coverage_metrics=dict(
                      text_bytes=text["size"], fde_function_count=len(fde_functions),
                      fde_functions_with_pic=established,
                      fde_functions_with_pic_ratio=established / len(fde_functions),
                      fde_union_bytes=sum(hi - lo for lo, hi in ranges_union),
                      linear_fallback_bytes=sum(hi - lo for lo, hi in gaps),
                      decoded_bytes_by_source=dict(consumed), stop_counts=dict(stops),
                      duplicate_scope_xrefs_merged=duplicates),
                  limitations=[
                      "FDEs provide ranges; scanning is linear within each range and block-local, not a whole-program reachability proof.",
                      "Only exact GOT basis 0xea78f0 derived from recognized PC setup qualifies.",
                      "Register state resets at control-flow leaders; no cross-block or stack reload inference.",
                      "Indexed references describe array bases, not the actual runtime element address.",
                      "Pointer-table indirection beyond a directly relocated GOT cell is not resolved.",
                      "Four-instruction object propagation describes fields, not new object boundaries.",
                      "Fallback chunks may terminate early at undecodable bytes; decoded coverage is explicit.",
                      "A gap between observed targets is not proof of unreferenced or unused bytes."])
    publish("text_to_data_xrefs.json", result, __file__,
            [DEEP / "data_segment_profile.json", DEEP / "init_array_tail_classification.json"],
            snapshots)
    print(json.dumps(dict(xrefs=len(refs), unique_targets=len(targets),
                          coverage=result["coverage_metrics"], density=density)))


if __name__ == "__main__":
    main()
