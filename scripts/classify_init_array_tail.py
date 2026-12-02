"""Close the initializer slot inventory with static writes and bounded CFG facts."""
import argparse
from collections import Counter, defaultdict
import json
import sys

sys.dont_write_bytecode = True
from elf_structural_common import *
from resolve_elf_pic_bss import (Arithmetic, Value, derive, known, get_code,
                                 STACK_LO, STACK_TOP, MASK)
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG


class WriteJournal(Arithmetic):
    """In-memory model only: admit ELF writable data, never modify the input."""
    def __init__(self, elf, bias=0):
        super().__init__(elf, bias)
        self.journal = []

    def write_mem(self, address, size, value):
        va = (address - self.bias) & MASK
        if STACK_LO <= address and address + size <= STACK_TOP + 4:
            section = "stack"
        else:
            try:
                owner = self.elf.section(va, size)
                section = owner["name"]
                if not owner["flags"] & 1:
                    raise Rejected("write to read-only ELF section")
            except Rejected:
                self.journal.append(dict(insn_va=hex(self.current_pc), target_va=hex(va),
                                         width=size, section="out_of_image",
                                         value=None if value.number is None else hex(value.number),
                                         origins=sorted(value.origins)))
                raise
        number = None if value.number is None else value.number & ((1 << (8 * size)) - 1)
        self.journal.append(dict(insn_va=hex(self.current_pc), target_va=hex(va),
                                 width=size, section=section,
                                 value=None if number is None else hex(number),
                                 origins=sorted(value.origins)))
        for n in range(size):
            self.memory[address + n] = derive(lambda x, n=n: x >> (8 * n) & 255, value)


def self_test():
    class Fixture:
        by_name = {".text": dict(addr=0x1000, size=0x100),
                   ".bss": dict(addr=0x7000, size=0x100)}
        def __init__(self, content):
            self.content = content
        def section(self, va, size=1):
            if 0x6000 <= va and va + size <= 0x6100:
                return dict(name=".data", addr=0x6000, size=0x100, flags=3)
            return dict(name=".text", addr=0x1000, size=0x100, flags=6)
        def read(self, va, size):
            return (self.content + b"\xcc" * 0x100)[va - 0x1000:va - 0x1000 + size]
    # Native code is decoded/interpreted only; synthetic bytes never run via OS.
    f = Fixture(bytes.fromhex("b878563412a300600000c3"))
    model = WriteJournal(f).run(get_code(f, 0x1000))
    assert model.journal[0]["section"] == ".data"
    assert model.journal[0]["value"] == "0x12345678"
    f = Fixture(bytes.fromhex("e8fb0f0000c3"))
    result, _, _ = cfg(f, 0x1000, [], {0x2000: "synthetic_plt"})
    assert result["plt_calls"] == {"synthetic_plt": 1}
    f = Fixture(bytes.fromhex("31c04975fdc3"))
    result, _, _ = cfg(f, 0x1000, [], {})
    assert result["back_edges"] and result["jcc"] == 1
    f = Fixture(bytes.fromhex("ffd0c3"))
    result, _, _ = cfg(f, 0x1000, [], {})
    assert len(result["indirect_calls"]) == 1
    return dict(passed=True, cases=["data_store", "plt_call", "loop_back_edge", "indirect_call"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    elf, snapshots = start()
    inventory, overlay, profile = (load(n) for n in (
        "initializer_inventory.json", "hotgirl_bss_overlay.json", "data_segment_profile.json"))
    ranges, fde_info = fde_ranges(elf)
    plt, plt_evidence = plt_map(elf)
    admitted, remaining = original_cohort(elf, inventory)
    groups = dict(admitted_bss_175=[r["slot_index"] for r in admitted],
                  straight_no_bss_29=[], straight_other_store_9=[], cfg_tail_61=[])
    records, shared = [], defaultdict(set)
    for row in remaining:
        index, va = row["slot_index"], int(row["initializer_va"], 16)
        record = dict(slot_index=index, initializer_va=hex(va), prior_reason=row["reason"])
        if row["reason"] == "outside prior 213-candidate set":
            groups["cfg_tail_61"].append(index)
            facts, _, _ = cfg(elf, va, ranges, plt)
            for callee in facts["internal_calls"]:
                shared[callee].add(index)
            runtime = (facts["plt_calls"].get("__cxa_atexit", 0) > 0
                       and not facts["back_edges"] and not facts["indirect_calls"]
                       and not facts["unresolved_edges"])
            record.update(classification="cpp_runtime_registration_candidate"
                          if runtime else "static_cfg_inventory",
                          cpp_boilerplate_qualification="syntactic direct __cxa_atexit and no observed loop; not full callee semantics",
                          cfg=facts)
        else:
            code = get_code(elf, va)
            models, failures = [], []
            for bias in (0, 0x10000000):
                model = WriteJournal(elf, bias)
                try:
                    model.run(code)
                    failures.append(None)
                except (Rejected, KeyError) as exc:
                    failures.append(str(exc))
                models.append(model)
            journals = {}
            for bias, model, error in zip((0, 0x10000000), models, failures):
                journals[hex(bias)] = dict(writes=model.journal, reads=model.reads,
                                           status="complete" if error is None else "unresolved",
                                           error=error)
            record["journals_by_bias"] = journals
            if row["reason"] == "no explicit BSS write":
                groups["straight_no_bss_29"].append(index)
                operations = [i for i in code if i.mnemonic not in ("ret", "nop")]
                non_stack = [w for w in models[0].journal if w["section"] != "stack"]
                if any(failures) or any(w["value"] is None for w in non_stack):
                    label = "rejected_unknown_store"
                elif not operations:
                    label = "pure_ret_noop"
                elif models[0].reads and all(r["section"] == ".got" for r in models[0].reads):
                    label = "reads_got_only"
                else:
                    label = "computes_without_memory_write"
                record["classification"] = label
            else:
                groups["straight_other_store_9"].append(index)
                record["classification"] = "straight_explicit_non_bss_writes"
                merged = []
                a, b = models[0].journal, models[1].journal
                assert len(a) == len(b), "journal count depends on bias"
                for first, second in zip(a, b):
                    assert (first["insn_va"], first["width"], first["section"]) == (
                        second["insn_va"], second["width"], second["section"])
                    if first["section"] != ".data":
                        continue
                    target = int(first["target_va"], 16)
                    segment = next(s for s in profile["segments"]
                                   if int(s["start_va"], 16) <= target < int(s["end_va"], 16))
                    merged.append(dict(
                        insn_va=first["insn_va"], target_va=first["target_va"],
                        data_offset=hex(target - elf.by_name[".data"]["addr"]),
                        width=first["width"],
                        values_by_bias={"0x0": first["value"], "0x10000000": second["value"]},
                        origins=first["origins"], segment_id=segment["segment_id"],
                        target_geometry_matches=first["target_va"] == second["target_va"]))
                record["data_writes"] = merged
        records.append(record)
    flat = [index for group in groups.values() for index in group]
    assert len(flat) == len(set(flat)) == 274 and set(flat) == set(range(274))
    assert [len(v) for v in groups.values()] == [175, 29, 9, 61]
    counts = Counter(r["classification"] for r in records)
    result = dict(sha256=EXPECTED, self_tests=tests, groups=groups,
                  input_overlay_schema="initializers" if "initializers" in overlay else "initializer_rows",
                  cohort_source="strict BSS-only rule re-evaluated from original 213-candidate inventory",
                  classification_counts=dict(counts), records=records,
                  fde_inventory=fde_info,
                  plt_mapping=plt_evidence,
                  shared_internal_callees=[dict(callee_va=c, slot_indices=sorted(v),
                                                initializer_count=len(v))
                                           for c, v in sorted(shared.items()) if len(v) > 1],
                  validation=dict(slot_partition_274=True, no_duplicates=True,
                                  group_counts=[175, 29, 9, 61]),
                  limitations=["CFG follows direct reachable branches only; calls are counted, not traversed.",
                               "FDE ranges are unwind extents, not proof of source-level function completeness.",
                               "Indirect jumps and missing boundaries remain explicit unknowns.",
                               "Write journals model hypothetical writable memory; no ELF bytes are modified."])
    publish("init_array_tail_classification.json", result, __file__, [
        DEEP / "initializer_inventory.json", DEEP / "hotgirl_bss_overlay.json",
        DEEP / "data_segment_profile.json"], snapshots)
    print(json.dumps(dict(groups={k: len(v) for k, v in groups.items()},
                          classification_counts=dict(counts), fde_count=len(ranges),
                          plt_count=len(plt))))


if __name__ == "__main__":
    main()
