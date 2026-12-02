"""Formal bitvector proofs and guarded Unicorn checks of .data initializer writes."""
import argparse
from collections import Counter
import json
import sys

sys.dont_write_bytecode = True
import z3
from blind_spot_closure_common import begin, write_new, DEEP, ROOT, EXPECTED
from elf_structural_common import load
from classify_init_array_tail import WriteJournal
from resolve_elf_pic_bss import Rejected, get_code, engine, known, STACK_LO, STACK_TOP
from verify_bias_invariance import Algebra, Symbolic

SLOTS = (165, 176, 180, 186, 197, 211, 214, 223, 226)


class DataSymbolic(Symbolic):
    def write_mem(self, addr, size, value, pc):
        va, stack = self.a.constant_address(addr)
        if not stack:
            if self.elf.section(va, size)["name"] != ".data" or value is None:
                raise Rejected("symbolic store outside .data or unknown value")
            value = self.a.op("trunc", value, width=size*8) if size < 4 else value
            self.writes.append(dict(insn_va=hex(pc), target_va=hex(va), width=size,
                                    expression_id=value))
        kind = "stack" if stack else "image"
        for cached in list(self.words):
            (old_kind, old_va), old_size = cached
            if old_kind == kind and va < old_va+old_size and old_va < va+size:
                del self.words[cached]
        self.words[((kind, va), size)] = value
        for n in range(size):
            self.memory[(kind, va+n)] = self.op(
                "and", self.op("shr", value, self.a.const(n*8)), self.a.const(255))


def z3_proof(a, node, page):
    value = a.evaluate(node, 0)
    expr = a.to_z3(node)
    B = z3.BitVec("B", 32)
    solver = z3.Solver()
    solver.set(timeout=10000)
    solver.add(expr != z3.BitVecVal(value, a.nodes[node]["width"]))
    if page:
        solver.add(B & 0xfff == 0)
    status = solver.check()
    if status == z3.unknown:
        raise RuntimeError("Z3 unknown: "+solver.reason_unknown())
    result = dict(status=str(status), invariant=status == z3.unsat,
                  method="z3_bitvector", query="f(B) != f(0)",
                  domain="page_aligned" if page else "all_u32")
    if status == z3.sat:
        bias = solver.model().eval(B, model_completion=True).as_long()
        actual = solver.model().eval(expr, model_completion=True).as_long()
        assert actual == a.evaluate(node, bias) != value
        result["counterexample"] = dict(B1="0x0", B2=hex(bias),
                                         value1=hex(value), value2=hex(actual))
    return result


def self_test():
    a = Algebra()
    B, c = a.variable(), a.const
    trap = a.op("shl", a.op("add", B, c(0x1234)), c(4))
    assert a.evaluate(trap, 0) == a.evaluate(trap, 0x10000000)
    assert all(z3_proof(a, trap, p)["invariant"] is False for p in (False, True))
    pure = a.op("add", a.op("xor", c(0x1234), c(0x9876)), c(53))
    assert all(z3_proof(a, pure, p)["status"] == "unsat" for p in (False, True))
    return dict(passed=True, cases=["shift4_equal_old_pair_is_dependent",
                                    "constant_xor_add_unsat_both_domains"])


def unicorn_data_check(elf, entry, bias, expected):
    import unicorn
    from unicorn import x86_const
    code = get_code(elf, entry)
    expected_rows = [
        dict(insn_va=w["insn_va"], address=w["target_va"], size=w["width"],
             bytes_le=int(w["value"], 16).to_bytes(w["width"], "little").hex())
        for w in expected.journal if w["section"] == ".data"]
    reads = {(int(r["elf_va"], 16)+bias, r["size"]) for r in expected.reads}
    reads.update((int(w["address"], 16)+bias, w["size"]) for w in expected_rows)
    writes = {(int(w["insn_va"], 16)+bias,
                       int(w["address"], 16)+bias, w["size"]) for w in expected_rows}
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    allowed_code, mapped = {}, set()
    def map_range(address, size):
        for page in range(address & ~4095, (address+size+4095) & ~4095, 4096):
            if page not in mapped:
                uc.mem_map(page, 4096)
                mapped.add(page)
    def add_code(instructions):
        for ins in instructions:
            map_range(ins.address+bias, ins.size)
            uc.mem_write(ins.address+bias, bytes(ins.bytes))
            allowed_code[ins.address+bias] = bytes(ins.bytes)
    add_code(code)
    for ins in code:
        if ins.mnemonic == "call" and ins.operands[0].imm != ins.address+ins.size:
            target = ins.operands[0].imm & 0xffffffff
            add_code(list(engine().disasm(elf.read(target, 8), target, count=2)))
    map_range(STACK_LO, STACK_TOP+4-STACK_LO)
    for address, size in reads:
        va = address-bias
        map_range(address, size)
        uc.mem_write(address, elf.read(va, size))
        if size == 4 and va in elf.relocations:
            uc.mem_write(address, known(elf.relocated_word(va, bias)).to_bytes(4, "little"))
    for _, address, size in writes:
        map_range(address, size)
    for n, reg in enumerate(("EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP")):
        uc.reg_write(getattr(x86_const, "UC_X86_REG_"+reg),
                     (0x17395b7d*(n+1)) & 0xffffffff)
    uc.reg_write(x86_const.UC_X86_REG_ESP, STACK_TOP)
    observed, violations = [], []
    ret = code[-1].address+bias
    def stack_access(address, size):
        return STACK_LO <= address and address+size <= STACK_TOP+4
    def fail(reason):
        violations.append(reason)
        uc.emu_stop()
    def code_hook(_, address, size, __):
        if address not in allowed_code or size != len(allowed_code[address]):
            fail("instruction_outside_validated_snippet")
        elif bytes(uc.mem_read(address, size)) != allowed_code[address]:
            fail("instruction_bytes_changed")
        elif address == ret:
            uc.emu_stop()
    def read_hook(_, access, address, size, value, __):
        if not stack_access(address, size) and (address, size) not in reads:
            fail("read_outside_declared_operands")
    def write_hook(_, access, address, size, value, __):
        if stack_access(address, size):
            return
        pc = uc.reg_read(x86_const.UC_X86_REG_EIP)
        if (pc, address, size) not in writes:
            fail("write_outside_declared_store")
            return
        observed.append(dict(insn_va=hex(pc-bias), address=hex(address-bias), size=size,
                             bytes_le=(value & ((1 << size*8)-1)).to_bytes(size, "little").hex()))
    def invalid_hook(_, access, address, size, value, __):
        fail("unmapped_or_protected_memory_access")
        return False
    uc.hook_add(unicorn.UC_HOOK_CODE, code_hook)
    uc.hook_add(unicorn.UC_HOOK_MEM_READ, read_hook)
    uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, write_hook)
    uc.hook_add(unicorn.UC_HOOK_MEM_INVALID, invalid_hook)
    uc.emu_start(entry+bias, ret+code[-1].size, timeout=1000000, count=2048)
    final = {w["address"]: w for w in expected_rows}
    destination_ok = all(bytes(uc.mem_read(int(w["address"], 16)+bias, w["size"])).hex()
                         == w["bytes_le"] for w in final.values())
    return dict(backend="direct Python Unicorn", unicorn_version=unicorn.__version__,
                entry_va=hex(entry), load_bias=hex(bias), observed_writes=observed,
                expected_writes=expected_rows, write_sequence_matches=observed == expected_rows,
                destination_bytes_match=destination_ok, violations=violations,
                stopped_before_top_level_ret=uc.reg_read(x86_const.UC_X86_REG_EIP) == ret,
                guards=dict(code_byte_identity=True, exact_operand_reads=True,
                            exact_store_sites=True, invalid_memory=True,
                            instruction_budget=2048, timeout_microseconds=1000000),
                allowed_read_count=len(reads), mapped_pages=len(mapped))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--unicorn-checks", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    names = ["data_writes_bias_algebra.json"]
    if args.unicorn_checks:
        names.append("data_writes_unicorn_checks.json")
    elf, baseline = begin(names)
    records = {r["slot_index"]: r for r in load("init_array_tail_classification.json")["records"]
               if r["slot_index"] in SLOTS}
    a, rows, symbolic_by_slot = Algebra(), [], {}
    for slot in SLOTS:
        entry = int(records[slot]["initializer_va"], 16)
        code = get_code(elf, entry)
        # Narrow shifts need width-specific semantics; refuse them in this cohort.
        assert not any(i.mnemonic in ("sar", "shr", "shl", "rol", "ror", "shld", "shrd")
                       and i.operands[0].size != 4 for i in code)
        sym = DataSymbolic(elf, a).run(code)
        symbolic_by_slot[slot] = sym.writes
        prior = records[slot]["data_writes"]
        assert len(sym.writes) == len(prior)
        for n, (w, old) in enumerate(zip(sym.writes, prior)):
            assert (w["insn_va"], w["target_va"], w["width"]) == (
                old["insn_va"], old["target_va"], old["width"])
            node = w["expression_id"]
            values = {hex(b): a.evaluate(node, b) for b in (0, 0x10000000)}
            assert all(values[k] == int(old["values_by_bias"][k], 16) for k in values)
            all_u32, page = z3_proof(a, node, False), z3_proof(a, node, True)
            label = ("formally_invariant_all_u32" if all_u32["invariant"] else
                     "formally_invariant_page_aligned" if page["invariant"] else
                     "bias_dependent_proven")
            rows.append(dict(slot_index=slot, initializer_va=hex(entry), write_index=n,
                             **w, classification=label, all_u32=all_u32, page_aligned=page,
                             old_bias_values={k: hex(v) for k, v in values.items()}))
    assert len(rows) == 216 and all(r["width"] == 1 for r in rows)
    selected = list(dict.fromkeys(r["slot_index"] for r in rows
                    if r["classification"] == "bias_dependent_proven"))[:2]
    selected = (selected + [s for s in (211, 214) if s not in selected])[:2]
    checks = []
    if args.unicorn_checks:
        for slot in selected:
            entry = int(records[slot]["initializer_va"], 16)
            biases = [0x1000, 0x5a7c9000]
            dependent = next((r for r in rows if r["slot_index"] == slot
                              and r["page_aligned"].get("counterexample")), None)
            if dependent:
                biases.extend(int(dependent["page_aligned"]["counterexample"][k], 16)
                              for k in ("B1", "B2"))
            for bias in dict.fromkeys(biases):
                model = WriteJournal(elf, bias).run(get_code(elf, entry))
                concrete = [w for w in model.journal if w["section"] == ".data"]
                assert len(concrete) == len(symbolic_by_slot[slot])
                assert all(int(w["value"], 16) == a.evaluate(s["expression_id"], bias)
                           for w, s in zip(concrete, symbolic_by_slot[slot]))
                check = unicorn_data_check(elf, entry, bias, model)
                check.update(slot_index=slot, symbolic_all_writes_match=True)
                checks.append(check)
        assert all(c["write_sequence_matches"] and c["destination_bytes_match"]
                   and c["stopped_before_top_level_ret"] and not c["violations"] for c in checks)
    inputs = [DEEP/"init_array_tail_classification.json",
              ROOT/"scripts/verify_bias_invariance.py", ROOT/"scripts/classify_init_array_tail.py"]
    result = dict(sha256=EXPECTED, self_tests=tests, solver_version=z3.get_version_string(),
                  expression_nodes=a.nodes, writes=rows,
                  classification_counts=dict(Counter(r["classification"] for r in rows)),
                  validation=dict(write_count=216, old_bias_values_match=216,
                                  solver_queries=432, native_payload_execution=False),
                  limitations=["Independent initializer entry; prior runtime writes are not modeled.",
                               "All-u32 proofs use modular value arithmetic with ELF-relative addresses.",
                               "Only validated straight-line snippets are admitted."])
    if args.unicorn_checks:
        write_new("data_writes_unicorn_checks.json",
                  dict(sha256=EXPECTED, self_tests=tests, samples=checks, all_passed=True,
                       representative_initializers=len(selected), selected_slots=selected,
                       native_payload_execution=False, biases=["0x1000", "0x5a7c9000"]),
                  __file__, inputs, baseline)
    write_new("data_writes_bias_algebra.json", result, __file__, inputs, baseline)
    print(json.dumps(dict(write_count=len(rows), classifications=result["classification_counts"],
                          unicorn_samples=len(checks))))


if __name__ == "__main__":
    main()
