"""Bitvector/affine analysis of strict BSS initializer writes; no string recovery."""
import argparse
from collections import Counter
from functools import lru_cache
import json
import sys

sys.dont_write_bytecode = True
from elf_structural_common import *
from resolve_elf_pic_bss import (Arithmetic, Value, get_code, unicorn_check, MASK,
                                 STACK_LO, STACK_TOP)
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

try:
    import z3
except ImportError:
    z3 = None

BIASES = [0, 0x1000, 0x3000, 0x137000, 0x12345000, 0x5A7C9000, 0x7FFFD000, 0xDEADB000]


class Algebra:
    """Interned DAG of Const, Affine(a*B+b), and fixed-width Expr nodes."""
    def __init__(self):
        self.nodes, self.intern = [], {}

    def add_node(self, key, row):
        if key not in self.intern:
            self.intern[key] = len(self.nodes)
            self.nodes.append(row)
        return self.intern[key]

    def affine(self, a, b, width=32):
        mask = (1 << width) - 1
        a, b = a & mask, b & mask
        return self.add_node(("affine", width, a, b),
                             dict(kind="Affine" if a else "Const", width=width, a=a, b=b))

    def const(self, value, width=32):
        return self.affine(0, value, width)

    def variable(self):
        return self.affine(1, 0)

    def op(self, name, *args, width=32):
        rows = [self.nodes[x] for x in args]
        mask = (1 << width) - 1
        if all(r["kind"] == "Const" for r in rows):
            return self.const(self.compute(name, [r["b"] for r in rows], width), width)
        affine = all(r["kind"] != "Expr" and r["width"] == width for r in rows)
        if affine and name in ("add", "sub"):
            sign = 1 if name == "add" else -1
            return self.affine(rows[0]["a"] + sign * rows[1]["a"],
                               rows[0]["b"] + sign * rows[1]["b"], width)
        if affine and name == "mul" and any(r["kind"] == "Const" for r in rows):
            c, x = (rows[0], rows[1]) if rows[0]["kind"] == "Const" else (rows[1], rows[0])
            return self.affine(x["a"] * c["b"], x["b"] * c["b"], width)
        if name == "shl" and rows[1]["kind"] == "Const" and rows[0]["kind"] != "Expr":
            return self.affine(rows[0]["a"] << rows[1]["b"], rows[0]["b"] << rows[1]["b"], width)
        if name in ("xor", "sub") and args[0] == args[1]:
            return self.const(0, width)
        if name in ("or", "and") and args[0] == args[1]:
            return args[0]
        if name == "and" and rows[1]["kind"] == "Const":
            if rows[1]["b"] == 0:
                return self.const(0, width)
            if rows[1]["b"] == mask and rows[0]["width"] == width:
                return args[0]
        if name in ("add", "or", "xor", "shr", "shl") and rows[1]["kind"] == "Const" and rows[1]["b"] == 0:
            return args[0]
        return self.add_node((name, width, args), dict(kind="Expr", op=name, width=width, args=list(args)))

    @staticmethod
    def compute(op, values, width):
        a = values[0]
        b = values[1] if len(values) > 1 else None
        mask = (1 << width) - 1
        if op == "add": value = a + b
        elif op == "sub": value = a - b
        elif op == "mul": value = a * b
        elif op == "xor": value = a ^ b
        elif op == "and": value = a & b
        elif op == "or": value = a | b
        elif op == "shr": value = a >> b
        elif op == "shl": value = a << b
        elif op == "sar": value = (a - (1 << width) if a & (1 << (width - 1)) else a) >> b
        elif op == "not": value = ~a
        elif op == "neg": value = -a
        elif op == "trunc": value = a
        elif op == "zext": value = a
        elif op == "sext":
            source_width = b
            value = a - (1 << source_width) if a & (1 << (source_width - 1)) else a
        else: raise ValueError("unsupported algebra operation " + op)
        return value & mask

    @lru_cache(maxsize=500000)
    def evaluate(self, node, bias):
        row = self.nodes[node]
        if row["kind"] != "Expr":
            return (row["a"] * bias + row["b"]) & ((1 << row["width"]) - 1)
        return self.compute(row["op"], [self.evaluate(a, bias) for a in row["args"]], row["width"])

    def constant_address(self, node, stack=False):
        r = self.nodes[node]
        if r["kind"] == "Expr" or r["width"] != 32:
            raise Rejected("non-affine address")
        if (r["a"] == 0 and STACK_LO <= r["b"] <= STACK_TOP + 4) or (
                r["a"] == 1 and not stack):
            return r["b"], r["a"] == 0
        raise Rejected("address is neither model stack nor ELF VA + B")

    @lru_cache(maxsize=100000)
    def to_z3(self, node):
        row = self.nodes[node]
        width = row["width"]
        if row["kind"] != "Expr":
            b = z3.BitVec("B", 32)
            if width > 32:
                b = z3.ZeroExt(width - 32, b)
            elif width < 32:
                b = z3.Extract(width - 1, 0, b)
            return z3.BitVecVal(row["a"], width) * b + z3.BitVecVal(row["b"], width)
        values = [self.to_z3(a) for a in row["args"]]
        a = values[0]
        op = row["op"]
        def resize(value):
            if value.size() < width:
                return z3.ZeroExt(width - value.size(), value)
            if value.size() > width:
                return z3.Extract(width - 1, 0, value)
            return value
        if op in ("trunc", "zext"):
            return resize(a)
        if op == "sext":
            source_width = self.evaluate(row["args"][1], 0)
            return z3.SignExt(width - source_width, z3.Extract(source_width - 1, 0, a))
        a = resize(a)
        b = resize(values[1]) if len(values) > 1 else None
        return {"add": lambda: a + b, "sub": lambda: a - b, "mul": lambda: a * b,
                "xor": lambda: a ^ b, "and": lambda: a & b, "or": lambda: a | b,
                "shr": lambda: z3.LShR(a, b), "sar": lambda: a >> b,
                "shl": lambda: a << b, "not": lambda: ~a, "neg": lambda: -a}[op]()


class Symbolic:
    def __init__(self, elf, algebra):
        self.elf, self.a = elf, algebra
        self.regs = {r: None for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")}
        self.regs["esp"] = algebra.const(STACK_TOP)
        self.memory, self.words, self.writes = {}, {}, []

    def reg(self, name):
        parent, shift, width = Arithmetic.register(name)
        value = self.regs[parent]
        if value is None: return None
        if shift:
            value = self.a.op("shr", value, self.a.const(shift))
        return self.a.op("trunc", value, width=width) if width != 32 else value

    def set_reg(self, name, value):
        parent, shift, width = Arithmetic.register(name)
        if width == 32:
            self.regs[parent] = value
        elif value is None or self.regs[parent] is None:
            self.regs[parent] = None
        else:
            value = self.a.op("zext", value)
            self.regs[parent] = self.a.op(
                "or", self.a.op("and", self.regs[parent],
                                self.a.const(~(((1 << width) - 1) << shift))),
                self.a.op("shl", value, self.a.const(shift)))

    def op(self, name, *args, width=32):
        return None if any(x is None for x in args) else self.a.op(name, *args, width=width)

    def address(self, i, operand):
        m = operand.mem
        if m.segment: raise Rejected("segment memory")
        b = self.reg(i.reg_name(m.base)) if m.base else self.a.const(0)
        x = self.reg(i.reg_name(m.index)) if m.index else self.a.const(0)
        return self.op("add", self.op("add", b, self.op("mul", x, self.a.const(m.scale))),
                       self.a.const(m.disp))

    def read_mem(self, addr, size):
        va, stack = self.a.constant_address(addr)
        key = ("stack" if stack else "image", va)
        if (key, size) in self.words:
            return self.words[(key, size)]
        keys = [(key[0], va + n) for n in range(size)]
        if all(k in self.memory for k in keys):
            value = self.a.const(0)
            for n, k in enumerate(keys):
                byte = self.memory[k]
                value = self.op("or", value, self.op("shl", byte, self.a.const(n * 8)))
            return value
        if stack: raise Rejected("uninitialized stack")
        if va in self.elf.relocations and size == 4:
            r = self.elf.relocations[va]
            if r["type"] != 8 or r["symbol"] != 0:
                raise Rejected("symbolic model needs local RELATIVE relocation")
            return self.a.affine(1, int.from_bytes(self.elf.read(va, 4), "little"))
        if self.elf.section(va, size)["name"] == ".bss":
            raise Rejected("unknown prior BSS contents")
        return self.a.const(int.from_bytes(self.elf.read(va, size), "little"))

    def write_mem(self, addr, size, value, pc):
        va, stack = self.a.constant_address(addr)
        if not stack:
            section = self.elf.section(va, size)
            if section["name"] != ".bss" or value is None:
                raise Rejected("unsupported symbolic store")
            bits = size * 8
            value = self.a.op("trunc", value, width=bits) if bits < 32 else value
            self.writes.append(dict(insn_va=hex(pc), target_va=hex(va), width=size,
                                     expression_id=value))
        kind = "stack" if stack else "image"
        for cached in list(self.words):
            (old_kind, old_va), old_size = cached
            if old_kind == kind and va < old_va + old_size and old_va < va + size:
                del self.words[cached]
        self.words[((kind, va), size)] = value
        for n in range(size):
            self.memory[("stack" if stack else "image", va + n)] = self.op(
                "and", self.op("shr", value, self.a.const(n * 8)), self.a.const(255))

    def read(self, i, o):
        if o.type == X86_OP_REG: return self.reg(i.reg_name(o.reg))
        if o.type == X86_OP_IMM: return self.a.const(o.imm)
        if o.type == X86_OP_MEM: return self.read_mem(self.address(i, o), o.size)
        raise Rejected("operand")

    def write(self, i, o, value):
        if o.type == X86_OP_REG: self.set_reg(i.reg_name(o.reg), value)
        elif o.type == X86_OP_MEM: self.write_mem(self.address(i, o), o.size, value, i.address)
        else: raise Rejected("destination")

    def run(self, code):
        c = self.a.const
        for i in code:
            op, o = i.mnemonic, i.operands
            get = lambda n: self.read(i, o[n])
            put = lambda value: self.write(i, o[0], value)
            if op == "ret":
                assert self.a.evaluate(self.reg("esp"), 0) == STACK_TOP
                break
            if op == "nop": continue
            if op == "call":
                return_pc = self.a.affine(1, i.address + i.size)
                if o[0].imm == i.address + i.size:
                    self.set_reg("esp", self.op("sub", self.reg("esp"), c(4)))
                    self.write_mem(self.reg("esp"), 4, return_pc, i.address)
                else:
                    thunk = next(engine().disasm(self.elf.read(o[0].imm, 8), o[0].imm))
                    self.set_reg(thunk.reg_name(thunk.operands[0].reg), return_pc)
                continue
            if op == "push":
                value = get(0)
                self.set_reg("esp", self.op("sub", self.reg("esp"), c(4)))
                self.write_mem(self.reg("esp"), 4, value, i.address)
            elif op == "pop":
                value = self.read_mem(self.reg("esp"), 4)
                self.set_reg("esp", self.op("add", self.reg("esp"), c(4)))
                put(value)
            elif op in ("mov", "movzx", "movsx"):
                value = get(1)
                if op == "movsx": value = self.op("sext", value, c(o[1].size * 8))
                elif value is not None and self.a.nodes[value]["width"] < 32:
                    value = self.a.op("zext", value)
                put(value)
            elif op == "lea": put(self.address(i, o[1]))
            elif op == "mul":
                product = self.op("mul", self.op("zext", self.reg("eax"), width=64),
                                  self.op("zext", get(0), width=64), width=64)
                self.set_reg("eax", self.op("trunc", product))
                self.set_reg("edx", self.op("trunc", self.op("shr", product, c(32, 64), width=64)))
            elif op == "imul":
                put(self.op("mul", get(1), get(2)) if len(o) == 3 else self.op("mul", get(0), get(1)))
            elif op in ("xor", "sub") and o[0].type == o[1].type == X86_OP_REG and o[0].reg == o[1].reg:
                put(c(0))
            elif op in ("add", "sub", "xor", "and", "or"): put(self.op(op, get(0), get(1)))
            elif op in ("not", "neg"): put(self.op(op, get(0)))
            elif op in ("inc", "dec"): put(self.op("add" if op == "inc" else "sub", get(0), c(1)))
            elif op in ("shr", "shl", "sar", "rol", "ror", "shld", "shrd"):
                width = o[0].size * 8
                n_id = get(2 if op in ("shld", "shrd") else 1)
                if n_id is None or self.a.nodes[n_id]["kind"] != "Const":
                    raise Rejected("variable shift count")
                n = self.a.nodes[n_id]["b"] & 31
                if op in ("rol", "ror"): n %= width
                if not n: continue
                if op in ("shld", "rol"):
                    value = self.op("or", self.op("shl", get(0), c(n)),
                                    self.op("shr", get(1) if op == "shld" else get(0), c(width - n)))
                elif op in ("shrd", "ror"):
                    value = self.op("or", self.op("shr", get(0), c(n)),
                                    self.op("shl", get(1) if op == "shrd" else get(0), c(width - n)))
                else: value = self.op(op, get(0), c(n))
                put(value)
            else: raise Rejected("unsupported symbolic instruction " + op)
        return self


def proof(algebra, node, page_aligned):
    base_value = algebra.evaluate(node, 0)
    candidates = [0x10000000, *BIASES[1:]]
    changed = next((b for b in candidates if algebra.evaluate(node, b) != base_value), None)
    row = algebra.nodes[node]
    if row["kind"] == "Const":
        return dict(status="unsat", method="algebraic_Const", invariant=True)
    if z3 is None:
        if changed is not None:
            return dict(status="witness", method="exact_bitvector_evaluation", invariant=False,
                        counterexample=dict(B1=hex(0), B2=hex(changed),
                                            value1=hex(base_value), value2=hex(algebra.evaluate(node, changed))))
        return dict(status="unknown", invariant=None, method="eight_page_aligned_samples")
    B = z3.BitVec("B", 32)
    expr = algebra.to_z3(node)
    solver = z3.Solver()
    solver.set(timeout=3000)
    solver.add(expr != z3.BitVecVal(base_value, row["width"]))
    if page_aligned: solver.add(B & 0xFFF == 0)
    # A fixed existential witness proves non-invariance without costly search.
    if changed is not None: solver.add(B == changed)
    status = solver.check()
    if changed is not None and status != z3.sat:
        raise ValueError("known differing sample must be SAT; solver/model mismatch or timeout")
    result = dict(status=str(status), method="z3_bitvector", invariant=True if status == z3.unsat
                  else False if status == z3.sat else None,
                  query="f(B) != f(0)", constraint="B & 0xfff == 0" if page_aligned else "all u32")
    if status == z3.sat:
        bias = solver.model().eval(B, model_completion=True).as_long()
        value = solver.model().eval(expr, model_completion=True).as_long()
        assert value == algebra.evaluate(node, bias) != base_value
        result["counterexample"] = dict(B1="0x0", B2=hex(bias), value1=hex(base_value), value2=hex(value))
    elif status == z3.unknown:
        result["reason"] = solver.reason_unknown()
    return result


def classify(algebra, node):
    all_u32, page = proof(algebra, node, False), proof(algebra, node, True)
    if all_u32["invariant"] is True: label = "formally_invariant_all_u32"
    elif page["invariant"] is True: label = "formally_invariant_page_aligned"
    elif page["invariant"] is False or all_u32["invariant"] is False: label = "bias_dependent_proven"
    else: label = "empirically_constant_8_biases" if z3 is None else "solver_unknown"
    return dict(classification=label, all_u32=all_u32, page_aligned=page)


def self_test():
    a = Algebra()
    B, c = a.variable(), a.const
    trap = a.op("shl", a.op("add", B, c(0x1234)), c(4))
    assert a.evaluate(trap, 0) == a.evaluate(trap, 0x10000000)
    assert classify(a, trap)["classification"] == "bias_dependent_proven"
    cancel = a.op("sub", a.op("add", B, c(11)), a.op("add", B, c(37)))
    assert a.nodes[cancel]["kind"] == "Const" and a.evaluate(cancel, 123) == 0xFFFFFFE6
    page = a.op("and", a.op("add", B, c(0x5678)), c(0xFFF))
    verdict = classify(a, page)
    if z3:
        assert verdict["classification"] == "formally_invariant_page_aligned"
    assert all(a.evaluate(page, b) == 0x678 for b in BIASES)
    return dict(passed=True, z3_available=z3 is not None,
                cases=["2^28_shift_blind_spot", "affine_cancellation", "page_aligned_invariance"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--unicorn-checks", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    elf, snapshots = start()
    inventory, overlay = load("initializer_inventory.json"), load("hotgirl_bss_overlay.json")
    admitted, _ = original_cohort(elf, inventory)
    assert len(admitted) == 175 and sum(len(r["writes"]) for r in admitted) == 1274
    old_rows = overlay.get("initializers", overlay.get("initializer_rows", []))
    old_by_slot = {r["slot_index"]: r for r in old_rows}
    a, records, equal_old, baseline_checks = Algebra(), [], [], []
    proof_cache = {}
    for initializer in admitted:
        entry = int(initializer["initializer_va"], 16)
        symbolic = Symbolic(elf, a).run(get_code(elf, entry))
        original = initializer["writes"]
        assert len(symbolic.writes) == len(original)
        stored = old_by_slot[initializer["slot_index"]]["writes"]
        stored_map = {(w.get("instruction_va", w.get("pc")), w["address"], w["size"]): w
                      for w in stored}
        for n, (write, previous) in enumerate(zip(symbolic.writes, original)):
            node = write["expression_id"]
            assert (write["insn_va"], write["target_va"], write["width"]) == (
                previous["instruction_va"], previous["address"], previous["size"])
            values = {hex(b): a.evaluate(node, b) for b in (0, 0x10000000)}
            assert all(values[hex(b)] == int(previous["sampled_values"][hex(b)], 16)
                       for b in (0, 0x10000000)), "symbolic/concrete mismatch"
            old = stored_map[(write["insn_va"], write["target_va"], write["width"])]
            assert int(old["value"], 16) == values["0x0"], "input overlay bias-zero mismatch"
            second_available = "sampled_values" in old and "0x10000000" in old["sampled_values"]
            if second_available:
                assert values["0x10000000"] == int(old["sampled_values"]["0x10000000"], 16)
            baseline_checks.append(second_available)
            if node not in proof_cache: proof_cache[node] = classify(a, node)
            row = dict(slot_index=initializer["slot_index"], initializer_va=hex(entry),
                       write_index=n, **write,
                       expression_kind=a.nodes[node]["kind"], **proof_cache[node],
                       values_old_biases={b: hex(v) for b, v in values.items()},
                       empirical_values_8_biases={hex(b): hex(a.evaluate(node, b)) for b in BIASES})
            row["equal_at_old_bias_pair"] = values["0x0"] == values["0x10000000"]
            records.append(row)
            if row["equal_at_old_bias_pair"]: equal_old.append(row)
    assert len(equal_old) == 6
    counts = dict(Counter(r["classification"] for r in records))
    inputs = [DEEP / "initializer_inventory.json", DEEP / "hotgirl_bss_overlay.json"]
    result = dict(sha256=EXPECTED, self_tests=tests, solver_version=z3.get_version_string() if z3 else None,
                  expression_nodes=a.nodes, writes=records, prior_six_equal_writes=equal_old,
                  classification_counts=counts,
                  validation=dict(write_count=1274, reconstructed_old_pair_byte_match=True,
                                  input_overlay_bias_zero_matches=1274,
                                  input_overlay_second_bias_available=sum(baseline_checks),
                                  old_pair_coverage_qualification=(
                                      "both original stored samples matched" if all(baseline_checks)
                                      else "current input has only bias=0; second bias matched a read-only re-evaluation of the old strict interpreter")),
                  limitations=["Proofs concern straight-line arithmetic, not runtime initializer ordering.",
                               "All-u32 algebra is modular; emulator uses only non-wrapping mapped biases.",
                               "SAT witness proves dependence, not injectivity or dependence at every pair."])
    if args.unicorn_checks:
        checks, selected = [], {}
        for row in equal_old:
            selected.setdefault(row["initializer_va"], row)
        group_initializers = len(selected)
        if len(selected) < 2:
            control = next(r for r in records if r["initializer_va"] not in selected)
            selected[control["initializer_va"]] = control
        for address, row in selected.items():
            witness = row["page_aligned"].get("counterexample")
            biases = (0, int(witness["B2"], 16)) if witness else (0x137000, 0x12345000)
            for bias in biases:
                concrete = Arithmetic(elf, bias).run(get_code(elf, int(address, 16)))
                check = unicorn_check(elf, int(address, 16), bias, concrete)
                sym = Symbolic(elf, a).run(get_code(elf, int(address, 16)))
                assert len(concrete.writes) == len(sym.writes)
                assert all(int(w["value"], 16) == a.evaluate(s["expression_id"], bias)
                           for w, s in zip(concrete.writes, sym.writes))
                check["symbolic_all_writes_match"] = True
                checks.append(check)
        assert len(selected) >= 2
        passed = all(c["write_sequence_matches"] and c["destination_bytes_match"]
                     and c["stopped_before_top_level_ret"] and not c["violations"] for c in checks)
        assert passed
        publish("bss_bias_unicorn_checks.json",
                dict(sha256=EXPECTED, samples=checks, all_passed=passed,
                     representative_initializers=len(selected), native_payload_execution=False,
                     equal_old_pair_initializer_count=group_initializers,
                     exact_two_group_initializers_gate_met=group_initializers >= 2,
                     selected_from="all initializers containing six old equal stores, plus control if only one exists"),
                __file__, inputs, snapshots)
    publish("bss_bias_algebra.json", result, __file__, inputs, snapshots)
    print(json.dumps(dict(write_count=len(records), classifications=counts,
                          prior_six=dict(Counter(r["classification"] for r in equal_old)),
                          input_overlay_second_bias_available=sum(baseline_checks),
                          unicorn_initializers=len(selected) if args.unicorn_checks else None)))


if __name__ == "__main__":
    main()
