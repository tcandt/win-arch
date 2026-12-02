"""Read-only, fail-closed ELF32/i386 PIC initializer arithmetic analysis.

The input is never loaded by the OS. Only inventoried straight-line candidates
are interpreted. Unknown registers, bindings and earlier BSS writes stay unknown.
Optional Unicorn checks admit only these same validated arithmetic snippets.
"""

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/Mobot-layer4-analysis"
EXPECTED = "f779fbb6694171ecfb805e3094352cffcc347127eaa6440ffbef79ce65239c35"
MASK = 0xFFFFFFFF
STACK_LO, STACK_TOP = 0x70000000, 0x70010000
ALLOWED = {
    "push", "pop", "mov", "movzx", "movsx", "lea", "xor", "or", "and",
    "not", "neg", "add", "sub", "inc", "dec", "imul", "mul", "shr",
    "shl", "sar", "shld", "shrd", "rol", "ror", "nop", "ret", "call",
}


class Rejected(ValueError):
    pass


@dataclass(frozen=True)
class Value:
    number: object
    origins: frozenset = frozenset()


UNKNOWN = Value(None, frozenset({"unknown_entry_state"}))


def known(value):
    if value.number is None:
        raise Rejected("unknown value used as address or published BSS value")
    return value.number


def derive(operation, *values):
    origins = frozenset().union(*(v.origins for v in values))
    if any(v.number is None for v in values):
        return Value(None, origins)
    return Value(operation(*(v.number for v in values)), origins)


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


class ELF:
    def __init__(self, raw):
        self.raw = raw
        if raw[:7] != b"\x7fELF\x01\x01\x01":
            raise Rejected("requires ELF32 little-endian version 1")
        header = struct.unpack_from("<HHIIIIIHHHHHH", raw, 16)
        etype, machine, version, _, _, shoff, _, _, _, _, shsize, count, names = header
        if (etype, machine, version, shsize) != (3, 3, 1, 40):
            raise Rejected("requires i386 ET_DYN with ordinary ELF32 sections")
        if not 0 < names < count or shoff + count * 40 > len(raw):
            raise Rejected("invalid or extended section table")
        headers = [struct.unpack_from("<10I", raw, shoff + n * 40) for n in range(count)]
        nh = headers[names]
        names_raw = raw[nh[4]:nh[4] + nh[5]]
        self.sections = []
        for n, h in enumerate(headers):
            name, typ, flags, va, off, size, link, info, align, entsize = h
            if typ != 8 and off + size > len(raw):
                raise Rejected("section exceeds file")
            end = names_raw.find(b"\0", name)
            if end < 0:
                raise Rejected("unterminated section name")
            self.sections.append(dict(index=n, name=names_raw[name:end].decode("ascii"),
                                      type=typ, flags=flags, addr=va, offset=off, size=size,
                                      link=link, info=info, align=align, entsize=entsize))
        self.by_name = {s["name"]: s for s in self.sections}
        self.relocations = {}
        for s in self.sections:
            if s["type"] == 4:
                raise Rejected("RELA is outside this i386 REL model")
            if s["type"] != 9:
                continue
            if s["entsize"] != 8 or s["size"] % 8:
                raise Rejected("invalid REL entries")
            for address, info in struct.iter_unpack("<II", self.blob(s)):
                if address in self.relocations:
                    raise Rejected("overlapping relocations")
                self.relocations[address] = dict(type=info & 255, symbol=info >> 8,
                                                table=s["name"], symtab=s["link"])

    def blob(self, s):
        return self.raw[s["offset"]:s["offset"] + s["size"]]

    def section(self, va, size=1):
        found = [s for s in self.sections if s["flags"] & 2
                 and s["addr"] <= va and va + size <= s["addr"] + s["size"]]
        if len(found) != 1:
            raise Rejected("unmapped or ambiguous ELF VA " + hex(va))
        return found[0]

    def read(self, va, size):
        s = self.section(va, size)
        if s["type"] == 8:
            raise Rejected("BSS read without known preceding write")
        off = s["offset"] + va - s["addr"]
        return self.raw[off:off + size]

    def symbol_value(self, relocation, bias):
        s = self.sections[relocation["symtab"]]
        if s["type"] not in (2, 11) or s["entsize"] != 16:
            raise Rejected("unsupported symbol table")
        index = relocation["symbol"]
        if (index + 1) * 16 > s["size"]:
            raise Rejected("symbol index exceeds table")
        _, value, _, info, other, section_index = struct.unpack_from(
            "<IIIBBH", self.raw, s["offset"] + index * 16)
        if section_index == 0:
            raise Rejected("external symbol binding unavailable")
        if info >> 4 != 0 and other & 3 not in (2, 3):
            raise Rejected("preemptible symbol binding unavailable")
        if section_index == 0xFFF1:
            return Value(value)
        if section_index >= len(self.sections):
            raise Rejected("unsupported special symbol section")
        return Value((value + bias) & MASK, frozenset({"load_bias"}))

    def relocated_word(self, va, bias):
        r = self.relocations[va]
        addend = int.from_bytes(self.read(va, 4), "little")
        if r["type"] == 8 and r["symbol"] == 0:
            return Value((addend + bias) & MASK, frozenset({"load_bias"}))
        if r["type"] in (1, 6):
            symbol = self.symbol_value(r, bias)
            return derive(lambda s: (s + addend) & MASK, symbol) if r["type"] == 1 else symbol
        raise Rejected("unsupported relocation type " + str(r["type"]))


def engine():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return md


def get_code(elf, va):
    s = elf.section(va)
    if s["name"] != ".text":
        raise Rejected("entry outside .text")
    raw = elf.read(va, min(4096, s["addr"] + s["size"] - va))
    instructions = []
    for i in engine().disasm(raw, va):
        if i.mnemonic not in ALLOWED or i.prefix[0] in (0xF0, 0xF2, 0xF3):
            raise Rejected("branch, atomic/repeat prefix or unsupported instruction at " + hex(i.address))
        if any(o.type == X86_OP_MEM and o.mem.segment for o in i.operands):
            raise Rejected("segment memory outside model")
        if i.mnemonic == "call":
            if len(i.operands) != 1 or i.operands[0].type != X86_OP_IMM:
                raise Rejected("indirect call")
            target = i.operands[0].imm & MASK
            if target == i.address + i.size:
                following = next(engine().disasm(elf.read(target, 1), target, count=1), None)
                if following is None or following.mnemonic != "pop":
                    raise Rejected("call-next without pop")
            else:
                thunk = list(engine().disasm(elf.read(target, 8), target, count=2))
                if len(thunk) != 2 or thunk[0].mnemonic != "mov" or thunk[1].mnemonic != "ret":
                    raise Rejected("call outside exact get_pc_thunk")
                a, b = thunk[0].operands
                if (a.type != X86_OP_REG or a.size != 4 or b.type != X86_OP_MEM
                        or thunk[0].reg_name(b.mem.base) != "esp" or b.mem.index or b.mem.disp
                        or b.mem.segment or thunk[1].operands):
                    raise Rejected("call outside exact get_pc_thunk")
        instructions.append(i)
        if i.mnemonic == "ret":
            if i.operands:
                raise Rejected("ret with stack adjustment")
            return instructions
        if len(instructions) >= 256:
            break
    raise Rejected("no RET within inventory budget")


class Arithmetic:
    def __init__(self, elf, bias=0):
        self.elf, self.bias = elf, bias
        self.regs = {r: UNKNOWN for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")}
        self.regs["esp"] = Value(STACK_TOP, frozenset({"model_stack"}))
        self.memory, self.writes, self.reads, self.pic = {}, [], [], []
        self.current_pc = 0

    @staticmethod
    def register(name):
        if name in ("eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp"):
            return name, 0, 32
        if name in ("ax", "bx", "cx", "dx", "si", "di", "sp", "bp"):
            return "e" + name, 0, 16
        if name in ("al", "ah", "bl", "bh", "cl", "ch", "dl", "dh"):
            return "e" + name[0] + "x", 8 if name[1] == "h" else 0, 8
        raise Rejected("unsupported register " + name)

    def reg(self, name):
        parent, shift, width = self.register(name)
        return derive(lambda n: (n >> shift) & ((1 << width) - 1), self.regs[parent])

    def set_reg(self, name, value):
        parent, shift, width = self.register(name)
        mask = ((1 << width) - 1) << shift
        if width == 32:
            self.regs[parent] = derive(lambda n: n & MASK, value)
        else:
            self.regs[parent] = derive(
                lambda old, new: (old & ~mask | (new << shift & mask)) & MASK,
                self.regs[parent], value)

    def address(self, i, o):
        m = o.mem
        if m.segment:
            raise Rejected("segment memory")
        base = self.reg(i.reg_name(m.base)) if m.base else Value(0)
        index = self.reg(i.reg_name(m.index)) if m.index else Value(0)
        return derive(lambda a, b: (a + b * m.scale + m.disp) & MASK, base, index)

    def read_mem(self, address, size):
        if not 1 <= size <= 8:
            raise Rejected("memory width outside model")
        if all(address + n in self.memory for n in range(size)):
            return derive(lambda *xs: sum(x << (8 * n) for n, x in enumerate(xs)),
                          *(self.memory[address + n] for n in range(size)))
        if STACK_LO <= address <= STACK_TOP:
            raise Rejected("uninitialized private stack read")
        va = (address - self.bias) & MASK
        section = self.elf.section(va, size)
        self.reads.append(dict(instruction_va=hex(self.current_pc), elf_va=hex(va),
                               size=size, section=section["name"]))
        if section["name"] == ".bss":
            raise Rejected("BSS read may depend on an earlier unresolved initializer")
        overlaps = [p for p in range(va - 3, va + size) if p in self.elf.relocations]
        if overlaps:
            if overlaps != [va] or size != 4:
                raise Rejected("partial or overlapping relocation read")
            return self.elf.relocated_word(va, self.bias)
        return Value(int.from_bytes(self.elf.read(va, size), "little"))

    def write_mem(self, address, size, value):
        va = (address - self.bias) & MASK
        bss = self.elf.by_name[".bss"]
        stack = STACK_LO <= address and address + size <= STACK_TOP + 4
        if not stack and not bss["addr"] <= va <= bss["addr"] + bss["size"] - size:
            raise Rejected("write outside BSS/private stack at ELF VA " + hex(va))
        if not stack:
            number = known(value) & ((1 << (size * 8)) - 1)
            if "model_stack" in value.origins or "unknown_entry_state" in value.origins:
                raise Rejected("BSS value depends on unspecified entry state")
            self.writes.append(dict(instruction_va=hex(self.current_pc), address=hex(va),
                                    size=size, value=hex(number),
                                    bytes_le=number.to_bytes(size, "little").hex(),
                                    origins=sorted(value.origins)))
        for n in range(size):
            self.memory[address + n] = derive(lambda x, n=n: (x >> (n * 8)) & 255, value)

    def read(self, i, o):
        if o.type == X86_OP_IMM:
            return Value(o.imm & ((1 << (o.size * 8)) - 1))
        if o.type == X86_OP_REG:
            return self.reg(i.reg_name(o.reg))
        if o.type == X86_OP_MEM:
            return self.read_mem(known(self.address(i, o)), o.size)
        raise Rejected("unsupported operand")

    def write(self, i, o, value):
        if o.type == X86_OP_REG:
            self.set_reg(i.reg_name(o.reg), value)
        elif o.type == X86_OP_MEM:
            self.write_mem(known(self.address(i, o)), o.size, value)
        else:
            raise Rejected("unsupported destination")

    def run(self, code):
        for i in code:
            self.current_pc = i.address
            op, operands = i.mnemonic, i.operands
            get = lambda n: self.read(i, operands[n])
            put = lambda v: self.write(i, operands[0], v)
            if op == "ret":
                if known(self.reg("esp")) != STACK_TOP:
                    raise Rejected("unbalanced stack at RET")
                break
            if op == "nop":
                continue
            if op == "call":
                target = operands[0].imm & MASK
                return_value = Value((i.address + i.size + self.bias) & MASK,
                                     frozenset({"load_bias"}))
                if target == i.address + i.size:
                    self.set_reg("esp", derive(lambda x: x - 4, self.reg("esp")))
                    self.write_mem(known(self.reg("esp")), 4, return_value)
                    self.pic.append(dict(call_va=hex(i.address), kind="call_next_pop",
                                         pc_elf_va=hex(i.address + i.size)))
                else:
                    thunk = next(engine().disasm(self.elf.read(target, 8), target))
                    self.set_reg(thunk.reg_name(thunk.operands[0].reg), return_value)
                    self.pic.append(dict(call_va=hex(i.address), kind="get_pc_thunk",
                                         target_va=hex(target), pc_elf_va=hex(i.address + i.size)))
                continue
            if op == "push":
                if operands[0].size != 4:
                    raise Rejected("non-dword push")
                value = get(0)
                self.set_reg("esp", derive(lambda x: x - 4, self.reg("esp")))
                self.write_mem(known(self.reg("esp")), 4, value)
                continue
            if op == "pop":
                if operands[0].size != 4 or (operands[0].type == X86_OP_REG
                                            and i.reg_name(operands[0].reg) == "esp"):
                    raise Rejected("unsupported pop")
                value = self.read_mem(known(self.reg("esp")), 4)
                self.set_reg("esp", derive(lambda x: x + 4, self.reg("esp")))
                put(value)
                continue
            if op in ("mov", "movzx", "movsx"):
                value = get(1)
                bits = operands[1].size * 8
                if op == "movsx":
                    value = derive(lambda x: x - (1 << bits) if x & (1 << (bits - 1)) else x, value)
                put(value)
            elif op == "lea":
                put(self.address(i, operands[1]))
            elif op == "mul":
                if operands[0].size != 4:
                    raise Rejected("non-dword mul")
                product = derive(lambda a, b: a * b, self.reg("eax"), get(0))
                self.set_reg("eax", product)
                self.set_reg("edx", derive(lambda x: x >> 32, product))
            elif op == "imul":
                if len(operands) == 3:
                    put(derive(lambda a, b: a * b, get(1), get(2)))
                elif len(operands) == 2:
                    put(derive(lambda a, b: a * b, get(0), get(1)))
                else:
                    raise Rejected("one-operand imul")
            elif op in ("not", "neg", "inc", "dec"):
                operation = {"not": lambda a: ~a, "neg": lambda a: -a,
                             "inc": lambda a: a + 1, "dec": lambda a: a - 1}[op]
                put(derive(operation, get(0)))
            elif op in ("xor", "or", "and", "add", "sub"):
                same_register = (len(operands) == 2 and operands[0].type == X86_OP_REG
                                 and operands[1].type == X86_OP_REG
                                 and operands[0].reg == operands[1].reg)
                if op in ("xor", "sub") and same_register:
                    put(Value(0))
                elif op == "and" and operands[1].type == X86_OP_IMM and operands[1].imm == 0:
                    put(Value(0))
                else:
                    operation = {"xor": lambda a, b: a ^ b, "or": lambda a, b: a | b,
                                 "and": lambda a, b: a & b, "add": lambda a, b: a + b,
                                 "sub": lambda a, b: a - b}[op]
                    put(derive(operation, get(0), get(1)))
                if op == "add" and operands[0].type == X86_OP_REG:
                    value = get(0)
                    if value.number is not None and "load_bias" in value.origins:
                        basis = (value.number - self.bias) & MASK
                        for name in (".got", ".got.plt"):
                            section = self.elf.by_name.get(name)
                            if section and basis == section["addr"]:
                                self.pic.append(dict(add_va=hex(i.address),
                                                     register=i.reg_name(operands[0].reg),
                                                     got_basis_elf_va=hex(basis), section=name))
            elif op in ("shr", "shl", "sar", "rol", "ror", "shld", "shrd"):
                width = operands[0].size * 8
                n = known(get(2 if op in ("shld", "shrd") else 1)) & 31
                if op in ("rol", "ror"):
                    n %= width
                if n == 0:
                    continue
                if n > width:
                    raise Rejected("undefined double-width shift")
                if op == "shld":
                    value = derive(lambda a, b: (a << n) | (b >> (width - n)), get(0), get(1))
                elif op == "shrd":
                    value = derive(lambda a, b: (a >> n) | (b << (width - n)), get(0), get(1))
                elif op == "sar":
                    value = derive(lambda a: (a - (1 << width) if a & (1 << (width - 1)) else a) >> n, get(0))
                else:
                    operation = {"shr": lambda a: a >> n, "shl": lambda a: a << n,
                                 "rol": lambda a: (a << n) | (a >> (width - n)),
                                 "ror": lambda a: (a >> n) | (a << (width - n))}[op]
                    value = derive(operation, get(0))
                put(value)
            else:
                raise Rejected("unsupported instruction " + op)
        return self


def synthetic_tests():
    class Fixture:
        by_name = {".bss": dict(addr=0x6000, size=0x100)}
    def run(hex_code):
        return Arithmetic(Fixture()).run(list(engine().disasm(bytes.fromhex(hex_code), 0x1000)))
    assert known(run("e80000000058c3").reg("eax")) == 0x1005
    assert known(run("31c0b012c3").reg("eax")) == 0x12
    assert run("50 31c0 58 c3").reg("eax").number is None
    assert known(run("b8ffffffff b902000000 f7e1 c3").reg("edx")) == 1
    assert known(run("b801000000 b902000000 0fa4c81f c3").reg("eax")) == 0x80000001
    try:
        run("a300600000c3")
    except Rejected:
        pass
    else:
        raise AssertionError("unknown EAX was published")
    class ThunkFixture(Fixture):
        by_name = {**Fixture.by_name, ".text": dict(addr=0x1000, size=0x100)}
        def section(self, va, size=1):
            return dict(name=".text", addr=0x1000, size=0x100)
        def read(self, va, size):
            content = bytearray(b"\x90" * 0x100)
            content[:11] = bytes.fromhex("e81b0000000500020000c3")
            content[0x20:0x24] = bytes.fromhex("8b0424c3")
            return bytes(content[va - 0x1000:va - 0x1000 + size])
    fixture = ThunkFixture()
    code = get_code(fixture, 0x1000)
    assert known(Arithmetic(fixture, 0x10000000).run(code).reg("eax")) == 0x10001205
    return dict(passed=7, cases=["call-next/pop", "partial-register-after-zero",
                                "unknown-preserved-on-stack", "unsigned-mul-high",
                                "shld", "unknown-bss-write-rejected", "get_pc_thunk"])


def unicorn_check(elf, entry, bias, expected):
    """Map only validated code/thunks, exact read bytes, private stack and BSS."""
    import unicorn
    from unicorn import x86_const
    code = get_code(elf, entry)
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    pages = set()
    allowed_code = {}
    allowed_reads = []
    bss = elf.by_name[".bss"]
    bss_lo, bss_hi = bss["addr"] + bias, bss["addr"] + bias + bss["size"]

    def map_range(start, size):
        for page in range(start & ~4095, (start + size + 4095) & ~4095, 4096):
            if page not in pages:
                uc.mem_map(page, 4096)
                pages.add(page)

    def add_instructions(instructions):
        for i in instructions:
            address = i.address + bias
            map_range(address, i.size)
            uc.mem_write(address, bytes(i.bytes))
            allowed_code[address] = bytes(i.bytes)

    add_instructions(code)
    for i in code:
        if i.mnemonic == "call" and i.operands[0].imm != i.address + i.size:
            target = i.operands[0].imm & MASK
            add_instructions(list(engine().disasm(elf.read(target, 8), target, count=2)))
    map_range(STACK_LO, STACK_TOP + 4 - STACK_LO)
    map_range(bss_lo, bss["size"])
    initial_registers = {}
    for n, name in enumerate(("EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP")):
        value = (0x17395B7D * (n + 1)) & MASK
        uc.reg_write(getattr(x86_const, "UC_X86_REG_" + name), value)
        initial_registers[name.lower()] = hex(value)
    uc.reg_write(x86_const.UC_X86_REG_ESP, STACK_TOP)
    for read in expected.reads:
        va, size = int(read["elf_va"], 16), read["size"]
        address = va + bias
        if va in elf.relocations:
            content = known(elf.relocated_word(va, bias)).to_bytes(4, "little")
        else:
            content = elf.read(va, size)
        map_range(address, size)
        uc.mem_write(address, content)
        allowed_reads.append((address, address + size))
    actual, executed, violations = [], [], []
    ret_address = code[-1].address + bias

    def stop(reason):
        violations.append(reason)
        uc.emu_stop()

    def on_code(_, address, size, __):
        if address not in allowed_code or bytes(uc.mem_read(address, size)) != allowed_code[address]:
            return stop("instruction outside validated snippet")
        if address == ret_address:
            uc.emu_stop()
            return
        executed.append(address)

    def on_read(_, access, address, size, value, __):
        if STACK_LO <= address and address + size <= STACK_TOP + 4:
            return
        if bss_lo <= address and address + size <= bss_hi:
            return
        if not any(lo <= address and address + size <= hi for lo, hi in allowed_reads):
            stop("read outside declared inputs")

    def on_write(_, access, address, size, value, __):
        if STACK_LO <= address and address + size <= STACK_TOP + 4:
            return
        if not (bss_lo <= address and address + size <= bss_hi):
            return stop("write outside BSS/private stack")
        pc = uc.reg_read(x86_const.UC_X86_REG_EIP) - bias
        actual.append(dict(instruction_va=hex(pc), address=hex(address - bias),
                           size=size, bytes_le=(value & ((1 << (size * 8)) - 1)).to_bytes(size, "little").hex()))

    uc.hook_add(unicorn.UC_HOOK_CODE, on_code)
    uc.hook_add(unicorn.UC_HOOK_MEM_READ, on_read)
    uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, on_write)
    uc.emu_start(entry + bias, ret_address + code[-1].size, timeout=100000, count=1024)
    compare = [{k: w[k] for k in ("instruction_va", "address", "size", "bytes_le")}
               for w in expected.writes]
    final_bytes = {}
    for w in expected.writes:
        for n, byte in enumerate(bytes.fromhex(w["bytes_le"])):
            final_bytes[int(w["address"], 16) + n] = byte
    final_ok = all(bytes(uc.mem_read(address + bias, 1)) == bytes([value])
                   for address, value in final_bytes.items())
    return dict(backend="direct Python Unicorn; not wa_emulate_slice",
                unicorn_version=unicorn.__version__, capstone_version=capstone.__version__,
                entry_va=hex(entry), load_bias=hex(bias),
                initial_registers=initial_registers, stopped_before_top_level_ret=(
                    uc.reg_read(x86_const.UC_X86_REG_EIP) == ret_address),
                expected_writes=compare, observed_writes=actual,
                write_sequence_matches=actual == compare, destination_bytes_match=final_ok,
                violations=violations, executed_instructions=len(executed),
                code_sha256=hashlib.sha256(b"".join(bytes(i.bytes) for i in code)).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--unicorn-checks", action="store_true")
    args = parser.parse_args()
    tests = synthetic_tests()
    if args.self_test:
        print(json.dumps(tests))
        return
    target = OUT / "elf_copies/libhotgirl-x86.so"
    raw = target.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED:
        raise Rejected("input digest mismatch")
    elf = ELF(raw)
    directory = OUT / "deep_static"
    inventory = json.loads((directory / "initializer_inventory.json").read_text(encoding="utf-8"))
    if inventory["sha256"] != digest:
        raise Rejected("inventory digest mismatch")
    array = elf.by_name[".init_array"]
    rows = inventory["arrays"][".init_array"]["rows"]
    if len(rows) * 4 != array["size"]:
        raise Rejected("inventory slot count mismatch")
    for index, row in enumerate(rows):
        slot_va = array["addr"] + index * 4
        if (row["slot_index"] != index or int(row["slot_elf_va"], 16) != slot_va
                or int(row["raw_pointer_addend"], 16)
                != int.from_bytes(elf.read(slot_va, 4), "little")
                or elf.relocations.get(slot_va, {}).get("type") != 8):
            raise Rejected("inventory slot/REL mismatch")
    biases = (0, 0x10000000)
    admitted, unresolved, overlays, samples = [], [], {bias: {} for bias in biases}, []
    for row in inventory["arrays"][".init_array"]["rows"]:
        entry = int(row["raw_pointer_addend"], 16)
        identity = dict(slot_index=row["slot_index"], initializer_va=hex(entry))
        if row["classification"] != "straight_line_candidate_needs_value_analysis":
            unresolved.append(dict(**identity, reason="outside prior 213-candidate set",
                                   branch_count=row.get("branch_count"),
                                   non_pc_setup_call_count=row.get("non_pc_setup_call_count")))
            continue
        try:
            code = get_code(elf, entry)
            models = [Arithmetic(elf, bias).run(code) for bias in biases]
            if not models[0].writes:
                raise Rejected("no explicit BSS write")
            geometry = [[(w["instruction_va"], w["address"], w["size"]) for w in m.writes]
                        for m in models]
            if geometry[0] != geometry[1]:
                raise Rejected("destination geometry differs by load bias")
        except Rejected as error:
            unresolved.append(dict(**identity, reason=str(error)))
            continue
        writes = []
        for n, w in enumerate(models[0].writes):
            other = models[1].writes[n]
            writes.append(dict(**w, sampled_values={hex(bias): models[j].writes[n]["value"]
                                                    for j, bias in enumerate(biases)},
                               differs_across_sampled_biases=w["value"] != other["value"],
                               may_depend_on_load_bias="load_bias" in w["origins"]))
        admitted.append(dict(**identity, ret_va=hex(code[-1].address), writes=writes,
                             pic=models[0].pic, reads=models[0].reads,
                             instruction_count=len(code),
                             code_sha256=hashlib.sha256(b"".join(bytes(i.bytes) for i in code)).hexdigest()))
        for model, bias in zip(models, biases):
            for w in model.writes:
                address = int(w["address"], 16)
                for n, byte in enumerate(bytes.fromhex(w["bytes_le"])):
                    overlays[bias][hex(address + n)] = dict(value=byte, initializer_va=hex(entry))
        if len(samples) < 3:
            samples.append((entry, models))
    summary = dict(init_slots=inventory["arrays"][".init_array"]["entry_count"],
                   original_candidates=sum(r["classification"]
                                           == "straight_line_candidate_needs_value_analysis"
                                           for r in rows), admitted_initializers=len(admitted),
                   unresolved_initializers=len(unresolved),
                   explicit_bss_writes=sum(len(r["writes"]) for r in admitted),
                   distinct_written_bytes=len(overlays[0]),
                   bias_dependent_write_count=sum(w["differs_across_sampled_biases"]
                                                  for r in admitted for w in r["writes"]))
    result = dict(schema="elf-pic-bss-structural-v1", sha256=digest, summary=summary,
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  inventory_sha256=hashlib.sha256(
                      (directory / "initializer_inventory.json").read_bytes()).hexdigest(),
                  coordinate_system="ELF VA, no Ghidra +0x10000 adjustment",
                  assumed_load_biases=[hex(b) for b in biases],
                  initializers=admitted, unresolved=unresolved,
                  overlays_by_load_bias={hex(b): overlays[b] for b in biases},
                  self_tests=tests, native_payload_execution=False,
                  limitations=[
                      "Each initializer is evaluated independently; unknown BSS reads are rejected.",
                      "Overlays contain writes from admitted candidates only, in array slot order.",
                      "Other initializers and later code may overwrite these bytes.",
                      "Sampled bias values are conditional, not universal runtime constants.",
                      "Value origins conservatively propagate; equal samples do not prove invariance.",
                      "No decoder, hook, authentication or remote-control logic is reconstructed.",
                  ])
    if args.unicorn_checks:
        checks = [unicorn_check(elf, entry, bias, models[n])
                  for entry, models in samples for n, bias in enumerate(biases)]
        receipt = dict(sha256=digest, samples=checks, representative_initializers=len(samples),
                       all_passed=bool(checks) and all(
                           c["write_sequence_matches"] and c["destination_bytes_match"]
                           and c["stopped_before_top_level_ret"] and not c["violations"]
                           for c in checks),
                       native_payload_execution=False,
                       scope="validated arithmetic snippets only; no OS loader, APIs or syscalls")
        save(directory / "bss_unicorn_checks.json", receipt)
        if not receipt["all_passed"]:
            raise Rejected("Unicorn comparison failed; overlay not published")
    if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
        raise Rejected("input changed during analysis")
    save(directory / "hotgirl_bss_overlay.json", result)
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
