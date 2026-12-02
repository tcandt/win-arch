"""Recover statically decoded strings from the 360Auto blob decoder family.

This script only reads the PE and previously exported pseudocode. It does not
load or execute the DLL. A bounded interpreter evaluates recognized atomic/FNV
decoders; hand-transcribed equations independently check eight sample functions.
Flattened variants additionally read declared file-backed constant cells.
Other string families are outside this scanner's coverage.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
import pefile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TARGET = ROOT / "workspace/360Auto-full-src/360Auto_iat_rebuilt.dll"
DEFAULT_OUTPUT = ROOT / "workspace/360Auto-full-src/recovered_core_strings.json"
PRODUCT_LO = 0x73631000
PRODUCT_HI = 0x73D00000
DATA_LO = 0x73F8_0000
DATA_HI = 0x73FA_0000


def rol8(value: int, count: int) -> int:
    return ((value << count) | (value >> (8 - count))) & 0xFF


DECODER_SPECS = {
    "0x7368a1b0": {"cycle": 0x17, "count": 0x06, "checksum": 0xDF463A22},
    "0x7368a2a0": {"cycle": 0x16, "count": 0x06, "checksum": 0x6EFE05AE},
    "0x7368a3a0": {"cycle": 0x1D, "count": 0x70, "checksum": 0xB8ACA5CB},
    "0x7368a4b0": {"cycle": 0x19, "count": 0x40, "checksum": 0x87E7DF12},
    "0x7368a5c0": {"cycle": 0x16, "count": 0x30, "checksum": 0x8F7D267E},
    "0x7368a6c0": {"cycle": 0x17, "count": 0x46, "checksum": 0x72F5FBBC},
    "0x7368a7b0": {"cycle": 0x13, "count": 0x1A, "checksum": 0xD0B2E4B9},
    "0x7368a8b0": {"cycle": 0x18, "count": 0x2E, "checksum": 0xD9B70F74},
    "0x7368a9b0": {"cycle": 0x19, "count": 0x68, "checksum": 0x13D53CE1},
}


def decode_family(blob: bytes, family: str) -> tuple[bytes, int]:
    spec = DECODER_SPECS[family]
    cycle, count = spec["cycle"], spec["count"]
    if len(blob) < cycle + count:
        raise ValueError(f"{family}: need {cycle + count} bytes, got {len(blob)}")

    previous = 0
    checksum = 0x811C9DC5
    output = bytearray()
    for index in range(count):
        key_index = index % cycle
        if family == "0x7368a8b0":
            key_index = index + ((index // 3) & 0xFFFFFFF8) * -3
        key = blob[key_index]
        mixed = blob[cycle + index]
        if family == "0x7368a1b0":
            mixed ^= 0xAA
        elif family == "0x7368a2a0":
            mixed = ((mixed ^ 0x0C) + 0x72) & 0xFF
        elif family == "0x7368a3a0":
            mixed = rol8((((mixed ^ 0x9C) + 0xA8) & 0xFF) ^ 0x29, 6)
        elif family == "0x7368a4b0":
            mixed = rol8((~mixed) & 0xFF, 2)
            mixed = (mixed + 0x6E) & 0xFF
            mixed = rol8(mixed, 1)
        elif family == "0x7368a5c0":
            mixed ^= 0xA7
        elif family == "0x7368a6c0":
            mixed = rol8(mixed, 4)
        elif family == "0x7368a8b0":
            mixed = (~((~rol8(mixed, 6)) + 0x0B)) & 0xFF
        elif family == "0x7368a9b0":
            mixed = rol8(mixed ^ 0xC3, 5) ^ 0xDD

        if ((key_index * key) & 1) == 0:
            decoded = (~(((mixed + previous) & 0xFF) ^ key)) & 0xFF
        else:
            decoded = (-((((mixed - previous) & 0xFF) ^ key))) & 0xFF
        value = decoded ^ key
        previous = value
        checksum = ((checksum ^ previous) * 0x01000193) & 0xFFFFFFFF
        output.append(value)
    return bytes(output), checksum


def decode_text(decoded: bytes) -> tuple[str | None, str]:
    if len(decoded) % 2 == 0 and decoded.endswith(b"\0\0"):
        try:
            text = decoded.decode("utf-16le").rstrip("\0")
            if all(c.isprintable() or c in "\r\n\t" for c in text):
                return text, "UTF-16LE"
        except UnicodeDecodeError:
            pass
    try:
        text = decoded.rstrip(b"\0").decode("utf-8")
        if all(c.isprintable() or c in "\r\n\t" for c in text):
            return text, "ASCII" if text.isascii() else "UTF-8"
    except UnicodeDecodeError:
        pass
    return None, "binary"


class PEImage:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.bytes = path.read_bytes()
        self.pe = pefile.PE(str(path), fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase

    def file_offset(self, va: int) -> int:
        for section in self.pe.sections:
            lo = self.base + section.VirtualAddress
            hi = lo + max(section.SizeOfRawData, section.Misc_VirtualSize)
            if lo <= va < hi:
                return section.PointerToRawData + va - lo
        raise ValueError(f"unmapped VA {va:#x}")

    def read(self, va: int, size: int) -> bytes:
        offset = self.file_offset(va)
        return self.bytes[offset : offset + size]

    def section_name(self, va: int) -> str | None:
        for section in self.pe.sections:
            lo = self.base + section.VirtualAddress
            hi = lo + max(section.SizeOfRawData, section.Misc_VirtualSize)
            if lo <= va < hi:
                return section.Name.rstrip(b"\0").decode("ascii", "replace")
        return None


def fnv1a(data: bytes) -> int:
    value = 0x811C9DC5
    for byte in data:
        value = ((value ^ byte) * 0x1000193) & 0xFFFFFFFF
    return value


def disassembler():
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    engine.detail = True
    return engine


def discover_decoders(image: PEImage) -> dict[int, dict]:
    """Recognize the complete atomic/FNV decoder template, inside product code."""
    text = image.read(PRODUCT_LO, PRODUCT_HI - PRODUCT_LO)
    engine = disassembler()
    result = {}
    for match in re.finditer(re.escape(bytes.fromhex("c59d1c81")), text):
        seed = match.start()
        lock = text.rfind(bytes.fromhex("f00fb1"), max(0, seed - 0x40), seed)
        if lock < 0:
            continue
        start = text.rfind(bytes.fromhex("55535756"), max(0, lock - 0x40), lock)
        if start < 0:
            continue
        entry = PRODUCT_LO + start
        instructions = []
        for instruction in engine.disasm(text[start:start + 0x400], entry):
            instructions.append(instruction)
            if instruction.mnemonic == "ret":
                break
        if not instructions or instructions[-1].mnemonic != "ret":
            continue
        latch = None
        expected = None
        for instruction in instructions:
            operands = instruction.operands
            if instruction.mnemonic == "lock cmpxchg":
                if operands[0].type == X86_OP_MEM:
                    latch = operands[0].mem.disp & 0xFFFFFFFF
            if instruction.mnemonic == "cmp" and len(operands) == 2:
                if operands[1].type == X86_OP_IMM and operands[1].imm not in (0, 3):
                    expected = operands[1].imm & 0xFFFFFFFF
        if latch is None or expected is None or image.section_name(latch) != ".data":
            continue
        result[entry] = {
            "instructions": instructions,
            "latch": latch,
            "expected": expected,
            "ret": instructions[-1].address,
        }
    # The engine also has larger flattened variants. Recover their static CFG
    # without following calls or decoding outside this product function window.
    for match in re.finditer(re.escape(bytes.fromhex("c59d1c81")), text):
        seed = match.start()
        start = text.rfind(bytes.fromhex("55535756"), max(0, seed - 0x4000), seed)
        entry = PRODUCT_LO + start
        if start < 0 or entry in result:
            continue
        pending, code, rejected = [entry], {}, False
        while pending and len(code) < 8000:
            address = pending.pop()
            while address not in code:
                if not entry <= address < min(entry + 0x4000, PRODUCT_HI):
                    rejected = True
                    break
                instruction = next(engine.disasm(image.read(address, 15), address, count=1), None)
                if instruction is None or instruction.mnemonic in ("call", "int", "int3"):
                    rejected = True
                    break
                code[address] = instruction
                if instruction.mnemonic == "ret":
                    break
                if instruction.mnemonic.startswith("j"):
                    if instruction.operands[0].type != X86_OP_IMM:
                        rejected = True
                        break
                    pending.append(instruction.operands[0].imm)
                    if instruction.mnemonic == "jmp":
                        break
                address += instruction.size
            if rejected:
                break
        if rejected or pending or len(code) >= 8000:
            continue
        instructions = sorted(code.values(), key=lambda i: i.address)
        latches = {i.operands[0].mem.disp & 0xFFFFFFFF for i in instructions
                   if i.mnemonic == "lock cmpxchg" and i.operands[0].type == X86_OP_MEM
                   and not i.operands[0].mem.base and not i.operands[0].mem.index}
        checks = {o.imm & 0xFFFFFFFF for i in instructions if i.mnemonic == "cmp"
                  for o in i.operands if o.type == X86_OP_IMM}
        has_fnv = any(o.type == X86_OP_IMM and o.imm & 0xFFFFFFFF == 0x1000193
                      for i in instructions for o in i.operands)
        if len(latches) != 1 or not has_fnv:
            continue
        result[entry] = {
            "instructions": instructions, "latch": latches.pop(), "expected": None,
            "checksum_candidates": sorted(checks), "ret": max(i.address for i in instructions if i.mnemonic == "ret"),
            "variant": "flattened CFG with file-backed constant reads",
            "constant_reads": {o.mem.disp & 0xFFFFFFFF for i in instructions for o in i.operands
                               if o.type == X86_OP_MEM and not o.mem.base and not o.mem.index
                               and image.section_name(o.mem.disp & 0xFFFFFFFF) == ".data"},
        }
    return result


class DecoderInterpreter:
    """Evaluate only the recognized arithmetic decoder in a private byte model.

    Calls, system operations, branches outside the template, arbitrary reads,
    and PE writes are refused. Flattened templates additionally admit explicit
    absolute .data constant operands as immutable file-snapshot reads.
    """

    STACK = 0x60000800
    DEST = 0x61000000
    LIMIT = 0x4000

    def __init__(self, image: PEImage, template: dict, blob_va: int):
        self.image, self.template = image, template
        self.code = {i.address: i for i in template["instructions"]}
        self.regs = {r: 0 for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")}
        self.regs["esp"] = self.STACK
        self.memory = {}
        self.output_offsets = set()
        self.blob = blob_va
        self.source = image.read(blob_va, self.LIMIT)
        self.zf = self.cf = self.sf = self.of = False
        self.pc = min(self.code)
        self.steps = 0
        for address, value in ((self.STACK, 0), (self.STACK + 4, self.DEST),
                               (self.STACK + 8, blob_va), (template["latch"], 0)):
            self.write_mem(address, 4, value)

    @staticmethod
    def reg_parts(name):
        if name.startswith("e"):
            return name, 0, 32
        if name in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
            return "e" + name, 0, 16
        if name in ("al", "bl", "cl", "dl", "ah", "bh", "ch", "dh"):
            return "e" + name[0] + "x", 8 if name[1] == "h" else 0, 8
        raise ValueError(f"unsupported register {name}")

    def reg_read(self, name):
        parent, shift, width = self.reg_parts(name)
        return (self.regs[parent] >> shift) & ((1 << width) - 1)

    def reg_write(self, name, value):
        parent, shift, width = self.reg_parts(name)
        mask = ((1 << width) - 1) << shift
        self.regs[parent] = ((self.regs[parent] & ~mask) | ((value << shift) & mask)) & 0xFFFFFFFF

    def address(self, instruction, operand):
        mem = operand.mem
        if mem.segment:
            raise ValueError("segmented memory is outside decoder model")
        base = self.reg_read(instruction.reg_name(mem.base)) if mem.base else 0
        index = self.reg_read(instruction.reg_name(mem.index)) if mem.index else 0
        return (base + index * mem.scale + mem.disp) & 0xFFFFFFFF

    def read_mem(self, address, size):
        output = bytearray()
        for at in range(address, address + size):
            if at in self.memory:
                output.append(self.memory[at])
            elif self.blob <= at < self.blob + len(self.source):
                output.append(self.source[at - self.blob])
            elif self.STACK - 0x200 <= at < self.STACK + 0x100:
                output.append(0)
            elif any(va <= at < va + 4 for va in self.template.get("constant_reads", set())):
                output.append(self.image.read(at, 1)[0])
            else:
                raise ValueError(f"undeclared read {at:#x}")
        return int.from_bytes(output, "little")

    def write_mem(self, address, size, value):
        if not (self.STACK - 0x200 <= address and address + size <= self.STACK + 0x100
                or self.DEST <= address and address + size <= self.DEST + self.LIMIT
                or self.template["latch"] <= address
                and address + size <= self.template["latch"] + 4):
            raise ValueError(f"undeclared write {address:#x}")
        for index in range(size):
            at = address + index
            self.memory[at] = (value >> (index * 8)) & 0xFF
            if self.DEST <= at < self.DEST + self.LIMIT:
                self.output_offsets.add(at - self.DEST)

    def read(self, instruction, operand):
        if operand.type == X86_OP_IMM:
            return operand.imm
        if operand.type == X86_OP_REG:
            return self.reg_read(instruction.reg_name(operand.reg))
        if operand.type == X86_OP_MEM:
            return self.read_mem(self.address(instruction, operand), operand.size)
        raise ValueError("unsupported operand")

    def write(self, instruction, operand, value):
        if operand.type == X86_OP_REG:
            self.reg_write(instruction.reg_name(operand.reg), value)
        elif operand.type == X86_OP_MEM:
            self.write_mem(self.address(instruction, operand), operand.size, value)
        else:
            raise ValueError("unsupported write operand")

    def run(self):
        while self.steps < getattr(self, "step_budget", 200000):
            instruction = self.code.get(self.pc)
            if instruction is None:
                raise ValueError(f"branch outside decoder at {self.pc:#x}")
            self.steps += 1
            name, ops = instruction.mnemonic, instruction.operands
            next_pc = self.pc + instruction.size
            get = lambda n: self.read(instruction, ops[n])
            put = lambda value: self.write(instruction, ops[0], value)
            if name == "ret":
                offsets = sorted(self.output_offsets)
                if offsets != list(range(len(offsets))):
                    raise ValueError("noncontiguous output")
                raw = bytes(self.memory[self.DEST + offset] for offset in offsets)
                return raw, fnv1a(raw), self.read_mem(self.template["latch"], 4)
            if name == "nop":
                pass
            elif name in ("mov", "movzx"):
                put(get(1))
            elif name == "lea":
                put(self.address(instruction, ops[1]))
            elif name == "push":
                value = get(0)
                self.regs["esp"] -= 4
                self.write_mem(self.regs["esp"], 4, value)
            elif name == "pop":
                put(self.read_mem(self.regs["esp"], 4))
                self.regs["esp"] += 4
            elif name == "lock cmpxchg":
                value = get(0)
                self.zf = self.regs["eax"] == value
                if self.zf:
                    put(get(1))
                else:
                    self.regs["eax"] = value
            elif name in ("not", "neg"):
                value = get(0)
                result = ~value if name == "not" else -value
                put(result)
                if name == "neg":
                    self.zf, self.cf = value == 0, value != 0
                    self.sf = bool(result & (1 << (ops[0].size * 8 - 1)))
                    self.of = value == 1 << (ops[0].size * 8 - 1)
            elif name == "mul":
                product = self.regs["eax"] * get(0)
                self.regs["eax"], self.regs["edx"] = product & 0xFFFFFFFF, product >> 32
            elif name == "imul":
                result = get(0) * get(1) if len(ops) == 2 else get(1) * get(2)
                put(result)
            elif name in ("add", "sub", "adc", "sbb", "and", "or", "xor", "cmp", "test", "inc", "dec"):
                left = get(0)
                right = get(1) if len(ops) > 1 else 1
                width = ops[0].size * 8
                mask = (1 << width) - 1
                if name in ("adc", "sbb"):
                    right += int(self.cf)
                if name in ("add", "adc", "inc"):
                    value = left + right
                    if name != "inc":
                        self.cf = value > mask
                elif name in ("sub", "sbb", "cmp", "dec"):
                    value = left - right
                    if name != "dec":
                        self.cf = left < right
                elif name in ("and", "test"):
                    value, self.cf = left & right, False
                elif name == "or":
                    value, self.cf = left | right, False
                else:
                    value, self.cf = left ^ right, False
                self.zf = (value & mask) == 0
                sign = 1 << (width - 1)
                self.sf = bool(value & sign)
                if name in ("add", "adc", "inc"):
                    self.of = bool(~(left ^ right) & (left ^ value) & sign)
                elif name in ("sub", "sbb", "cmp", "dec"):
                    self.of = bool((left ^ right) & (left ^ value) & sign)
                else:
                    self.of = False
                if name not in ("cmp", "test"):
                    put(value)
            elif name in ("shl", "shr", "sar", "rol", "ror"):
                value, count = get(0), get(1) & 31
                width = ops[0].size * 8
                mask = (1 << width) - 1
                if name in ("rol", "ror"):
                    count %= width
                if count:
                    if name == "shl":
                        result = value << count
                    elif name == "shr":
                        result = value >> count
                    elif name == "sar":
                        signed = value - (1 << width) if value & (1 << (width - 1)) else value
                        result = signed >> count
                    elif name == "rol":
                        result = (value << count) | (value >> (width - count))
                    else:
                        result = (value >> count) | (value << (width - count))
                    put(result & mask)
                    if name in ("shl", "shr", "sar"):
                        self.zf = (result & mask) == 0
                        self.sf = bool(result & (1 << (width - 1)))
                        self.cf = bool(value & (1 << (width - count))) if name == "shl" else bool(value & (1 << (count - 1)))
                        if count == 1:
                            self.of = self.sf != self.cf if name == "shl" else bool(value & (1 << (width - 1))) if name == "shr" else False
            elif name.startswith("cmov"):
                if self.condition(name[4:]):
                    put(get(1))
            elif name.startswith("set"):
                put(int(self.condition(name[3:])))
            elif name.startswith("j"):
                taken = name == "jmp" or self.condition(name[1:])
                if taken:
                    next_pc = get(0)
            else:
                raise ValueError(f"unsupported instruction {name} at {self.pc:#x}")
            self.pc = next_pc
        raise ValueError("decoder instruction budget exceeded")

    def condition(self, suffix):
        conditions = {
            "e": self.zf, "ne": not self.zf, "b": self.cf, "ae": not self.cf,
            "a": not self.cf and not self.zf, "be": self.cf or self.zf,
            "l": self.sf != self.of, "ge": self.sf == self.of,
            "g": not self.zf and self.sf == self.of, "le": self.zf or self.sf != self.of,
            "s": self.sf, "ns": not self.sf, "o": self.of, "no": not self.of,
        }
        if suffix not in conditions:
            raise ValueError(f"unsupported condition {suffix}")
        return conditions[suffix]


def discover_calls(image: PEImage, templates: dict[int, dict]):
    text = image.read(PRODUCT_LO, PRODUCT_HI - PRODUCT_LO)
    found = {}
    unresolved = []
    for match in re.finditer(b"\xe8", text):
        pos = match.start()
        if pos + 5 > len(text):
            continue
        destination = PRODUCT_LO + pos + 5 + struct.unpack_from("<i", text, pos + 1)[0]
        if destination not in templates:
            continue
        # Immediate push pairs at actual direct-call sites establish arguments.
        pair = None
        for distance in (10, 12, 13, 15, 17, 18, 20):
            start = pos - distance
            if start < 0:
                continue
            decoded = list(disassembler().disasm(text[start:pos], PRODUCT_LO + start))
            if not decoded or decoded[-1].address + decoded[-1].size != PRODUCT_LO + pos:
                continue
            pushes = [i.operands[0].imm & 0xFFFFFFFF for i in decoded
                      if i.mnemonic == "push" and i.operands[0].type == X86_OP_IMM]
            if len(pushes) >= 2 and image.section_name(pushes[-2]) == ".data" and image.section_name(pushes[-1]) == ".data":
                pair = pushes[-2], pushes[-1]
                break
            stack_args = {}
            for instruction in decoded:
                ops = instruction.operands
                if (instruction.mnemonic == "mov" and len(ops) == 2
                        and ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_IMM
                        and instruction.reg_name(ops[0].mem.base) == "esp"
                        and not ops[0].mem.index):
                    stack_args[ops[0].mem.disp] = ops[1].imm & 0xFFFFFFFF
            if (0 in stack_args and 4 in stack_args
                    and image.section_name(stack_args[0]) == ".data"
                    and image.section_name(stack_args[4]) == ".data"):
                pair = stack_args[4], stack_args[0]
                break
        site = hex(PRODUCT_LO + pos)
        if pair is None:
            unresolved.append({"call_site_va": site, "decoder_va": hex(destination)})
        else:
            blob, output = pair
            found.setdefault((destination, blob), []).append({
                "call_site_va": site, "destination_va": hex(output),
                "argument_evidence": "direct E8 and preceding immediate arguments (push or stack mov)",
            })
    return found, unresolved


def source_files(root: Path) -> list[Path]:
    paths: list[Path] = []
    for name in ("main_screens_decompiled", "main_window_decompiled",
                 "main_window_decompiled_part2", "string_decoders_decompiled",
                 "string_decoders_decompiled_wrappers", "core_dialog_init_decompiled",
                 "core_tls_strings_decompiled", "core_tls_strings_decompiled_part2",
                 "core_engine_followup_decompiled", "core_subsystems_decompiled",
                 "core_subsystems_followup_decompiled", "core_subsystems_services_decompiled"):
        candidate = root / "workspace/360Auto-full-src" / name
        if candidate.exists():
            paths.extend(candidate.rglob("*.c"))
    return sorted({
        path for path in paths
        if (match := re.match(r"^([0-9a-fA-F]{8})", path.name))
        and PRODUCT_LO <= int(match.group(1), 16) < PRODUCT_HI
    })


def infer_caller(path: Path) -> str:
    return path.stem


def collect_calls(root: Path) -> dict[int, list[dict[str, str]]]:
    pattern = re.compile(
        r"FUN_(7368a1b0|7368a2a0|7368a3a0|7368a4b0|7368a5c0|7368a6c0|7368a7b0|7368a8b0|7368a9b0)\s*\([^,\n]+,\s*(0x73f[89a-fA-F0-9]+)"
    )
    found: dict[int, list[dict[str, str]]] = {}
    for path in source_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in pattern.finditer(text):
            decoder = "0x" + match.group(1)
            blob = int(match.group(2), 16)
            if not PRODUCT_LO <= int(decoder, 16) < PRODUCT_HI:
                continue
            if not DATA_LO <= blob < DATA_HI:
                continue
            found.setdefault(blob, []).append({
                "decoder_va": decoder,
                "caller": infer_caller(path),
                "source": str(path),
            })
    return found


def recover(target: Path, output: Path, root: Path) -> dict:
    image = PEImage(target)
    templates = discover_decoders(image)
    calls, unresolved_calls = discover_calls(image, templates)
    pseudo_refs = {}
    source_hashes = {}
    for path in source_files(root):
        text = path.read_text(encoding="utf-8", errors="strict")
        source_hashes[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
        for match in re.finditer(r"FUN_([0-9a-f]{8})\s*\(", text):
            decoder = int(match.group(1), 16)
            if decoder in templates:
                pseudo_refs.setdefault(decoder, []).append({
                    "source": str(path.relative_to(root)),
                    "line": text.count("\n", 0, match.start()) + 1,
                })
    records = []
    for decoder_va, blob_va in sorted(calls):
        template = templates[decoder_va]
        try:
            model = DecoderInterpreter(image, template, blob_va)
            raw, checksum, latch = model.run()
            text, encoding = decode_text(raw)
        except (ValueError, KeyError) as exc:
            records.append({
                "decoder_va": hex(decoder_va),
                "blob_va": hex(blob_va),
                "decoded_string": None,
                "encoding": None,
                "checksum_verified": False,
                "error": str(exc),
                "callers_in_text": calls[decoder_va, blob_va],
            })
            continue
        expected = template["expected"]
        if expected is None and checksum in template.get("checksum_candidates", []):
            expected = checksum
        verified = checksum == expected and latch == 1 and model.regs["eax"] == model.DEST
        sensitive = text and (
            "-----BEGIN PRIVATE KEY-----" in text
            or re.fullmatch(r"(?:sk-|ghp_|github_pat_)[A-Za-z0-9_-]{20,}", text)
            or re.fullmatch(r"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", text)
        )
        records.append({
            "decoder_va": hex(decoder_va),
            "decoder_ret_va": hex(template["ret"]),
            "decoder_variant": template.get("variant", "compact atomic/FNV"),
            "status_cell_va": hex(template["latch"]),
            "blob_va": hex(blob_va),
            "blob_in_requested_range": DATA_LO <= blob_va < DATA_HI,
            "decoded_string": "[REDACTED]" if sensitive else text if verified else None,
            "encoding": encoding,
            "decoded_bytes": len(raw),
            "decoded_sha256": hashlib.sha256(raw).hexdigest(),
            "checksum": hex(checksum),
            "expected_checksum": hex(expected) if expected is not None else None,
            "checksum_verified": verified,
            "interpreter_steps": model.steps,
            "callers_in_text": calls[decoder_va, blob_va],
            "references_in_exported_c": pseudo_refs.get(decoder_va, []),
        })

    classified_seeds = {
        i.address + i.size - 4 for t in templates.values() for i in t["instructions"]
        if any(o.type == X86_OP_IMM and o.imm & 0xFFFFFFFF == 0x811C9DC5 for o in i.operands)
    }
    result = {
        "target": str(target),
        "sha256": hashlib.sha256(image.bytes).hexdigest(),
        "image_base": hex(image.base),
        "product_code_range": [hex(PRODUCT_LO), hex(PRODUCT_HI)],
        "blob_scan_range": [hex(DATA_LO), hex(DATA_HI)],
        "decoder_discovery": {
            "recognized_templates": len(templates),
            "compact_templates": sum(1 for t in templates.values() if not t.get("variant")),
            "flattened_templates": sum(1 for t in templates.values() if t.get("variant")),
            "algorithm": "atomic cmpxchg + FNV seed/multiplier + bounded CFG ending at RET, with no calls",
            "unclassified_fnv_seed_occurrences": [
                hex(PRODUCT_LO + m.start()) for m in re.finditer(
                    re.escape(bytes.fromhex("c59d1c81")), image.read(PRODUCT_LO, PRODUCT_HI - PRODUCT_LO)
                ) if PRODUCT_LO + m.start() not in classified_seeds
            ],
            "unresolved_call_arguments": unresolved_calls,
            "templates_without_static_blob_calls": [
                hex(va) for va in templates if va not in {key[0] for key in calls}
            ],
        },
        "source_hashes": source_hashes,
        "records": records,
        "statistics": {
            "recognized_decoders": len(templates),
            "blob_records": len(records),
            "checksum_verified": sum(1 for row in records if row.get("checksum_verified")),
            "decoded_texts": sum(1 for row in records if row.get("decoded_string") is not None),
            "requested_range_verified": sum(
                1 for row in records if row.get("checksum_verified") and row.get("blob_in_requested_range")
            ),
        },
        "limitations": [
            "Recognition covers compact and flattened atomic/FNV templates; unseen inline or other algorithms remain unknown.",
            "Only immediate push-pair or ESP-relative MOV arguments are resolved; other call arguments remain explicit unknowns.",
            "Additional file-backed .data blobs outside the requested subrange are tagged separately.",
            "Static decoding does not establish runtime reachability or API use.",
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result


def self_test(target: Path) -> None:
    image = PEImage(target)
    templates = discover_decoders(image)
    cases = [
        ("0x7368a1b0", 0x73F8DB7E, "vi"),
        ("0x7368a2a0", 0x73F8DBB1, "en"),
        ("0x7368a4b0", 0x73F8DC86, "https://vip.360auto.net/profile"),
        ("0x7368a5c0", 0x73F8DCF6, "https://vip.360auto.net"),
        ("0x7368a6c0", 0x73F8DD52, "https://vip.360auto.net/keylisting"),
        ("0x7368a7b0", 0x73F8DFE2, None),
        ("0x7368a8b0", 0x73F8E028, None),
        ("0x7368a9b0", 0x73F8E07F, None),
    ]
    for family, va, expected_text in cases:
        raw, checksum = decode_family(image.read(va, 0x100), family)
        text, _ = decode_text(raw)
        if expected_text is not None:
            assert text == expected_text, (family, va, text)
        assert checksum == DECODER_SPECS[family]["checksum"], (family, hex(checksum))
        modeled_raw, modeled_checksum, status = DecoderInterpreter(image, templates[int(family, 16)], va).run()
        assert (modeled_raw, modeled_checksum, status) == (raw, checksum, 1), family


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test(args.target)
        print(json.dumps({"ok": True, "self_test": "passed"}))
        return
    result = recover(args.target, args.output, ROOT)
    print(json.dumps({
        "ok": True,
        "output": str(args.output),
        "records": result["statistics"]["blob_records"],
        "checksum_verified": result["statistics"]["checksum_verified"],
        "decoded_texts": result["statistics"]["decoded_texts"],
    }))


if __name__ == "__main__":
    main()
