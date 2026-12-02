"""Offline ELF32/i386 PIC and constant recovery. Never loads the target.

Only recognized straight-line initializers are admitted. Unknown registers,
unresolved dynamic symbols, external calls and undeclared reads fail closed.
All addresses in JSON are ELF VAs at load bias zero unless explicitly labeled.
"""
from __future__ import annotations
import argparse
import bisect
import collections
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from inspect_android_agent import parse_elf

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "workspace/Mobot-layer4-analysis"
EXPECTED = "f779fbb6694171ecfb805e3094352cffcc347127eaa6440ffbef79ce65239c35"
MASK = 0xffffffff


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=True), encoding="utf-8")


def md():
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    d.detail = True
    return d


class ELF:
    def __init__(self, path):
        self.path = Path(path)
        self.raw = self.path.read_bytes()
        self.sha = hashlib.sha256(self.raw).hexdigest()
        if self.sha != EXPECTED:
            raise ValueError("artifact digest differs from selected input")
        if self.raw[:7] != b"\x7fELF\x01\x01\x01" or struct.unpack_from("<HH", self.raw, 16) != (3, 3):
            raise ValueError("requires little-endian ELF32 ET_DYN EM_386")
        self.sections = parse_elf(self.raw)["sections"]
        self.ss = {s["name"]: s for s in self.sections}
        self.reloc_bytes, self.unresolved, self.relocations = {}, set(), []
        symsec = self.ss[".dynsym"]
        syms = list(struct.iter_unpack("<IIIBBH", self.blob(symsec)))
        for sec in self.sections:
            if sec["type"] != 9:
                continue
            for va, info in struct.iter_unpack("<II", self.blob(sec)):
                typ, idx = info & 255, info >> 8
                addend = int.from_bytes(self.read_file(va, 4), "little")
                resolved = None
                if typ == 8:  # R_386_RELATIVE: B + A, with B=0.
                    resolved = addend
                elif typ in (1, 6, 7) and idx < len(syms) and syms[idx][5] != 0:
                    resolved = syms[idx][1] + (addend if typ == 1 else 0)
                if resolved is None:
                    self.unresolved.update(range(va, va + 4))
                else:
                    self.reloc_bytes.update({va+n: (resolved >> (8*n)) & 255 for n in range(4)})
                self.relocations.append({"va": hex(va), "type": typ, "symbol_index": idx,
                                         "resolved_bias_zero": None if resolved is None else hex(resolved & MASK)})
        hdr = self.ss[".eh_frame_hdr"]
        data = self.blob(hdr)
        if data[:4] != bytes.fromhex("011b033b"):
            raise ValueError("unsupported .eh_frame_hdr encoding")
        count = struct.unpack_from("<I", data, 8)[0]
        self.starts = sorted({hdr["addr"] + struct.unpack_from("<i", data, 12 + n*8)[0]
                              for n in range(count)})
        self.decoder = md()

    def blob(self, s):
        if isinstance(s, str):
            s = self.ss[s]
        return self.raw[s["offset"]:s["offset"]+s["file_bytes"]]

    def section(self, a):
        return next((s for s in self.sections if s["flags"] & 2 and s["addr"] <= a < s["addr"]+s["size"]), None)

    def read_file(self, a, n):
        s = self.section(a)
        if s is None or s["type"] == 8 or a+n > s["addr"]+s["file_bytes"]:
            raise ValueError(f"not file-backed: {a:#x}+{n}")
        off = s["offset"] + a - s["addr"]
        return self.raw[off:off+n]

    def read(self, a, n, overlay):
        out = []
        for p in range(a, a+n):
            if p in overlay:
                out.append(overlay[p])
            elif p in self.unresolved:
                raise ValueError(f"unresolved dynamic relocation at {p:#x}")
            elif p in self.reloc_bytes:
                out.append(self.reloc_bytes[p])
            else:
                out.append(self.read_file(p, 1)[0])
        return int.from_bytes(bytes(out), "little")

    def insn(self, a):
        i = next(self.decoder.disasm(self.read_file(a, 15), a, count=1), None)
        if i is None:
            raise ValueError(f"undecodable {a:#x}")
        return i

    def owner(self, a):
        pos = bisect.bisect_right(self.starts, a)
        return self.starts[pos-1] if pos else None

    def end(self, a):
        pos = bisect.bisect_right(self.starts, a)
        return self.starts[pos] if pos < len(self.starts) else self.ss[".text"]["addr"]+self.ss[".text"]["size"]

    def thunk(self, target):
        seq = list(self.decoder.disasm(self.read_file(target, 8), target, count=2))
        if len(seq) != 2 or seq[0].mnemonic != "mov" or seq[1].mnemonic != "ret":
            return None
        ops = seq[0].operands
        if (ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM
                and seq[0].reg_name(ops[1].mem.base) == "esp"
                and not ops[1].mem.index and not ops[1].mem.disp):
            return seq[0].reg_name(ops[0].reg)
        return None


class StaticCPU:
    """Fixed-width dataflow evaluator with known-bit register tracking."""
    STACK = 0x70010000
    def __init__(self, elf, overlay=None):
        self.elf, self.overlay = elf, dict(overlay or {})
        self.regs = {r: (0, 0) for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")}
        self.regs.update({f"xmm{k}": (0, 0) for k in range(8)})
        self.regs["esp"] = (self.STACK, MASK)
        self.mem, self.writes, self.pic = {}, [], []
        self.zf = self.cf = self.sf = self.of = None
        self.steps = 0

    @staticmethod
    def parts(name):
        if name.startswith("xmm") and name[3:].isdigit() and int(name[3:]) < 8:
            return name, 0, 128
        if name in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"):
            return name, 0, 32
        if name in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
            return "e"+name, 0, 16
        if name in ("al", "ah", "bl", "bh", "cl", "ch", "dl", "dh"):
            return "e"+name[0]+"x", 8 if name[1] == "h" else 0, 8
        raise ValueError("unsupported register "+name)

    def reg(self, name, unknown=False):
        parent, shift, width = self.parts(name)
        value, known = self.regs[parent]
        mask = ((1 << width)-1) << shift
        if known & mask != mask:
            if unknown:
                return None
            raise ValueError("unknown input register "+name)
        return value >> shift & ((1 << width)-1)

    def setreg(self, name, v):
        parent, shift, width = self.parts(name)
        value, known = self.regs[parent]
        mask = ((1 << width)-1) << shift
        self.regs[parent] = ((value & ~mask) | (((v or 0) << shift) & mask),
                             (known & ~mask) | (mask if v is not None else 0))

    def address(self, i, o):
        m = o.mem
        if m.segment:
            raise ValueError("segmented memory")
        return ((self.reg(i.reg_name(m.base)) if m.base else 0)
                +(self.reg(i.reg_name(m.index))*m.scale if m.index else 0)+m.disp) & MASK

    def readmem(self, a, n, unknown=False):
        if self.STACK-0x10000 <= a < self.STACK+0x100:
            vals = [self.mem.get(p) for p in range(a, a+n)]
            if None in vals:
                if unknown:
                    return None
                raise ValueError(f"unknown stack read {a:#x}")
            return int.from_bytes(bytes(vals), "little")
        return self.elf.read(a, n, self.overlay)

    def writemem(self, a, n, v, pc=0):
        if self.STACK-0x10000 <= a and a+n <= self.STACK+0x100:
            for k in range(n):
                self.mem[a+k] = None if v is None else (v >> (8*k)) & 255
            return
        s = self.elf.section(a)
        if s is None or s["name"] not in (".bss", ".data") or a+n > s["addr"]+s["size"]:
            raise ValueError(f"write outside admitted data {a:#x}+{n}")
        if v is None:
            raise ValueError("unknown global write")
        v &= (1 << (n*8))-1
        for k in range(n):
            self.overlay[a+k] = (v >> (8*k)) & 255
        self.writes.append({"pc": hex(pc), "address": hex(a), "size": n, "value": hex(v)})

    def read(self, i, o, unknown=False):
        if o.type == X86_OP_IMM:
            return o.imm
        if o.type == X86_OP_REG:
            return self.reg(i.reg_name(o.reg), unknown)
        if o.type == X86_OP_MEM:
            return self.readmem(self.address(i, o), o.size, unknown)
        raise ValueError("unsupported operand")

    def write(self, i, o, v):
        if o.type == X86_OP_REG:
            self.setreg(i.reg_name(o.reg), v)
        elif o.type == X86_OP_MEM:
            self.writemem(self.address(i, o), o.size, v, i.address)
        else:
            raise ValueError("unsupported destination")

    def cond(self, suffix):
        needed = {"e": ("zf",), "ne": ("zf",), "b": ("cf",), "ae": ("cf",),
                  "a": ("cf","zf"), "be": ("cf","zf"), "l": ("sf","of"), "ge": ("sf","of"),
                  "g": ("zf","sf","of"), "le": ("zf","sf","of"),
                  "s": ("sf",), "ns": ("sf",), "o": ("of",), "no": ("of",)}
        if suffix not in needed or any(getattr(self, f) is None for f in needed[suffix]):
            raise ValueError("unknown/unsupported branch flags "+suffix)
        return {"e": self.zf, "ne": not self.zf, "b": self.cf, "ae": not self.cf,
                "a": not self.cf and not self.zf, "be": self.cf or self.zf,
                "l": self.sf != self.of, "ge": self.sf == self.of,
                "g": not self.zf and self.sf == self.of, "le": self.zf or self.sf != self.of,
                "s": self.sf, "ns": not self.sf, "o": self.of, "no": not self.of}[suffix]

    def step(self, i, branches=False):
        name, ops, nxt = i.mnemonic, i.operands, i.address+i.size
        get = lambda k: self.read(i, ops[k])
        put = lambda v: self.write(i, ops[0], v)
        if name == "ret":
            return None
        if name in ("nop", "endbr32"):
            return nxt
        if name == "call":
            target = get(0)
            if target == nxt:
                sp = self.reg("esp")-4
                self.setreg("esp", sp)
                self.writemem(sp, 4, nxt)
                self.pic.append({"pc": hex(i.address), "kind": "call_next_pop", "next": hex(nxt)})
            else:
                reg = self.elf.thunk(target)
                if not reg:
                    raise ValueError(f"non-PIC call {target:#x}")
                self.setreg(reg, nxt)
                self.pic.append({"pc": hex(i.address), "kind": "get_pc_thunk", "register": reg,
                                 "target": hex(target), "next": hex(nxt)})
        elif name == "push":
            v = self.read(i, ops[0], unknown=True)
            sp = self.reg("esp")-4
            self.setreg("esp", sp)
            self.writemem(sp, 4, v)
        elif name == "pop":
            sp = self.reg("esp")
            self.write(i, ops[0], self.readmem(sp, 4, unknown=True))
            self.setreg("esp", sp+4)
        elif name in ("mov", "movzx", "movsx", "movaps", "movups", "movdqa", "movdqu"):
            v = self.read(i, ops[1], unknown=name=="mov")
            if name == "movsx" and v & (1 << (ops[1].size*8-1)):
                v -= 1 << (ops[1].size*8)
            put(v)
        elif name == "lea":
            put(self.address(i, ops[1]))
        elif name == "mul" or name == "imul" and len(ops) == 1:
            a, b = self.reg("eax"), get(0)
            if name == "imul":
                a = a-(1<<32) if a & (1<<31) else a
                b = b-(1<<32) if b & (1<<31) else b
            v = a*b
            self.setreg("eax", v & MASK)
            self.setreg("edx", (v >> 32) & MASK)
            self.cf = self.of = None
        elif name == "imul":
            v = get(0)*get(1) if len(ops)==2 else get(1)*get(2)
            put(v)
            self.cf = self.of = None
        elif name in ("not", "neg"):
            v = get(0)
            put(~v if name == "not" else -v)
            if name == "neg":
                width = ops[0].size*8
                self.zf, self.cf = v == 0, v != 0
                self.sf, self.of = bool((-v) & (1 << (width-1))), v == 1 << (width-1)
        elif name in ("xor","xorps","pxor","or","and","add","sub","inc","dec","cmp","test"):
            if name in ("xor","xorps","pxor") and ops[0].type == ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
                a = b = 0
            else:
                a, b = get(0), get(1) if len(ops)>1 else 1
            width = ops[0].size*8
            mask, sign = (1 << width)-1, 1 << (width-1)
            a, b = a & mask, b & mask
            if name in ("add","inc"):
                v = a+b
                if name != "inc": self.cf = v > mask
                self.of = bool(~(a^b) & (a^v) & sign)
            elif name in ("sub","cmp","dec"):
                v = a-b
                if name != "dec": self.cf = a < b
                self.of = bool((a^b) & (a^v) & sign)
            else:
                v = a^b if name in ("xor","xorps","pxor") else a|b if name == "or" else a&b
                self.cf = self.of = False
            if name in ("xorps","pxor"):
                put(v)
                return nxt
            self.zf, self.sf = (v & mask)==0, bool(v & sign)
            if name not in ("cmp","test"):
                put(v)
            if (name=="add" and ops[0].type==X86_OP_REG and v & MASK==self.elf.ss[".got.plt"]["addr"]
                    and self.pic and "got_elf_va" not in self.pic[-1]):
                self.pic[-1].update(got_elf_va=hex(v & MASK), add_pc=hex(i.address),
                                    got_register=i.reg_name(ops[0].reg))
        elif name in ("shl","shr","sar","rol","ror","shld","shrd"):
            a = get(0)
            n = get(2 if name in ("shld","shrd") else 1) & 31
            width = ops[0].size*8
            if name in ("rol","ror"): n %= width
            if n:
                if n > width: raise ValueError("undefined oversized shift")
                if name == "shl": v = a << n
                elif name == "shr": v = a >> n
                elif name == "sar": v = (a-(1<<width) if a & (1<<(width-1)) else a) >> n
                elif name == "rol": v = (a << n) | (a >> (width-n))
                elif name == "ror": v = (a >> n) | (a << (width-n))
                elif name == "shld": v = (a << n) | (get(1) >> (width-n))
                else: v = (a >> n) | (get(1) << (width-n))
                put(v)
                if name in ("rol","ror"):
                    result = v & ((1<<width)-1)
                    self.cf = bool(result & 1) if name=="rol" else bool(result & (1<<(width-1)))
                    self.of = (bool(result & (1<<(width-1))) != self.cf if name=="rol"
                               else bool((result >> (width-1)) ^ (result >> (width-2)) & 1)) if n==1 else None
                else:
                    self.zf, self.sf = (v & ((1<<width)-1))==0, bool(v & (1<<(width-1)))
                    self.cf = bool(a & (1 << (width-n))) if name in ("shl","shld") else bool(a & (1 << (n-1)))
                    self.of = (self.sf != self.cf if name in ("shl","shld") else
                               bool(a & (1<<(width-1))) if name=="shr" else False if name=="sar" else None) if n==1 else None
        elif branches and name == "lock cmpxchg":
            a, b = self.reg("eax"), get(0)
            self.zf = a == b
            self.cf, self.sf, self.of = a < b, bool((a-b) & (1<<31)), bool((a^b) & (a^(a-b)) & (1<<31))
            if self.zf: put(get(1))
            else: self.setreg("eax", b)
        elif branches and name.startswith("cmov"):
            if self.cond(name[4:]): put(get(1))
        elif branches and name.startswith("set"):
            put(int(self.cond(name[3:])))
        elif branches and name.startswith("j"):
            if name == "jmp" or self.cond(name[1:]): nxt = get(0)
        else:
            raise ValueError(f"unadmitted instruction {name} at {i.address:#x}")
        return nxt

    def initializer(self, entry):
        pc, code = entry, []
        for _ in range(4096):
            i = self.elf.insn(pc)
            code.append(i)
            nxt = self.step(i)
            if nxt is None:
                if self.reg("esp") != self.STACK: raise ValueError("unbalanced stack")
                return code
            if nxt != pc+i.size: raise ValueError("not straight line")
            pc = nxt
            if pc-entry > 65536: break
        raise ValueError("initializer budget")


def recover(elf, inventory):
    rows, overlay, conflicts = [], {}, []
    for row in inventory["arrays"][".init_array"]["rows"]:
        entry = int(row["raw_pointer_addend"], 16)
        result = {"slot_index": row["slot_index"], "entry": hex(entry)}
        cpu = StaticCPU(elf)  # Independent evaluation; no order assumptions.
        try:
            code = cpu.initializer(entry)
            if not cpu.writes: raise ValueError("no admitted constant stores")
            for w in cpu.writes:
                a = int(w["address"],16)
                for p in range(a,a+w["size"]):
                    if p in overlay and overlay[p] != cpu.overlay[p]:
                        conflicts.append({"address": hex(p), "old": overlay[p], "new": cpu.overlay[p],
                                          "initializer": hex(entry)})
                    overlay[p] = cpu.overlay[p]
            result.update(status="recovered", instruction_count=len(code), bytes=code[-1].address+code[-1].size-entry,
                          writes=cpu.writes, pic=cpu.pic,
                          body_sha256=hashlib.sha256(elf.read_file(entry, code[-1].address+code[-1].size-entry)).hexdigest())
        except (ValueError, KeyError, StopIteration) as exc:
            result.update(status="unresolved", reason=str(exc))
        rows.append(result)
    return rows, overlay, conflicts


def unicorn_checks(elf, rows, count=3):
    """Cross-check only admitted initializer arithmetic in private Unicorn memory."""
    try:
        import unicorn as uc
        from unicorn import x86_const as xr
    except ImportError as exc:
        return {"status": "unavailable", "reason": str(exc), "checks": []}
    checks = []
    selected = [r for r in rows if r["status"]=="recovered"]
    # Select short, multi-store and long bodies instead of three identical shapes.
    chosen = []
    for r in (min(selected,key=lambda r:r["instruction_count"]),
              max(selected,key=lambda r:len(r["writes"])),
              max(selected,key=lambda r:r["instruction_count"])):
        if r not in chosen: chosen.append(r)
    for r in selected:
        if len(chosen) >= count: break
        if r not in chosen: chosen.append(r)
    for row in chosen[:count]:
        entry, size = int(row["entry"],16), row["bytes"]
        trials = []
        for pattern in (0,0xa5a5a5a5):
            machine = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
            pages = set()
            def ensure(a,n):
                for p in range(a & ~4095, (a+n+4095) & ~4095,4096):
                    if p not in pages:
                        machine.mem_map(p,4096)
                        pages.add(p)
                        # A mapped writable cell may share its page with constants.
                        # Populate every file-backed overlap before any CPU read.
                        for sec in elf.sections:
                            if not sec["flags"] & 2 or sec["type"] == 8:
                                continue
                            lo=max(p,sec["addr"]);hi=min(p+4096,sec["addr"]+sec["file_bytes"])
                            if lo < hi:
                                machine.mem_write(lo,elf.read_file(lo,hi-lo))
                        for q in range(p,p+4096):
                            if q in elf.reloc_bytes:
                                machine.mem_write(q,bytes([elf.reloc_bytes[q]]))
            ensure(entry,size)
            machine.mem_write(entry,elf.read_file(entry,size))
            ensure(StaticCPU.STACK-0x10000,0x11000)
            ret = 0x71000000
            ensure(ret,4096)
            machine.mem_write(StaticCPU.STACK,struct.pack("<I",ret))
            machine.reg_write(xr.UC_X86_REG_ESP,StaticCPU.STACK)
            for name in ("eax","ebx","ecx","edx","esi","edi","ebp"):
                machine.reg_write(getattr(xr,"UC_X86_REG_"+name.upper()),pattern)
            allowed_writes = set()
            for w in row["writes"]:
                a,n=int(w["address"],16),w["size"]
                ensure(a,n)
                allowed_writes.update(range(a,a+n))
            for i in elf.decoder.disasm(elf.read_file(entry,size),entry):
                if i.mnemonic=="call" and i.operands[0].imm != i.address+i.size:
                    t=i.operands[0].imm
                    if not elf.thunk(t): raise ValueError("non-thunk validation call")
                    ensure(t,8);machine.mem_write(t,elf.read_file(t,8))
            # Read-only relocated image pages needed by the admitted routine.
            def missing(u,access,a,n,value,user):
                s=elf.section(a)
                if s is None or s["type"]==8 or a+n>s["addr"]+s["file_bytes"]: return False
                p=a&~4095
                ensure(p,4096)
                lo=max(p,s["addr"]);hi=min(p+4096,s["addr"]+s["file_bytes"])
                u.mem_write(lo,elf.read_file(lo,hi-lo))
                for q in range(lo,hi):
                    if q in elf.reloc_bytes: u.mem_write(q,bytes([elf.reloc_bytes[q]]))
                return True
            def write_guard(u,access,a,n,value,user):
                if not (StaticCPU.STACK-0x10000<=a and a+n<=StaticCPU.STACK+0x100
                        or all(p in allowed_writes for p in range(a,a+n))):
                    raise ValueError(f"unexpected validation write {a:#x}")
            machine.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED,missing)
            machine.hook_add(uc.UC_HOOK_MEM_WRITE,write_guard)
            machine.emu_start(entry,ret,count=10000)
            final={}
            for w in row["writes"]:
                a,n,v=int(w["address"],16),w["size"],int(w["value"],16)
                for k in range(n): final[a+k]=(v>>(8*k))&255
            passed=machine.reg_read(xr.UC_X86_REG_EIP)==ret and all(machine.mem_read(a,1)[0]==v for a,v in final.items())
            trials.append({"initial_gpr_pattern":hex(pattern),"match_all_final_bytes":passed})
        checks.append({"initializer":row["entry"],"constant_stores":len(row["writes"]),
                       "trials":trials,"passed":all(t["match_all_final_bytes"] for t in trials)})
    return {"status":"completed","version":uc.__version__,"checks":checks,
            "scope":"Only admitted initializer byte ranges + exact PC thunks; no library loading, syscalls, imports or payload entrypoint."}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target",type=Path,default=BASE/"elf_copies/libhotgirl-x86.so")
    parser.add_argument("--inventory",type=Path,default=BASE/"deep_static/initializer_inventory.json")
    args=parser.parse_args()
    elf=ELF(args.target)
    inventory=json.loads(args.inventory.read_text(encoding="utf8"))
    if inventory["sha256"]!=elf.sha: raise ValueError("inventory subject mismatch")
    rows,overlay,conflicts=recover(elf,inventory)
    out=BASE/"deep_static"
    save(out/"hotgirl_bss_overlay.json",{
        "sha256":elf.sha,"load_bias":0,"initializer_rows":rows,
        "overlay":{hex(a):v for a,v in sorted(overlay.items())},
        "bss_overlay":{hex(a):v for a,v in sorted(overlay.items()) if elf.section(a)["name"]==".bss"},
        "data_overlay":{hex(a):v for a,v in sorted(overlay.items()) if elf.section(a)["name"]==".data"},
        "got_elf_va":hex(elf.ss[".got.plt"]["addr"]),
        "conflicts":conflicts,
        "qualification":"independent straight-line arithmetic recovery; skipped initializer side effects and complete initialization ordering remain unknown",
        "native_payload_execution":False})
    checks=unicorn_checks(elf,rows)
    save(out/"pic_unicorn_checks.json",checks)
    summary={"sha256":elf.sha,"initializer_slots":len(rows),
             "recovered":sum(r["status"]=="recovered" for r in rows),
             "unresolved":sum(r["status"]!="recovered" for r in rows),
             "known_bytes":len(overlay),"conflicts":len(conflicts),
             "bss_bytes":sum(elf.section(a)["name"]==".bss" for a in overlay),
             "data_bytes":sum(elf.section(a)["name"]==".data" for a in overlay),
             "unicorn_checks_passed":sum(c["passed"] for c in checks["checks"]),
             "input_hash_unchanged":hashlib.sha256(args.target.read_bytes()).hexdigest()==elf.sha}
    save(out/"pic_summary.json",summary)
    print(json.dumps(summary,indent=2))


if __name__=="__main__":
    main()
