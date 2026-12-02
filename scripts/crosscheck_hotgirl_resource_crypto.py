"""Offline, bounded crypto slices. No loader, Lua, process or payload entrypoint."""
import hashlib
import json
import struct
import sys
import time

sys.dont_write_bytecode = True
import unicorn as uc
from unicorn import x86_const as xr
from resolve_hotgirl_pic import BASE, ELF, save


class PureSlice:
    STACK = 0x70010000
    HEAP = 0x60000000
    STOP = 0x71000000

    def __init__(self, im, overlay, entry, constant_returns=None):
        self.im = im
        self.m = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
        self.instructions = {}
        self.functions = {}
        self.imports = {0xe6efe0: "memset", 0xe6f010: "memcpy"}
        self.pages = set()
        self.heap_cursor = self.HEAP
        self.constant_returns = dict(constant_returns or {})
        self.budget = 8000000
        self.steps = 0
        self.started = 0
        self.admit(entry)
        for s in im.sections:
            if not s["flags"] & 2:
                continue
            self.ensure(s["addr"], s["size"])
            if s["type"] != 8:
                self.m.mem_write(s["addr"], im.blob(s))
        for a, v in im.reloc_bytes.items():
            self.m.mem_write(a, bytes([v]))
        for a, v in overlay.items():
            self.m.mem_write(a, bytes([v]))
        self.ensure(self.STACK - 0x10000, 0x11000)
        self.ensure(self.HEAP, 0x400000)
        self.ensure(self.STOP, 4096)
        # The canary is only compared for equality within a selected slice.
        self.m.mem_write(0xea5b0c, struct.pack("<I", self.alloc(b"\x19\x28\x37\x46")))
        self.constant_returns = {a: self.alloc(raw) for a, raw in self.constant_returns.items()}
        self.m.hook_add(uc.UC_HOOK_CODE, self.on_code)
        self.m.hook_add(uc.UC_HOOK_MEM_WRITE, self.on_write)
        self.m.hook_add(uc.UC_HOOK_MEM_READ, self.on_read)

    def ensure(self, a, n):
        for p in range(a & ~4095, (a + n + 4095) & ~4095, 4096):
            if p not in self.pages:
                self.m.mem_map(p, 4096)
                self.pages.add(p)

    def admit(self, entry):
        if entry in self.functions:
            return
        if len(self.functions) >= 64:
            raise ValueError("crypto call graph exceeds 64 functions")
        end = self.im.end(entry)
        if not self.im.section(entry) or self.im.section(entry)["name"] != ".text":
            raise ValueError(f"nonlocal function {entry:#x}")
        code = list(self.im.decoder.disasm(self.im.read_file(entry, end-entry), entry))
        self.functions[entry] = end
        for i in code:
            if i.mnemonic in ("int", "syscall", "sysenter", "in", "out"):
                raise ValueError(f"system operation in slice {i.address:#x}")
            self.instructions[i.address] = i
        for i in code:
            if i.mnemonic != "call":
                continue
            try:
                target = int(i.op_str, 0)
            except ValueError:
                raise ValueError(f"computed call refused {i.address:#x}")
            if (target == i.address+i.size or target in self.imports
                    or target in self.constant_returns or target == 0xe6ef10):
                continue
            self.admit(target)

    def alloc(self, raw):
        a = self.heap_cursor
        self.heap_cursor = (a + max(len(raw), 64) + 63) & ~63
        if self.heap_cursor >= self.HEAP + 0x400000:
            raise ValueError("private input/output budget exceeded")
        self.m.mem_write(a, raw)
        return a

    def on_read(self, machine, access, a, n, value, user):
        if any(p in self.im.unresolved for p in range(a, a+n)) and not (a == 0xea5b0c and n == 4):
            raise ValueError(f"unresolved external read refused {a:#x}")

    def on_write(self, machine, access, a, n, value, user):
        if self.STACK-0x10000 <= a and a+n <= self.STACK+0x100:
            return
        if self.HEAP <= a and a+n <= self.HEAP+0x400000:
            return
        raise ValueError(f"crypto write outside private stack/buffers {a:#x}")

    def on_code(self, machine, a, n, user):
        self.steps += 1
        if self.steps > self.budget or self.steps % 50000 == 0 and time.monotonic()-self.started > 45:
            raise ValueError("bounded slice instruction/time budget exceeded")
        if a in self.constant_returns:
            esp = machine.reg_read(xr.UC_X86_REG_ESP)
            ret = struct.unpack("<I", machine.mem_read(esp, 4))[0]
            machine.reg_write(xr.UC_X86_REG_EAX, self.constant_returns[a])
            machine.reg_write(xr.UC_X86_REG_ESP, esp+4)
            machine.reg_write(xr.UC_X86_REG_EIP, ret)
            return
        if a in self.imports:
            esp = machine.reg_read(xr.UC_X86_REG_ESP)
            ret, dest, src, length = struct.unpack("<IIII", machine.mem_read(esp, 16))
            if length > 0x100000:
                raise ValueError("private memory helper length exceeds 1 MiB")
            self.on_write(machine, 0, dest, length, 0, None)
            raw = bytes([src & 255])*length if self.imports[a] == "memset" else bytes(machine.mem_read(src, length))
            machine.mem_write(dest, raw)
            machine.reg_write(xr.UC_X86_REG_EAX, dest)
            machine.reg_write(xr.UC_X86_REG_ESP, esp+4)
            machine.reg_write(xr.UC_X86_REG_EIP, ret)
            return
        if a == 0xe6ef10:
            raise ValueError("stack canary failure")
        if a not in self.instructions:
            raise ValueError(f"left admitted crypto instruction set {a:#x}")

    def run(self, entry, args):
        self.steps = 0
        self.started = time.monotonic()
        self.m.mem_write(self.STACK, struct.pack("<"+"I"*(len(args)+1), self.STOP, *args))
        self.m.reg_write(xr.UC_X86_REG_ESP, self.STACK)
        for r in ("EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP"):
            self.m.reg_write(getattr(xr, "UC_X86_REG_"+r), 0xa5a5a5a5)
        self.m.emu_start(entry, self.STOP, count=self.budget)
        if self.m.reg_read(xr.UC_X86_REG_EIP) != self.STOP:
            raise ValueError("slice did not return to sentinel")
        return {
            "entry": hex(entry), "instructions": self.steps,
            "returned_to_sentinel": True, "return_eax": hex(self.m.reg_read(xr.UC_X86_REG_EAX)),
            "admitted_functions": [{"start": hex(a), "end": hex(b)} for a, b in sorted(self.functions.items())],
        }


def main():
    im = ELF(BASE/"elf_copies/libhotgirl-x86.so")
    overlay = {int(k, 16): v for k, v in json.loads(
        (BASE/"deep_static/hotgirl_bss_overlay.json").read_text(encoding="utf8"))["overlay"].items()}
    runner = PureSlice(im, overlay, 0x739044)
    out = runner.alloc(bytes(64))
    key, msg = b"local-static-check", b"abc"
    kp, mp = runner.alloc(key), runner.alloc(msg)
    proof = runner.run(0x739044, [out, 32, kp, len(key), mp, len(msg)])
    got = bytes(runner.m.mem_read(out, 32))
    expected = hashlib.blake2b(msg, key=key, digest_size=32).digest()
    proof.update({"algorithm": "BLAKE2b keyed", "output_hex": got.hex(), "known_answer_hex": expected.hex(),
                  "matches_hashlib": got == expected})
    if got != expected:
        raise ValueError("hash algorithm known-answer mismatch")
    print("BLAKE2b known-answer matched", flush=True)
    # The KDF's password decoder is substituted with its previously verified
    # constant. Every remaining arithmetic helper stays local.
    runner2 = PureSlice(im, overlay, 0x6e6852, {0x7020a0: b"oB3z\0"})
    row = next(s for s in json.loads((BASE/"deep_static/hotgirl_strings_catalog.json").read_text(encoding="utf8"))["strings"]
               if s["decoder"] == "0x7020a0")
    out2 = runner2.alloc(bytes(32))
    seed = im.read_file(0x66efa, 32)
    sp, pp = runner2.alloc(seed), runner2.alloc(b"kht2auto-mdx\0")
    proof2 = runner2.run(0x6e6852, [out2, sp, 32, pp, 12])
    derived = bytes(runner2.m.mem_read(out2, 32))
    predicted = bytes(a ^ b for a, b in zip(seed, hashlib.blake2b(b"oB3z", key=b"kht2auto-mdx", digest_size=64).digest()))
    proof2.update({"derived_key_hex": derived.hex(), "seed_rodata_va": "0x66efa", "seed_hex": seed.hex(),
                   "password": "kht2auto-mdx", "password_length_argument": 12,
                   "domain": row["text"], "matches_XOR_BLAKE2b": derived == predicted,
                   "substituted_decoder": "0x7020a0 returns known FNV constant oB3z"})
    result = {
        "artifact_sha256": im.sha, "unicorn_version": uc.__version__,
        "native_payload_execution": False, "loader_used": False,
        "scope": "pure byte-transform slices in private Unicorn; memory helpers modeled; no Lua or resource parser execution",
        "checks": [proof, proof2],
        "passed": proof["matches_hashlib"] and proof2["matches_XOR_BLAKE2b"],
    }
    save(BASE/"deep_static/hotgirl_resource_crypto_checks.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
