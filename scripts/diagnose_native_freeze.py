"""Small native-library packaging probe; never runs a target program."""
import faulthandler
import sys

faulthandler.enable()
print("before imports", flush=True)
import unicorn as u
import capstone
print("imported", u.__version__, capstone.__version__, flush=True)
mu = u.Uc(u.UC_ARCH_X86, u.UC_MODE_32)
print("created engine", flush=True)
mu.mem_map(0x400000, 0x2000)
mu.mem_write(0x401000, bytes.fromhex("b878563412"))
print("mapped", flush=True)
def hook(engine, address, size, data):
    pass
mu.hook_add(u.UC_HOOK_CODE, hook)
print("hook registered", flush=True)
mu.emu_start(0x401000, 0x401005, count=100, timeout=2000000)
print("emulated", flush=True)
print(mu.query(u.UC_QUERY_TIMEOUT), flush=True)
