"""Bounded CPU emulation with explicit data mappings and no native/API execution."""

from __future__ import annotations

from itertools import islice
from collections import deque
import json
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

from ..workspace import WorkspaceManager, file_sha256
from ..config import AppConfig, load_config
from .common import failure, target_file, run_command, missing_tool


def _emulate_in_process(
    target: str, start_rva: str, end_rva: str | None = None, *,
    registers: dict[str, int] | None = None, max_steps: int = 10000,
    memory: list[dict[str, Any]] | None = None, read_back: list[dict[str, Any]] | None = None,
    windows_environment: bool = True, trace: bool = False, execution_scope: str = "slice",
) -> dict[str, Any]:
    """Map a PE at its preferred base, emulate one slice, return registers/selected bytes."""
    if not 1 <= max_steps <= (50000 if trace else 1_000_000) or execution_scope not in {"slice", "module"}:
        return failure("invalid_argument", "max_steps must be 1..1000000.")
    try:
        path = target_file(target)
        import pefile
        import unicorn as u
        import unicorn.x86_const as x
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
        with pefile.PE(str(path), fast_load=True) as pe:
            machine = pe.FILE_HEADER.Machine
            if machine not in {0x14C, 0x8664}:
                raise ValueError("Only x86/x64 PE is supported.")
            is_64 = machine == 0x8664
            start = int(start_rva, 0)
            end = int(end_rva, 0) if end_rva is not None else start + 0x100
            size = pe.OPTIONAL_HEADER.SizeOfImage
            base = pe.OPTIONAL_HEADER.ImageBase
            if not 0 <= start < end <= size or end - start > 0x100000 or size > 128 * 1024 * 1024:
                raise ValueError("Require a <=1MiB slice inside a <=128MiB image.")
            section = pe.get_section_by_rva(start)
            if section is None or end > section.VirtualAddress + section.SizeOfRawData:
                raise ValueError("Slice must stay in one file-backed PE section.")
            raw = pe.get_data(start, end - start)
            image = pe.get_memory_mapped_image(max_virtual_address=128 * 1024 * 1024)
            executable = [(s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData))
                          for s in pe.sections if s.Characteristics & 0x20000000]
        mu = u.Uc(u.UC_ARCH_X86, u.UC_MODE_64 if is_64 else u.UC_MODE_32)
        mapped: list[tuple[int, int]] = []

        def map_bytes(address: int, length: int, data: bytes = b""):
            lo, hi = address & ~0xFFF, (address + length + 0xFFF) & ~0xFFF
            if address < 0 or length <= 0 or hi > (1 << (64 if is_64 else 32)):
                raise ValueError("Invalid mapping address/size.")
            if any(lo < b and hi > a for a, b in mapped):
                raise ValueError("Explicit memory mappings must not overlap.")
            mu.mem_map(lo, hi - lo)
            mapped.append((lo, hi))
            if data:
                mu.mem_write(address, data)

        map_bytes(base, size, image)
        stack = 0x7000000000 if is_64 else 0x70000000
        map_bytes(stack, 0x10000)
        environment = {"enabled": windows_environment, "semantics": "synthetic; not a Windows loader"}
        if windows_environment:
            teb, peb, gdt = 0x7FFDE000, 0x7FFDF000, 0x7FFDC000
            tib = bytearray(4096)
            fmt, pointer = ("<Q", 8) if is_64 else ("<I", 4)
            for offset, value in [
                (0, (1 << (pointer * 8)) - 1), (pointer, stack + 0x10000),
                (2 * pointer, stack), (0x30 if is_64 else 0x18, teb),
                (0x60 if is_64 else 0x30, peb),
            ]:
                struct.pack_into(fmt, tib, offset, value)
            map_bytes(teb, 4096, bytes(tib))
            map_bytes(peb, 4096)
            if is_64:
                mu.reg_write(x.UC_X86_REG_GS_BASE, teb)
            else:
                # UC_X86_REG_FS_BASE is an x86-64 API. Protected-mode x86 needs a real GDT descriptor.
                def descriptor(segment_base, limit, access, flags):
                    return struct.pack("<Q", (limit & 0xFFFF) | ((segment_base & 0xFFFF) << 16) |
                        (((segment_base >> 16) & 0xFF) << 32) | (access << 40) |
                        (((limit >> 16) & 0xF) << 48) | (flags << 52) |
                        (((segment_base >> 24) & 0xFF) << 56))
                table = (bytes(8) + descriptor(0, 0xFFFFF, 0x9B, 0xC) +
                         descriptor(0, 0xFFFFF, 0x93, 0xC) + descriptor(teb, 0xFFF, 0x93, 0x4))
                map_bytes(gdt, 4096, table)
                mu.reg_write(x.UC_X86_REG_GDTR, (0, gdt, 4095, 0))
                for register, selector in [(x.UC_X86_REG_CS, 8), (x.UC_X86_REG_DS, 16),
                        (x.UC_X86_REG_ES, 16), (x.UC_X86_REG_SS, 16), (x.UC_X86_REG_FS, 24)]:
                    mu.reg_write(register, selector)
            environment.update(teb=hex(teb), peb=hex(peb), segment="gs" if is_64 else "fs",
                               peb_state="zero-filled synthetic memory; fields not validated")
        reg_names = (["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp"] +
                     [f"r{i}" for i in range(8, 16)]) if is_64 else [
                         "eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp"]
        regs = {name: getattr(x, "UC_X86_REG_" + name.upper()) for name in reg_names}
        mu.reg_write(regs["rsp" if is_64 else "esp"], stack + 0xFF00)
        for name, value in (registers or {}).items():
            if name.lower() not in regs or value < 0 or value >= 1 << (64 if is_64 else 32):
                raise ValueError(f"Unsupported register/value: {name}")
            mu.reg_write(regs[name.lower()], value)
        sentinel_va: int | None = None
        if execution_scope == "module" and end_rva is None:
            sentinel_va = 0x7FFF00000000 if is_64 else 0x7FFF0000
            map_bytes(sentinel_va, 0x1000, b"\xCC" * 0x1000)
            mu.mem_write(
                stack + 0xFF00,
                struct.pack("<Q" if is_64 else "<I", sentinel_va),
            )
        if len(memory or []) > 16 or len(read_back or []) > 16:
            raise ValueError("At most 16 data mappings and 16 read-back ranges.")
        total = 0
        for item in memory or []:
            data = bytes.fromhex(item.get("hex", ""))
            length = int(item.get("size", max(1, len(data))))
            total += length
            if length < len(data) or total > 4 * 1024 * 1024:
                raise ValueError("Data mappings are limited to 4MiB.")
            map_bytes(int(item["address"], 0), length, data)
        cs = Cs(CS_ARCH_X86, CS_MODE_64 if is_64 else CS_MODE_32)
        state: dict[str, Any] = {"steps": 0, "stop_reason": "range_end"}
        execution, block_rows, blocks_seen = [], [], set()
        writes, changes = deque(maxlen=2048), deque(maxlen=2048)
        counts = {"memory_writes": 0, "register_changes": 0}
        previous = [None]
        cpu_assumptions = []

        def registers_now():
            return {name: uc_value for name, reg in regs.items() if
                    (uc_value := mu.reg_read(reg)) is not None} | {"eflags": mu.reg_read(x.UC_X86_REG_EFLAGS)}

        def register_delta():
            now = registers_now()
            if previous[0] is not None:
                address, before = previous[0]
                delta = {key: hex(value) for key, value in now.items() if before[key] != value}
                if delta:
                    counts["register_changes"] += 1
                    changes.append({"address": hex(address), "writes": delta})
            return now

        def code(uc, address, length, _):
            in_scope = (base + start <= address < base + end if execution_scope == "slice" else
                        any(base + lo <= address < base + hi for lo, hi in executable))
            if not in_scope:
                state["stop_reason"] = "left_slice"
                uc.emu_stop()
                return
            op = bytes(uc.mem_read(address, length))
            instruction = next(cs.disasm(op, address), None)
            if trace:
                before = register_delta()
                previous[0] = (address, before)
                execution.append({"address": hex(address), "rva": hex(address - base), "hex": op.hex(),
                                  "mnemonic": instruction.mnemonic if instruction else None})
                if instruction and instruction.mnemonic in {"rdtsc", "rdtscp", "cpuid"}:
                    cpu_assumptions.append({"address": hex(address), "instruction": instruction.mnemonic,
                                            "model": "Unicorn CPU model; no host/native call"})
            if instruction and instruction.mnemonic in {
                    "syscall", "sysenter", "int", "int3", "iret", "iretd", "iretq"}:
                state["stop_reason"] = "unsupported_system_instruction"
                uc.emu_stop()
                return
            state["steps"] += 1

        mu.hook_add(u.UC_HOOK_CODE, code)
        if trace:
            def block(uc, address, length, _):
                if address not in blocks_seen and len(block_rows) < 4096:
                    blocks_seen.add(address)
                    if base <= address < base + size:
                        count = min(length, 4096, base + size - address)
                        block_rows.append({"address": hex(address), "rva": hex(address - base),
                                           "size": count, "hex": bytes(mu.mem_read(address, count)).hex(),
                                           "block_bytes_truncated": count != length})
            def write(uc, access, address, length, value, _):
                counts["memory_writes"] += 1
                writes.append({"pc": hex(mu.reg_read(x.UC_X86_REG_RIP if is_64 else x.UC_X86_REG_EIP)),
                               "address": hex(address), "size": length, "value": hex(value)})
            mu.hook_add(u.UC_HOOK_BLOCK, block)
            mu.hook_add(u.UC_HOOK_MEM_WRITE, write)
        error = None
        try:
            until_addr = sentinel_va if sentinel_va is not None else (base + (end if execution_scope == "slice" else size))
            mu.emu_start(base + start, until_addr, count=max_steps, timeout=2_000_000)
            if sentinel_va is not None and mu.reg_read(x.UC_X86_REG_RIP if is_64 else x.UC_X86_REG_EIP) == sentinel_va:
                state["stop_reason"] = "returned_to_sentinel"
        except u.UcError as exc:
            state["stop_reason"] = "unmapped_or_invalid_instruction"
            error = str(exc)
        if state["steps"] >= max_steps:
            state["stop_reason"] = "step_limit"
        if mu.query(u.UC_QUERY_TIMEOUT):
            state["stop_reason"] = "time_limit"
        if trace:
            register_delta()
        reads = []
        for item in read_back or []:
            address, length = int(item["address"], 0), int(item["size"])
            if not 1 <= length <= 4096:
                raise ValueError("Read-back size must be 1..4096.")
            data = bytes(mu.mem_read(address, length))
            reads.append({"address": hex(address), "hex": data.hex(),
                          "utf8_preview": data.split(b"\0")[0].decode("utf-8", "replace")})
        completed = state["stop_reason"] == "range_end" and error is None
        return {
            "ok": error is None, "available": True, "completed": completed, **state,
            "error": error, "target": str(path), "sha256": file_sha256(path),
            "architecture": "x64" if is_64 else "x86", "image_base": hex(base),
            "start_rva": hex(start), "end_rva": hex(end),
            "registers": {name: hex(mu.reg_read(reg)) for name, reg in regs.items()},
            "read_back": reads,
            "windows_environment": environment, "execution_scope": execution_scope,
            "execution_trace": execution, "executed_blocks": block_rows,
            "last_memory_writes": list(writes), "last_register_changes": list(changes),
            "trace_counts": counts, "cpu_model_assumptions": cpu_assumptions,
            "trace_truncated": counts["memory_writes"] > len(writes) or counts["register_changes"] > len(changes),
            "final_pc": hex(mu.reg_read(x.UC_X86_REG_RIP if is_64 else x.UC_X86_REG_EIP)),
            "disassembly": [{"address": hex(i.address), "mnemonic": i.mnemonic, "op_str": i.op_str}
                            for i in islice(cs.disasm(raw, base + start), 256)],
            "limitations": ["Synthetic TIB/PEB only; OS, APIs, TLS, relocations and loader are not modeled.",
                            "Unknown calls are never silently skipped or assigned invented return values.",
                            "Execution is bounded to the selected slice or executable module sections."],
        }
    except (ImportError, OSError, ValueError, KeyError, TypeError) as exc:
        return failure("emulation_error", str(exc))
    except Exception as exc:
        return failure("emulation_error", f"CPU emulation failed ({type(exc).__name__}).")


def emulate_slice(
    target: str, start_rva: str, end_rva: str | None = None, *,
    registers: dict[str, int] | None = None, max_steps: int = 10000,
    memory: list[dict[str, Any]] | None = None, read_back: list[dict[str, Any]] | None = None,
    config: AppConfig | None = None,
    windows_environment: bool = True, trace: bool = False, execution_scope: str = "slice",
) -> dict[str, Any]:
    """Use an isolated JIT-compatible worker in packaged mode; direct CPU library in source."""
    args = {"target": target, "start_rva": start_rva, "end_rva": end_rva,
            "registers": registers, "max_steps": max_steps, "memory": memory, "read_back": read_back,
            "windows_environment": windows_environment, "trace": trace, "execution_scope": execution_scope}
    if not getattr(sys, "frozen", False):
        result = _emulate_in_process(**args)
        if trace and result.get("available"):
            cfg = config or load_config()
            output = WorkspaceManager(cfg).new_run(target_file(target), "cpu-trace")
            WorkspaceManager(cfg).write_json(output / "result.json", result)
            return compact_trace(result, output / "result.json")
        return result
    try:
        cfg = config or load_config()
        worker = cfg.tool_path("emulator_worker")
        if not worker.is_file():
            return missing_tool(worker)
        parent = cfg.workspace_dir / "emulation"
        parent.mkdir(parents=True, exist_ok=True)
        output = Path(tempfile.mkdtemp(prefix="slice-", dir=parent))
        request, response = output / "request.json", output / "result.json"
        # Relative target paths must retain the calling server's interpretation.
        args["target"] = str(target_file(target))
        request.write_text(json.dumps(args), encoding="utf-8")
        if request.stat().st_size > 10 * 1024 * 1024:
            return failure("invalid_argument", "Emulation request exceeds 10MiB.")
        result = run_command([str(worker), str(request), str(response)],
                             timeout=min(30, cfg.process_timeout), cwd=output, logs_dir=output)
        if not result["ok"]:
            return {**result, "run_dir": str(output), "backend": "isolated_unicorn_worker"}
        if not response.is_file():
            return failure("output_missing", "Emulation worker returned no result.", run_dir=str(output))
        data = json.loads(response.read_text(encoding="utf-8"))
        return {**(compact_trace(data, response) if trace else data),
                "backend": "isolated_unicorn_worker", "run_dir": str(output)}
    except (OSError, ValueError) as exc:
        return failure("emulation_worker_error", str(exc))


def compact_trace(result: dict, path: Path) -> dict:
    return {**result, "trace_report": str(path),
            "execution_trace": result.get("execution_trace", [])[:128],
            "executed_blocks": result.get("executed_blocks", [])[:64],
            "last_memory_writes": result.get("last_memory_writes", [])[-32:],
            "last_register_changes": result.get("last_register_changes", [])[-32:],
            "response_preview_only": True,
            "instructions_recorded": len(result.get("execution_trace", [])),
            "blocks_recorded": len(result.get("executed_blocks", []))}
