"""Evidence-backed Win32 callback, CRT initializer, and PE64 .pdata function seed recovery."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import capstone
import pefile
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from ..address_space import AddressMappingError, BinaryAddressSpace
from .common import failure, target_file

# Win32 / CRT APIs that take a function pointer callback argument.
CALLBACK_APIS: dict[str, str] = {
    "DialogBoxParamW": "DialogProc",
    "DialogBoxParamA": "DialogProc",
    "DialogBoxIndirectParamW": "DialogProc",
    "DialogBoxIndirectParamA": "DialogProc",
    "CreateDialogParamW": "DialogProc",
    "CreateDialogParamA": "DialogProc",
    "SetTimer": "TimerProc",
    "CreateThread": "ThreadProc",
    "_beginthreadex": "ThreadProc",
    "_beginthread": "ThreadProc",
    "EnumWindows": "EnumWindowsProc",
    "EnumChildWindows": "EnumChildProc",
    "SetWindowsHookExW": "HookProc",
    "SetWindowsHookExA": "HookProc",
    "SetWindowLongW": "SubclassOrWndProc",
    "SetWindowLongA": "SubclassOrWndProc",
    "SetWindowLongPtrW": "SubclassOrWndProc",
    "SetWindowLongPtrA": "SubclassOrWndProc",
    "RegisterClassW": "WindowProcStruct",
    "RegisterClassA": "WindowProcStruct",
    "RegisterClassExW": "WindowProcStruct",
    "RegisterClassExA": "WindowProcStruct",
    "SetUnhandledExceptionFilter": "ExceptionFilter",
    "AddVectoredExceptionHandler": "VectoredHandler",
}

INVALID_PROLOGUE_MNEMONICS = {"hlt", "in", "out", "cli", "sti", "lidt", "lgdt", "int", "ud2"}


def _validate_function_entry(
    md: capstone.Cs,
    text_blob: bytes,
    text_va: int,
    candidate_va: int,
) -> tuple[bool, str]:
    """Validate that candidate_va inside .text decodes cleanly as a plausible function entry."""
    off = candidate_va - text_va
    if off < 0 or off >= len(text_blob):
        return False, "outside_text"
    # Check boundary before entry (section start, int3/nop padding, or ret)
    boundary_ok = off == 0 or (off >= 1 and text_blob[off - 1] in (0xCC, 0x90, 0xC3))
    if not boundary_ok and off >= 3 and text_blob[off - 3] == 0xC2:
        boundary_ok = True
    # Decode up to 24 instructions to verify clean instruction stream
    insns = list(md.disasm(text_blob[off : off + 96], candidate_va, count=24))
    if not insns:
        return False, "decode_failed"
    if insns[0].mnemonic in INVALID_PROLOGUE_MNEMONICS:
        return False, "invalid_first_insn"
    reached_term = False
    for ins in insns:
        if ins.mnemonic in INVALID_PROLOGUE_MNEMONICS:
            return False, f"invalid_insn_{ins.mnemonic}"
        if ins.mnemonic in {"ret", "retf", "jmp", "call"} or ins.mnemonic.startswith("j"):
            reached_term = True
            break
    if not reached_term and len(insns) < 3:
        return False, "no_control_flow_terminator"
    return True, "boundary_and_linear_decode_ok" if boundary_ok else "linear_decode_ok"


def discover_validated_function_seeds(target: str | Path) -> dict[str, Any]:
    """Recover callback API targets, .CRT$XCU initializers, and PE64 .pdata entries with strict validation."""
    try:
        path = target_file(target)
        space = BinaryAddressSpace.from_file(path)
    except (OSError, ValueError, AddressMappingError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    if not space.format_name.startswith("PE"):
        return failure("unsupported_format", "Callback/initializer recovery supports PE binaries.", status="UNSUPPORTED")

    bitness = space.bitness
    image_base = space.image_base
    raw = path.read_bytes()

    with pefile.PE(data=raw, fast_load=True) as pe:
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
            ]
        )

        # 1. Build IAT slot VA -> API name map
        iat_map: dict[int, tuple[str, str]] = {}
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = entry.dll.decode("ascii", "replace")
            for imp in entry.imports:
                if imp.name and imp.address:
                    name = imp.name.decode("ascii", "replace")
                    iat_map[int(imp.address)] = (dll, name)

        # 2. PE64 .pdata RUNTIME_FUNCTION entries
        pdata_entries: list[dict[str, Any]] = []
        for exc_entry in getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", []) or []:
            b_rva = int(exc_entry.struct.BeginAddress)
            e_rva = int(exc_entry.struct.EndAddress)
            pdata_entries.append({
                "rva": hex(b_rva),
                "va": hex(image_base + b_rva),
                "end_rva": hex(e_rva),
                "size": max(0, e_rva - b_rva),
                "source": "pe64_pdata_runtime_function",
            })

        # Locate .text and .rdata sections
        text_sec = next((s for s in pe.sections if s.Characteristics & 0x20000000), None)
        if text_sec is None:
            return failure("no_code_section", "No executable section found.")
        text_rva = int(text_sec.VirtualAddress)
        text_va = image_base + text_rva
        text_blob = text_sec.get_data()[: max(text_sec.Misc_VirtualSize, text_sec.SizeOfRawData)]
        text_end = text_va + len(text_blob)

        iat_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IAT"]]
        iat_end_va = image_base + int(iat_dir.VirtualAddress) + int(iat_dir.Size) if iat_dir.Size else 0

        rdata_secs = [
            (
                s.Name.rstrip(b"\0").decode("ascii", "replace"),
                image_base + int(s.VirtualAddress),
                s.get_data()[: max(s.Misc_VirtualSize, s.SizeOfRawData)],
            )
            for s in pe.sections
            if not (s.Characteristics & 0x20000000)
        ]

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if bitness == 64 else capstone.CS_MODE_32)
    md.detail = True

    callbacks: list[dict[str, Any]] = []
    seen_cb: set[tuple[int, str]] = set()
    ptr_size = 8 if bitness == 64 else 4

    # 3. Disassemble .text in bounded chunks (or full .text up to 2MB) to inspect callback API callsites
    scan_limit = min(len(text_blob), 2 * 1024 * 1024)
    insns = list(md.disasm(text_blob[:scan_limit], text_va))

    for idx, ins in enumerate(insns):
        if ins.mnemonic != "call":
            continue
        target_api: tuple[str, str] | None = None
        if ins.operands and ins.operands[0].type == X86_OP_MEM:
            mem = ins.operands[0].mem
            if bitness == 32 and mem.base == 0 and mem.index == 0:
                target_api = iat_map.get(mem.disp & 0xFFFFFFFF)
            elif bitness == 64 and mem.base == capstone.x86.X86_REG_RIP:
                target_api = iat_map.get(ins.address + ins.size + mem.disp)

        if target_api is None:
            continue
        dll, api_name = target_api
        # Strip A/W or check exact match
        cb_role = CALLBACK_APIS.get(api_name)
        if cb_role is None:
            continue

        # Look backward up to 31 instructions within the same call-site basic block for .text pointer arguments
        for back in range(1, 32):
            if idx - back < 0:
                break
            prev = insns[idx - back]
            if prev.mnemonic in {"call", "ret", "retf", "jmp", "int3"}:
                break
            cand_va: int | None = None
            how = ""
            if bitness == 32 and prev.mnemonic == "push" and prev.operands and prev.operands[0].type == X86_OP_IMM:
                cand_va = prev.operands[0].imm & 0xFFFFFFFF
                how = f"x86_push_before_{api_name}"
            elif bitness == 32 and prev.mnemonic == "mov" and len(prev.operands) == 2 and prev.operands[1].type == X86_OP_IMM:
                cand_va = prev.operands[1].imm & 0xFFFFFFFF
                how = f"x86_mov_struct_before_{api_name}"
            elif bitness == 64 and prev.mnemonic == "lea" and len(prev.operands) == 2 and prev.operands[1].type == X86_OP_MEM:
                pm = prev.operands[1].mem
                if pm.base == capstone.x86.X86_REG_RIP:
                    cand_va = prev.address + prev.size + pm.disp
                    how = f"x64_lea_rip_before_{api_name}"
            elif bitness == 64 and prev.mnemonic == "mov" and len(prev.operands) == 2 and prev.operands[1].type == X86_OP_IMM:
                cand_va = prev.operands[1].imm & 0xFFFFFFFFFFFFFFFF
                how = f"x64_mov_imm_before_{api_name}"

            if cand_va is not None and text_va <= cand_va < text_end:
                valid, vreason = _validate_function_entry(md, text_blob, text_va, cand_va)
                if valid and (cand_va, api_name) not in seen_cb:
                    seen_cb.add((cand_va, api_name))
                    callbacks.append({
                        "va": hex(cand_va),
                        "rva": hex(cand_va - image_base),
                        "callback_role": cb_role,
                        "api": f"{dll}!{api_name}",
                        "callsite_va": hex(ins.address),
                        "pointer_load_va": hex(prev.address),
                        "mechanism": how,
                        "validation": vreason,
                        "confidence": "DIRECTLY_VERIFIED",
                    })

    # 4. Validate .CRT$XIA..XCZ initializer tables immediately following IAT in .rdata
    initializers: list[dict[str, Any]] = []
    seen_init: set[int] = set()
    unpack_fmt = "<Q" if bitness == 64 else "<I"
    for sec_name, sec_va, sec_blob in rdata_secs:
        if ".rdata" not in sec_name.lower():
            continue
        sec_end = sec_va + len(sec_blob)
        start_off = (iat_end_va - sec_va) if (sec_va <= iat_end_va < sec_end) else 0
        start_off = max(ptr_size, (start_off + ptr_size - 1) & ~(ptr_size - 1))
        limit = min(len(sec_blob) - ptr_size, start_off + 0x200)
        for off in range(start_off, max(start_off, limit), ptr_size):
            prev_val = struct.unpack_from(unpack_fmt, sec_blob, off - ptr_size)[0]
            val = struct.unpack_from(unpack_fmt, sec_blob, off)[0]
            next_val = struct.unpack_from(unpack_fmt, sec_blob, off + ptr_size)[0] if off + 2 * ptr_size <= len(sec_blob) else 0
            if not (text_va <= val < text_end):
                continue
            prev_is_null_or_text = (prev_val == 0) or (text_va <= prev_val < text_end and prev_val in seen_init)
            next_is_null_or_text = (next_val == 0) or (text_va <= next_val < text_end)
            if not (prev_is_null_or_text and next_is_null_or_text):
                continue
            valid, vreason = _validate_function_entry(md, text_blob, text_va, val)
            if valid and vreason == "boundary_and_linear_decode_ok" and val not in seen_init:
                seen_init.add(val)
                initializers.append({
                    "va": hex(val),
                    "rva": hex(val - image_base),
                    "slot_va": hex(sec_va + off),
                    "section": sec_name,
                    "mechanism": "crt_xcu_null_bracketed_initializer",
                    "validation": vreason,
                    "confidence": "INFERRED",
                })
                # Also check if this initializer pushes an atexit destructor pointer inside its short body
                fn_off = val - text_va
                for init_ins in md.disasm(text_blob[fn_off : fn_off + 48], val, count=12):
                    if init_ins.mnemonic in {"ret", "retf", "int3"}:
                        break
                    dtor_va: int | None = None
                    if bitness == 32 and init_ins.mnemonic == "push" and init_ins.operands and init_ins.operands[0].type == X86_OP_IMM:
                        dtor_va = init_ins.operands[0].imm & 0xFFFFFFFF
                    elif bitness == 64 and init_ins.mnemonic == "lea" and len(init_ins.operands) == 2 and init_ins.operands[1].type == X86_OP_MEM:
                        pm = init_ins.operands[1].mem
                        if pm.base == capstone.x86.X86_REG_RIP:
                            dtor_va = init_ins.address + init_ins.size + pm.disp
                    if dtor_va is not None and text_va <= dtor_va < text_end and dtor_va not in seen_init:
                        dv, dr = _validate_function_entry(md, text_blob, text_va, dtor_va)
                        if dv and dr == "boundary_and_linear_decode_ok":
                            seen_init.add(dtor_va)
                            initializers.append({
                                "va": hex(dtor_va),
                                "rva": hex(dtor_va - image_base),
                                "slot_va": hex(init_ins.address),
                                "section": ".text",
                                "mechanism": "atexit_dtor_from_crt_initializer",
                                "validation": dr,
                                "confidence": "INFERRED",
                            })

    return {
        "ok": True,
        "target": str(path),
        "bitness": bitness,
        "image_base": hex(image_base),
        "callback_count": len(callbacks),
        "callbacks": callbacks,
        "initializer_count": len(initializers),
        "initializers": initializers,
        "pdata_count": len(pdata_entries),
        "pdata_entries": pdata_entries,
    }
