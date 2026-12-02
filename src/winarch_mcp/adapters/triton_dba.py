"""Dynamic Binary Analysis (symbolic execution, taint tracking, AST slicing) via Triton."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .common import failure, target_file

try:
    import triton
except ImportError:  # pragma: no cover
    triton = None  # type: ignore[assignment]

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None  # type: ignore[assignment]


TRITON_ARCHS = {
    "x86": "X86",
    "x64": "X86_64",
    "arm": "ARM32",
    "arm64": "AARCH64",
}


def _parse_int(value: str | int, default: int = 0) -> int:
    if isinstance(value, int):
        return value
    text = str(value).strip()
    return int(text, 0) if text else default


def _load_slice(
    target: str | Path | None, hex_bytes: str | None, rva: str | None, size: int, arch: str,
) -> tuple[str, bytes, int]:
    if hex_bytes is not None:
        cleaned = "".join(hex_bytes.replace("0x", "").split())
        return ("x64" if arch == "auto" else arch.lower()), bytes.fromhex(cleaned), 0x401000
    path = target_file(target or "")
    raw = path.read_bytes()
    if raw[:2] == b"MZ" and pefile is not None:
        with pefile.PE(data=raw, fast_load=True) as pe:
            detected = arch.lower()
            if detected == "auto":
                detected = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64"}.get(pe.FILE_HEADER.Machine, "x64")
            base = pe.OPTIONAL_HEADER.ImageBase
            target_rva = _parse_int(rva, pe.OPTIONAL_HEADER.AddressOfEntryPoint) if rva else pe.OPTIONAL_HEADER.AddressOfEntryPoint
            if target_rva >= base and target_rva < base + pe.OPTIONAL_HEADER.SizeOfImage:
                target_rva -= base
            off = pe.get_offset_from_rva(target_rva)
            return detected, raw[off : off + size], base + target_rva
    return ("x64" if arch == "auto" else arch.lower()), raw[:size], 0x401000


def triton_analyze(
    *,
    target: str | Path | None = None,
    hex_bytes: str | None = None,
    arch: str = "auto",
    rva: str | None = None,
    size: int = 128,
    max_instructions: int = 64,
    concrete_registers: dict[str, int] | None = None,
    symbolize_registers: list[str] | None = None,
    taint_registers: list[str] | None = None,
    simplify_registers: list[str] | None = None,
) -> dict[str, Any]:
    """Run Triton symbolic execution, taint propagation, and AST simplification on a code slice."""
    if triton is None:
        return failure(
            "dependency_missing",
            "triton-library is not installed. Run: pip install --pre triton-library",
            missing="triton-library",
        )
    if not target and not hex_bytes:
        return failure("invalid_argument", "Provide either 'target' or 'hex_bytes'.")
    if not 1 <= size <= 8192:
        return failure("invalid_argument", "size must be between 1 and 8192.")
    if not 1 <= max_instructions <= 1000:
        return failure("invalid_argument", "max_instructions must be between 1 and 1000.")

    try:
        resolved_arch, code, base_va = _load_slice(target, hex_bytes, rva, size, arch)
    except (OSError, ValueError) as exc:
        return failure("invalid_input", str(exc))

    if resolved_arch not in TRITON_ARCHS:
        return failure("invalid_argument", f"Unsupported Triton arch '{resolved_arch}'.")

    ctx = triton.TritonContext()
    ctx.setArchitecture(getattr(triton.ARCH, TRITON_ARCHS[resolved_arch]))
    ctx.setMode(triton.MODE.ALIGNED_MEMORY, True)

    def _get_reg(name: str) -> Any:
        reg_obj = getattr(ctx.registers, name.lower(), None)
        if reg_obj is None:
            raise ValueError(f"Unknown register '{name}' for arch {resolved_arch}.")
        return reg_obj

    try:
        for reg_name, val in (concrete_registers or {}).items():
            ctx.setConcreteRegisterValue(_get_reg(reg_name), int(val))
        for reg_name in (symbolize_registers or []):
            ctx.symbolizeRegister(_get_reg(reg_name), reg_name.lower())
        for reg_name in (taint_registers or []):
            ctx.taintRegister(_get_reg(reg_name))
    except ValueError as exc:
        return failure("invalid_argument", str(exc))

    ctx.setConcreteMemoryAreaValue(base_va, code)
    pc = base_va
    end_va = base_va + len(code)
    trace: list[dict[str, Any]] = []

    for _ in range(max_instructions):
        if pc < base_va or pc >= end_va:
            break
        opcode = ctx.getConcreteMemoryAreaValue(pc, min(16, end_va - pc))
        inst = triton.Instruction(pc, opcode)
        try:
            ctx.processing(inst)
        except Exception as exc:
            trace.append({"address": hex(pc), "error": str(exc)})
            break
        trace.append({
            "address": hex(inst.getAddress()),
            "disassembly": inst.getDisassembly(),
            "size": inst.getSize(),
            "is_tainted": bool(inst.isTainted()),
            "is_symbolized": bool(inst.isSymbolized()),
            "is_branch": bool(inst.isBranch()),
        })
        if inst.getType() in {getattr(triton.OPCODE.X86, "RET", -1), getattr(triton.OPCODE.X86, "HLT", -1)}:
            break
        next_pc = ctx.getConcreteRegisterValue(ctx.getRegister(triton.REG.X86_64.RIP if resolved_arch == "x64" else triton.REG.X86.EIP)) if resolved_arch in {"x86", "x64"} else pc + inst.getSize()
        pc = next_pc if base_va <= next_pc < end_va else pc + inst.getSize()

    ast_ctx = ctx.getAstContext()
    monitored = simplify_registers or (
        ["rax", "rbx", "rcx", "rdx", "rsi", "rdi"] if resolved_arch == "x64"
        else ["eax", "ebx", "ecx", "edx", "esi", "edi"] if resolved_arch == "x86"
        else []
    )
    register_states: dict[str, dict[str, Any]] = {}
    for reg_name in monitored:
        reg_obj = getattr(ctx.registers, reg_name.lower(), None)
        if reg_obj is None:
            continue
        sym_ast = ctx.getRegisterAst(reg_obj)
        simplified = ctx.simplify(sym_ast, True)
        register_states[reg_name.lower()] = {
            "concrete": hex(ctx.getConcreteRegisterValue(reg_obj)),
            "tainted": bool(ctx.isRegisterTainted(reg_obj)),
            "symbolized": bool(ctx.isRegisterSymbolized(reg_obj)),
            "ast_simplified": str(simplified)[:512],
        }

    return {
        "ok": True,
        "available": True,
        "engine": "triton",
        "arch": resolved_arch,
        "base_address": hex(base_va),
        "instructions_processed": len(trace),
        "trace": trace,
        "registers": register_states,
        "path_constraints_count": len(ctx.getPathConstraints()),
        "ast_nodes_allocated": ast_ctx.getAstContext() if hasattr(ast_ctx, "getAstContext") else None,
    }
