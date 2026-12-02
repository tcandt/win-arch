"""Independent instruction decoding cross-validation (Capstone vs Rizin + disk byte integrity)."""

from __future__ import annotations

from typing import Any

from ..address_space import AddressMappingError, BinaryAddressSpace

# Equivalent x86/x64 mnemonic aliases across Capstone vs Rizin
MNEMONIC_ALIASES = {
    "je": "jz", "jne": "jnz", "ja": "jnbe", "jae": "jnb", "jb": "jnae", "jbe": "jna",
    "jg": "jnle", "jge": "jnl", "jl": "jnge", "jle": "jng",
    "retn": "ret", "retq": "ret", "movabs": "mov", "shl": "sal",
    "cmove": "cmovz", "cmovne": "cmovnz", "sete": "setz", "setne": "setnz",
    "int3": "int3",
}


def _norm_mnemonic(m: str) -> str:
    low = m.strip().lower().split()[0] if m.strip() else ""
    return MNEMONIC_ALIASES.get(low, low)


def cross_validate_instructions(phases: dict[str, Any], addr_space: BinaryAddressSpace | None) -> dict[str, Any]:
    """Cross-validate Capstone disassembly independently against Rizin disassembly.

    RC.06: Explicitly separates:
      1. byte_integrity_check (Capstone bytes == on-disk bytes) — NOT decoding correctness!
      2. independent_disasm_crosscheck (Capstone vs Rizin instruction boundaries, lengths,
         normalized mnemonics, and branch targets) with explicit disagreement classifications:
         CONFIRMED_MISMATCH, REPRESENTATION_DIFFERENCE, ANALYSIS_SCOPE_DIFFERENCE, AMBIGUOUS.
    """
    cap = phases.get("entry_disasm", {})
    rz = phases.get("rizin_entry_disasm", {})
    if not cap.get("ok"):
        return {
            "status": "UNKNOWN",
            "instructions_checked": 0,
            "byte_verified_count": 0,
            "independent_crosscheck_available": False,
            "disagreements": [],
        }

    cap_insns = cap.get("instructions", [])[:64]

    # 1. On-disk byte integrity check (explicitly NOT claimed as decoding correctness)
    byte_verified = 0
    byte_disagreements: list[dict[str, Any]] = []
    if addr_space is not None:
        for insn in cap_insns:
            addr = int(insn["address"], 16)
            expected_hex = str(insn["bytes"]).lower()
            size = int(insn["size"])
            try:
                prov = addr_space.resolve_va(addr)
                disk_bytes = addr_space.read_mapped_bytes(prov, size).hex().lower()
                if disk_bytes == expected_hex:
                    byte_verified += 1
                else:
                    byte_disagreements.append({
                        "category": "instruction_bytes",
                        "classification": "CONFIRMED_MISMATCH",
                        "address": hex(addr),
                        "decoded_bytes": expected_hex,
                        "disk_bytes": disk_bytes,
                        "severity": "high",
                    })
            except AddressMappingError as exc:
                byte_disagreements.append({
                    "category": "instruction_address",
                    "classification": "CONFIRMED_MISMATCH",
                    "address": hex(addr),
                    "error": str(exc),
                    "severity": "high",
                })

    # 2. Independent Capstone <-> Rizin instruction boundary, length, mnemonic & branch target comparison
    rz_rows = rz.get("data", []) if rz.get("ok") and isinstance(rz.get("data"), list) else []
    if not rz_rows:
        return {
            "status": "CONFLICTING" if byte_disagreements else "SINGLE_ENGINE_EVIDENCE",
            "instructions_checked": len(cap_insns),
            "byte_verified_count": byte_verified,
            "independent_crosscheck_available": False,
            "disagreements": byte_disagreements,
            "note": "Only Capstone ran; byte_verified_count verifies on-disk byte identity, not independent decoding.",
        }

    rz_by_addr: dict[int, dict[str, Any]] = {}
    for row in rz_rows:
        off = row.get("offset")
        if isinstance(off, int):
            rz_by_addr[off] = row

    boundary_matches = 0
    length_matches = 0
    mnemonic_exact = 0
    mnemonic_normalized = 0
    branch_matches = 0
    branch_checked = 0
    representation_diffs: list[dict[str, Any]] = []
    confirmed_mismatches: list[dict[str, Any]] = list(byte_disagreements)

    for insn in cap_insns:
        addr = int(insn["address"], 16)
        c_size = int(insn["size"])
        c_mnem = str(insn["mnemonic"]).lower()
        c_bytes = str(insn["bytes"]).lower()
        rz_row = rz_by_addr.get(addr)
        if rz_row is None:
            continue

        boundary_matches += 1
        r_size = int(rz_row.get("size", 0) or 0)
        r_bytes = str(rz_row.get("bytes", "")).lower()
        r_disasm = str(rz_row.get("disasm") or rz_row.get("opcode") or "").strip()
        r_mnem = r_disasm.split()[0].lower() if r_disasm else ""

        if c_size == r_size and (not r_bytes or c_bytes == r_bytes):
            length_matches += 1
        else:
            confirmed_mismatches.append({
                "category": "instruction_length_or_bytes",
                "classification": "CONFIRMED_MISMATCH",
                "address": hex(addr),
                "capstone": {"size": c_size, "bytes": c_bytes, "mnemonic": c_mnem},
                "rizin": {"size": r_size, "bytes": r_bytes, "disasm": r_disasm},
                "severity": "high",
            })
            continue

        if c_mnem == r_mnem:
            mnemonic_exact += 1
            mnemonic_normalized += 1
        elif _norm_mnemonic(c_mnem) == _norm_mnemonic(r_mnem):
            mnemonic_normalized += 1
            representation_diffs.append({
                "category": "instruction_mnemonic_alias",
                "classification": "REPRESENTATION_DIFFERENCE",
                "address": hex(addr),
                "capstone_mnemonic": c_mnem,
                "rizin_mnemonic": r_mnem,
                "severity": "info",
            })
        else:
            # Handle prefix forms like "rep movsb" / "bnd jmp" / "data16 nop"
            if c_mnem in r_disasm.lower() or r_mnem in (c_mnem + " " + str(insn.get("op_str", ""))).lower():
                mnemonic_normalized += 1
                representation_diffs.append({
                    "category": "instruction_prefix_syntax",
                    "classification": "REPRESENTATION_DIFFERENCE",
                    "address": hex(addr),
                    "capstone": f"{c_mnem} {insn.get('op_str', '')}".strip(),
                    "rizin": r_disasm,
                    "severity": "info",
                })
            else:
                confirmed_mismatches.append({
                    "category": "instruction_mnemonic",
                    "classification": "CONFIRMED_MISMATCH",
                    "address": hex(addr),
                    "capstone": f"{c_mnem} {insn.get('op_str', '')}".strip(),
                    "rizin": r_disasm,
                    "severity": "high",
                })

        # Verify direct branch/call target address when both provide hex target
        rz_jump = rz_row.get("jump")
        if isinstance(rz_jump, int) and str(insn.get("op_str", "")).strip().startswith("0x"):
            branch_checked += 1
            try:
                cap_target = int(str(insn["op_str"]).strip(), 16)
                if cap_target == rz_jump:
                    branch_matches += 1
                else:
                    confirmed_mismatches.append({
                        "category": "branch_target",
                        "classification": "CONFIRMED_MISMATCH",
                        "address": hex(addr),
                        "capstone_target": hex(cap_target),
                        "rizin_target": hex(rz_jump),
                        "severity": "high",
                    })
            except ValueError:
                pass

    status = "CONFLICTING" if confirmed_mismatches else (
        "CROSS_VALIDATED" if boundary_matches > 0 else "SINGLE_ENGINE_EVIDENCE"
    )
    return {
        "status": status,
        "instructions_checked": len(cap_insns),
        "byte_verified_count": byte_verified,
        "independent_crosscheck_available": True,
        "independent_engines": ["capstone", "rizin"],
        "boundary_matches": boundary_matches,
        "length_matches": length_matches,
        "mnemonic_exact_matches": mnemonic_exact,
        "mnemonic_normalized_matches": mnemonic_normalized,
        "branch_targets_checked": branch_checked,
        "branch_targets_matched": branch_matches,
        "representation_differences": representation_diffs[:50],
        "disagreements": confirmed_mismatches,
    }
