"""Instruction-level verification using Capstone and mapped binary bytes."""

from __future__ import annotations

from typing import Any

from ..address_space import AddressMappingError, BinaryAddressSpace


def cross_validate_instructions(phases: dict[str, Any], addr_space: BinaryAddressSpace | None) -> dict[str, Any]:
    """Verify decoded Capstone instruction bytes directly against on-disk mapped bytes."""
    dis = phases.get("entry_disasm", {})
    if not dis.get("ok"):
        return {
            "status": "UNKNOWN",
            "instructions_checked": 0,
            "byte_verified_count": 0,
            "disagreements": [],
        }

    insns = dis.get("instructions", [])
    if addr_space is None or not insns:
        return {
            "status": "SINGLE_ENGINE_EVIDENCE",
            "instructions_checked": len(insns),
            "byte_verified_count": 0,
            "disagreements": [],
        }

    verified = 0
    disagreements: list[dict[str, Any]] = []
    for insn in insns[:64]:
        addr = int(insn["address"], 16)
        expected_hex = str(insn["bytes"]).lower()
        size = int(insn["size"])
        try:
            prov = addr_space.resolve_va(addr)
            disk_bytes = addr_space.read_mapped_bytes(prov, size).hex().lower()
            if disk_bytes == expected_hex:
                verified += 1
            else:
                disagreements.append({
                    "category": "instruction_bytes",
                    "address": hex(addr),
                    "decoded_bytes": expected_hex,
                    "disk_bytes": disk_bytes,
                    "severity": "high",
                })
        except AddressMappingError as exc:
            disagreements.append({
                "category": "instruction_address",
                "address": hex(addr),
                "error": str(exc),
                "severity": "high",
            })

    return {
        "status": "CONFLICTING" if disagreements else "DIRECTLY_VERIFIED",
        "instructions_checked": min(len(insns), 64),
        "byte_verified_count": verified,
        "disagreements": disagreements,
    }
