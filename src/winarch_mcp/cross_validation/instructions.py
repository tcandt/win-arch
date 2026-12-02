"""Independent instruction decoding cross-validation (SAMPLE and FULL profiles across Capstone, Rizin, LLVM objdump)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import capstone

from ..address_space import AddressMappingError, BinaryAddressSpace

# Equivalent x86/x64 mnemonic aliases across Capstone vs Rizin vs LLVM objdump
MNEMONIC_ALIASES = {
    "je": "jz", "jne": "jnz", "ja": "jnbe", "jae": "jnb", "jb": "jnae", "jbe": "jna",
    "jg": "jnle", "jge": "jnl", "jl": "jnge", "jle": "jng",
    "jc": "jb", "jnc": "jnb", "jpe": "jp", "jpo": "jnp",
    "retn": "ret", "retq": "ret", "retl": "ret",
    "movabs": "mov", "shl": "sal",
    "cmove": "cmovz", "cmovne": "cmovnz", "cmova": "cmovnbe", "cmovae": "cmovnb",
    "cmovb": "cmovnae", "cmovbe": "cmovna", "cmovg": "cmovnle", "cmovge": "cmovnl",
    "cmovl": "cmovnge", "cmovle": "cmovng",
    "sete": "setz", "setne": "setnz", "seta": "setnbe", "setae": "setnb",
    "setb": "setnae", "setbe": "setna", "setg": "setnle", "setge": "setnl",
    "setl": "setnge", "setle": "setng",
    "cdqe": "cwde", "cqo": "cdq", "cwd": "cdq",
    "popal": "popad", "pushal": "pushad",
    "cmpeqsd": "cmpsd", "cmpltsd": "cmpsd", "cmplesd": "cmpsd", "cmpunordsd": "cmpsd",
    "cmpneqsd": "cmpsd", "cmpnltsd": "cmpsd", "cmpnlesd": "cmpsd", "cmpordsd": "cmpsd",
    "cmpeqss": "cmpss", "cmpltss": "cmpss", "cmpless": "cmpss", "cmpunordss": "cmpss",
    "cmpneqss": "cmpss", "cmpnltss": "cmpss", "cmpnless": "cmpss", "cmpordss": "cmpss",
    "cmpeqpd": "cmppd", "cmpltpd": "cmppd", "cmplepd": "cmppd", "cmpunordpd": "cmppd",
    "cmpneqpd": "cmppd", "cmpnltpd": "cmppd", "cmpnlepd": "cmppd", "cmpordpd": "cmppd",
    "cmpeqps": "cmpps", "cmpltps": "cmpps", "cmpleps": "cmpps", "cmpunordps": "cmpps",
    "cmpneqps": "cmpps", "cmpnltps": "cmpps", "cmpnleps": "cmpps", "cmpordps": "cmpps",
    "int3": "int3",
    "ud2": "ud2", "ud2b": "ud2",
    "xchg": "xchg", "nop": "nop", "fnop": "nop",
    "movsd": "movsd", "movs": "movs",
}

LLVM_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(.+)$"
)
HEX_TARGET_RE = re.compile(r"\b0x([0-9a-fA-F]+)\b")


def _norm_mnemonic(m: str) -> str:
    tokens = m.strip().lower().split()
    if not tokens:
        return ""
    # Handle prefixes like "rep", "repe", "repne", "lock", "bnd", "data16"
    if tokens[0] in {"rep", "repe", "repz", "repne", "repnz", "lock", "bnd", "notrack", "data16"} and len(tokens) > 1:
        low = tokens[1]
    else:
        low = tokens[0]
    return MNEMONIC_ALIASES.get(low, low)


def cross_validate_instructions(phases: dict[str, Any], addr_space: BinaryAddressSpace | None) -> dict[str, Any]:
    """SAMPLE_CROSS_VALIDATION profile: Capstone vs Rizin on entry slice + disk byte integrity."""
    cap = phases.get("entry_disasm", {})
    rz = phases.get("rizin_entry_disasm", {})
    if not cap.get("ok"):
        return {
            "profile": "SAMPLE_CROSS_VALIDATION",
            "status": "UNKNOWN",
            "instructions_checked": 0,
            "byte_verified_count": 0,
            "independent_crosscheck_available": False,
            "disagreements": [],
        }

    cap_insns = cap.get("instructions", [])[:64]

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

    rz_rows = rz.get("data", []) if rz.get("ok") and isinstance(rz.get("data"), list) else []
    if not rz_rows:
        return {
            "profile": "SAMPLE_CROSS_VALIDATION",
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
        "profile": "SAMPLE_CROSS_VALIDATION",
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


def _run_llvm_objdump(target: Path, llvm_bin: str) -> dict[int, dict[str, Any]]:
    proc = subprocess.run(
        [llvm_bin, "-d", "-M", "intel", str(target)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
    )
    if proc.returncode != 0:
        return {}
    out: dict[int, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        m = LLVM_LINE_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        raw_bytes = "".join(m.group(2).split()).lower()
        asm_text = m.group(3).split("#", 1)[0].split("<", 1)[0].strip()
        parts = asm_text.split(None, 1)
        mnem = parts[0].lower() if parts else ""
        op_str = parts[1].strip() if len(parts) > 1 else ""
        out[addr] = {
            "address": addr,
            "size": len(raw_bytes) // 2,
            "bytes": raw_bytes,
            "mnemonic": mnem,
            "op_str": op_str,
            "disasm": asm_text,
        }
    return out


def _run_rizin_chunks(target: Path, rizin_bin: Path, ranges: list[tuple[int, int]], chunk_bytes: int = 8192) -> dict[int, dict[str, Any]]:
    cmds: list[tuple[int, int, str]] = []
    for va, size in ranges:
        pos = 0
        while pos < size:
            step = min(chunk_bytes, size - pos)
            # Overlap by 15 bytes when not at end of section so multi-byte instructions crossing chunk boundaries decode whole
            req_bytes = min(step + 15, size - pos)
            cmds.append((va + pos, va + pos + step, f"pDj {req_bytes} @ {hex(va + pos)}"))
            pos += step
    if not cmds:
        return {}
    out: dict[int, dict[str, Any]] = {}
    for i in range(0, len(cmds), 24):
        batch_items = cmds[i : i + 24]
        batch = ";".join(c[2] for c in batch_items)
        proc = subprocess.run(
            [str(rizin_bin), "-q", "-e", "scr.color=0", "-e", "asm.emu=false", "-e", "asm.xrefs=false", "-c", batch, str(target)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90,
        )
        if proc.returncode != 0:
            continue
        arr_idx = 0
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line.startswith("["):
                continue
            try:
                arr = json.loads(line)
            except ValueError:
                continue
            lo_va, hi_va, _ = batch_items[arr_idx] if arr_idx < len(batch_items) else (0, 1 << 64, "")
            arr_idx += 1
            for row in arr:
                off = row.get("offset")
                if isinstance(off, int) and lo_va <= off < hi_va:
                    out.setdefault(off, row)
    return out


def full_cross_validate_instructions(
    target: str | Path,
    addr_space: BinaryAddressSpace,
    *,
    rizin_bin: Path | None = None,
    llvm_objdump_bin: str | None = None,
    max_exec_bytes: int = 0,
) -> dict[str, Any]:
    """FULL_CROSS_VALIDATION profile across entire executable sections using Capstone, Rizin, and LLVM objdump."""
    if addr_space.architecture not in {"x86", "x64"}:
        return {"profile": "FULL_CROSS_VALIDATION", "status": "UNSUPPORTED", "reason": f"Unsupported arch {addr_space.architecture}"}

    llvm_exe = llvm_objdump_bin or shutil.which("llvm-objdump")
    md = capstone.Cs(
        capstone.CS_ARCH_X86,
        capstone.CS_MODE_64 if addr_space.bitness == 64 else capstone.CS_MODE_32,
    )
    md.skipdata = True

    exec_sections = [s for s in addr_space.sections if s.executable and s.virtual_size > 0]
    total_executable_bytes = sum(s.virtual_size for s in exec_sections)
    scan_ranges: list[tuple[int, int]] = []
    cap_insns: list[dict[str, Any]] = []
    ambiguous_items: list[dict[str, Any]] = []
    padding_bytes = 0
    skipdata_bytes = 0

    budget_left = max_exec_bytes if max_exec_bytes > 0 else total_executable_bytes
    for sec in exec_sections:
        if budget_left <= 0:
            break
        take = min(sec.virtual_size, budget_left)
        prov = addr_space.resolve_rva(sec.rva)
        sec_va = int(prov["va"], 16)
        blob = addr_space.read_mapped_bytes(prov, take)
        scan_ranges.append((sec_va, len(blob)))
        budget_left -= len(blob)

        for ins in md.disasm(blob, sec_va):
            is_skip = (ins.mnemonic == ".byte")
            bhex = ins.bytes.hex().lower()
            if is_skip:
                skipdata_bytes += ins.size
                ambiguous_items.append({
                    "address": hex(ins.address),
                    "size": ins.size,
                    "bytes": bhex,
                    "classification": "CODE_DATA_AMBIGUITY",
                    "reason": "Capstone skipdata byte inside executable section (likely inline jump-table or literal pool).",
                })
            elif ins.mnemonic in {"int3", "nop"}:
                padding_bytes += ins.size
            cap_insns.append({
                "address": ins.address,
                "size": ins.size,
                "bytes": bhex,
                "mnemonic": ins.mnemonic.lower(),
                "op_str": ins.op_str,
                "is_skipdata": is_skip,
            })

    llvm_map = _run_llvm_objdump(Path(target), llvm_exe) if llvm_exe else {}
    rz_map = _run_rizin_chunks(Path(target), rizin_bin, scan_ranges) if (rizin_bin and rizin_bin.is_file()) else {}

    engines_used = ["capstone"]
    if rz_map:
        engines_used.append("rizin")
    if llvm_map:
        engines_used.append("llvm-objdump")

    total_discovered = len(cap_insns)
    comparable = [i for i in cap_insns if not i["is_skipdata"]]
    total_comparable = len(comparable)
    total_compared = 0
    matched = 0
    rep_diff_count = 0
    confirmed_mismatches: list[dict[str, Any]] = []
    representation_diffs: list[dict[str, Any]] = []
    unresolved_results: list[dict[str, Any]] = []

    for ins in comparable:
        addr = ins["address"]
        c_size = ins["size"]
        c_mnem = ins["mnemonic"]
        c_bytes = ins["bytes"]

        rz_row = rz_map.get(addr)
        ll_row = llvm_map.get(addr)
        if rz_row is None and ll_row is None:
            # Check if address falls mid-instruction in another decoder due to preceding jump-table/padding alignment
            unresolved_results.append({
                "address": hex(addr),
                "capstone": f"{c_mnem} {ins['op_str']}".strip(),
                "classification": "UNRESOLVED",
                "reason": "No matching instruction boundary at exact VA in secondary engines (possible jump-table/data boundary shift).",
            })
            continue

        total_compared += 1
        all_ok = True

        for eng_name, other in (("rizin", rz_row), ("llvm-objdump", ll_row)):
            if other is None:
                continue
            o_size = int(other.get("size", 0) or 0)
            o_bytes = str(other.get("bytes", "")).lower()
            o_disasm = str(other.get("disasm") or other.get("opcode") or "").strip()
            o_mnem = o_disasm.split()[0].lower() if o_disasm else ""

            # Check size/bytes (llvm-objdump sometimes emits standalone 1-byte prefixes like lock/rep/data16)
            if o_size != c_size or (o_bytes and o_bytes != c_bytes):
                if (
                    o_size == 1
                    and o_mnem in {"lock", "rep", "repe", "repz", "repne", "repnz", "data16", "bnd", "notrack"}
                    and c_bytes.startswith(o_bytes)
                ):
                    rep_diff_count += 1
                    if len(representation_diffs) < 200:
                        representation_diffs.append({
                            "category": "standalone_prefix_split",
                            "classification": "REPRESENTATION_DIFFERENCE",
                            "engine": eng_name,
                            "address": hex(addr),
                            "capstone": f"{c_mnem} {ins['op_str']}".strip(),
                            "other_prefix": o_disasm,
                        })
                    continue
                # Classify 0x00 / jump-table / alignment tail bytes as AMBIGUOUS if inside padding/data zone
                if c_bytes.startswith("0000") or o_bytes.startswith("0000"):
                    ambiguous_items.append({
                        "address": hex(addr),
                        "engine": eng_name,
                        "capstone": {"size": c_size, "bytes": c_bytes, "mnemonic": c_mnem},
                        "other": {"size": o_size, "bytes": o_bytes, "disasm": o_disasm},
                        "classification": "AMBIGUOUS",
                        "reason": "Zero-byte padding / inline data decoded differently across linear sweeps.",
                    })
                    all_ok = False
                else:
                    confirmed_mismatches.append({
                        "category": "instruction_length_or_bytes",
                        "classification": "CONFIRMED_MISMATCH",
                        "engine": eng_name,
                        "address": hex(addr),
                        "capstone": {"size": c_size, "bytes": c_bytes, "mnemonic": c_mnem},
                        "other": {"size": o_size, "bytes": o_bytes, "disasm": o_disasm},
                    })
                    all_ok = False
                continue

            if c_mnem == o_mnem:
                pass
            elif _norm_mnemonic(c_mnem) == _norm_mnemonic(o_mnem):
                rep_diff_count += 1
                if len(representation_diffs) < 200:
                    representation_diffs.append({
                        "category": "instruction_mnemonic_alias",
                        "classification": "REPRESENTATION_DIFFERENCE",
                        "engine": eng_name,
                        "address": hex(addr),
                        "capstone_mnemonic": c_mnem,
                        "other_mnemonic": o_mnem,
                    })
            elif c_mnem in o_disasm.lower() or o_mnem in (c_mnem + " " + ins["op_str"]).lower():
                rep_diff_count += 1
                if len(representation_diffs) < 200:
                    representation_diffs.append({
                        "category": "instruction_prefix_syntax",
                        "classification": "REPRESENTATION_DIFFERENCE",
                        "engine": eng_name,
                        "address": hex(addr),
                        "capstone": f"{c_mnem} {ins['op_str']}".strip(),
                        "other": o_disasm,
                    })
            else:
                # Some instructions (e.g. LLVM `movq`/`movd` or `jmpq`/`callq` or `testb` suffixes)
                c_root = _norm_mnemonic(c_mnem.rstrip("bwlq"))
                o_root = _norm_mnemonic(o_mnem.rstrip("bwlq"))
                if c_root == o_root:
                    rep_diff_count += 1
                    if len(representation_diffs) < 200:
                        representation_diffs.append({
                            "category": "width_suffix_alias",
                            "classification": "REPRESENTATION_DIFFERENCE",
                            "engine": eng_name,
                            "address": hex(addr),
                            "capstone_mnemonic": c_mnem,
                            "other_mnemonic": o_mnem,
                        })
                else:
                    confirmed_mismatches.append({
                        "category": "instruction_mnemonic",
                        "classification": "CONFIRMED_MISMATCH",
                        "engine": eng_name,
                        "address": hex(addr),
                        "capstone": f"{c_mnem} {ins['op_str']}".strip(),
                        "other": o_disasm,
                    })
                    all_ok = False

            # Direct branch target check if Rizin provides 'jump' and Capstone has hex immediate
            if eng_name == "rizin" and isinstance(other.get("jump"), int) and ins["op_str"].strip().startswith("0x"):
                try:
                    cap_t = int(ins["op_str"].strip(), 16)
                    if cap_t != int(other["jump"]):
                        confirmed_mismatches.append({
                            "category": "branch_target",
                            "classification": "CONFIRMED_MISMATCH",
                            "engine": "rizin",
                            "address": hex(addr),
                            "capstone_target": hex(cap_t),
                            "rizin_target": hex(int(other["jump"])),
                        })
                        all_ok = False
                except ValueError:
                    pass

        if all_ok:
            matched += 1

    status = "CONFLICTING" if confirmed_mismatches else (
        "CROSS_VALIDATED" if (len(engines_used) >= 2 and matched > 0) else "SINGLE_ENGINE_EVIDENCE"
    )
    scanned_bytes = sum(sz for _, sz in scan_ranges)
    return {
        "profile": "FULL_CROSS_VALIDATION",
        "status": status,
        "independent_engines": engines_used,
        "total_executable_bytes": total_executable_bytes,
        "scanned_executable_bytes": scanned_bytes,
        "truncated": scanned_bytes < total_executable_bytes,
        "padding_or_alignment_bytes": padding_bytes,
        "skipdata_bytes": skipdata_bytes,
        "total_discovered_instructions": total_discovered,
        "total_comparable_instructions": total_comparable,
        "total_compared_instructions": total_compared,
        "matched_instructions": matched,
        "confirmed_mismatches_count": len(confirmed_mismatches),
        "representation_differences_count": rep_diff_count,
        "ambiguous_results_count": len(ambiguous_items),
        "unresolved_results_count": len(unresolved_results),
        "confirmed_mismatches": confirmed_mismatches[:100],
        "representation_differences": representation_diffs[:100],
        "ambiguous_results": ambiguous_items[:100],
        "unresolved_results": unresolved_results[:100],
    }
