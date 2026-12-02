"""CFG edge extraction and cross-engine validation (Capstone vs Rizin)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import capstone
from capstone.x86 import X86_OP_IMM

from ..address_space import BinaryAddressSpace


def extract_capstone_cfg_edges(
    addr_space: BinaryAddressSpace,
    functions: list[dict[str, Any]],
    *,
    max_functions: int = 0,
) -> dict[str, Any]:
    """Extract typed CFG edges from Capstone over discovered function ranges without fabricating indirect targets."""
    if addr_space.architecture not in {"x86", "x64"}:
        return {"ok": False, "status": "UNSUPPORTED", "edges": [], "edge_counts": {}}

    md = capstone.Cs(
        capstone.CS_ARCH_X86,
        capstone.CS_MODE_64 if addr_space.bitness == 64 else capstone.CS_MODE_32,
    )
    md.detail = True
    md.skipdata = True

    edge_counts: dict[str, int] = {
        "DIRECT_BRANCH": 0,
        "CONDITIONAL_BRANCH": 0,
        "FALLTHROUGH": 0,
        "DIRECT_CALL": 0,
        "INDIRECT_CALL": 0,
        "INDIRECT_BRANCH": 0,
        "RETURN": 0,
    }
    edges: list[dict[str, Any]] = []
    indirect_calls: list[dict[str, Any]] = []
    functions_analyzed = 0

    iter_funcs = functions if max_functions <= 0 else functions[:max_functions]
    for fn in iter_funcs:
        if fn.get("is_external"):
            continue
        rva_raw = fn.get("rva")
        size = int(fn.get("size", 0) or 0)
        if not rva_raw or size <= 0:
            continue
        try:
            rva = int(str(rva_raw), 16) if isinstance(rva_raw, str) else int(rva_raw)
            prov = addr_space.resolve_rva(rva)
            if not prov.get("executable"):
                continue
            base_va = int(prov["va"], 16)
            span = size
            end_raw = fn.get("end_address")
            if end_raw:
                end_int = int(str(end_raw), 16) if isinstance(end_raw, str) else int(end_raw)
                if end_int >= base_va:
                    span = max(span, end_int - base_va + 1)
            code = addr_space.read_mapped_bytes(prov, min(span, 65536))
        except Exception:
            continue

        functions_analyzed += 1
        insns = list(md.disasm(code, base_va))
        for idx, ins in enumerate(insns):
            mnem = ins.mnemonic.lower()
            next_va = ins.address + ins.size
            has_next = idx + 1 < len(insns) and insns[idx + 1].address == next_va

            if mnem in {"ret", "retf", "iret", "iretd", "iretq"}:
                edge_counts["RETURN"] += 1
                edges.append({
                    "function_rva": hex(rva),
                    "from": hex(ins.address),
                    "to": None,
                    "edge_type": "RETURN",
                    "confidence": "DIRECTLY_VERIFIED",
                })
            elif mnem == "call":
                if ins.operands and ins.operands[0].type == X86_OP_IMM:
                    target = ins.operands[0].imm & ((1 << addr_space.bitness) - 1)
                    edge_counts["DIRECT_CALL"] += 1
                    edges.append({
                        "function_rva": hex(rva),
                        "from": hex(ins.address),
                        "to": hex(target),
                        "edge_type": "DIRECT_CALL",
                        "confidence": "DIRECTLY_VERIFIED",
                    })
                else:
                    edge_counts["INDIRECT_CALL"] += 1
                    rec = {
                        "function_rva": hex(rva),
                        "from": hex(ins.address),
                        "to": "UNRESOLVED_INDIRECT_TARGET",
                        "operand": ins.op_str,
                        "edge_type": "INDIRECT_CALL",
                        "confidence": "UNKNOWN",
                    }
                    edges.append(rec)
                    if len(indirect_calls) < 200:
                        indirect_calls.append(rec)
                if has_next:
                    edge_counts["FALLTHROUGH"] += 1
            elif mnem == "jmp":
                if ins.operands and ins.operands[0].type == X86_OP_IMM:
                    target = ins.operands[0].imm & ((1 << addr_space.bitness) - 1)
                    edge_counts["DIRECT_BRANCH"] += 1
                    edges.append({
                        "function_rva": hex(rva),
                        "from": hex(ins.address),
                        "to": hex(target),
                        "edge_type": "DIRECT_BRANCH",
                        "confidence": "DIRECTLY_VERIFIED",
                    })
                else:
                    edge_counts["INDIRECT_BRANCH"] += 1
                    edges.append({
                        "function_rva": hex(rva),
                        "from": hex(ins.address),
                        "to": "UNRESOLVED_INDIRECT_TARGET",
                        "operand": ins.op_str,
                        "edge_type": "INDIRECT_BRANCH",
                        "confidence": "UNKNOWN",
                    })
            elif mnem.startswith("j") or mnem in {"loop", "loope", "loopne"}:
                if ins.operands and ins.operands[0].type == X86_OP_IMM:
                    target = ins.operands[0].imm & ((1 << addr_space.bitness) - 1)
                    edge_counts["CONDITIONAL_BRANCH"] += 1
                    edges.append({
                        "function_rva": hex(rva),
                        "from": hex(ins.address),
                        "to": hex(target),
                        "edge_type": "CONDITIONAL_BRANCH",
                        "confidence": "DIRECTLY_VERIFIED",
                    })
                if has_next:
                    edge_counts["FALLTHROUGH"] += 1
                    edges.append({
                        "function_rva": hex(rva),
                        "from": hex(ins.address),
                        "to": hex(next_va),
                        "edge_type": "FALLTHROUGH",
                        "confidence": "DIRECTLY_VERIFIED",
                    })

    return {
        "ok": True,
        "engine": "capstone",
        "functions_analyzed": functions_analyzed,
        "total_edges": sum(edge_counts.values()),
        "edge_counts": edge_counts,
        "indirect_calls_sample": indirect_calls[:50],
        "edges_sample": edges[:500],
        "all_direct_edges": {
            (e["from"], e["to"], e["edge_type"])
            for e in edges
            if e["edge_type"] in {"DIRECT_BRANCH", "CONDITIONAL_BRANCH", "DIRECT_CALL", "FALLTHROUGH"} and e["to"]
        },
        "indirect_from_addrs": {
            e["from"] for e in edges if e["edge_type"] in {"INDIRECT_CALL", "INDIRECT_BRANCH"}
        },
    }


def cross_validate_cfg(
    target: str | Path,
    addr_space: BinaryAddressSpace,
    functions: list[dict[str, Any]],
    *,
    rizin_bin: Path | None = None,
    rizin_sample_functions: int = 20,
    rizin_functions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Cross-validate Capstone CFG edges against Rizin `afbj` CFG blocks on sampled/discovered functions."""
    cap_cfg = extract_capstone_cfg_edges(addr_space, functions, max_functions=0)
    rz_checked = 0
    rz_blocks = 0
    rz_edges_total = 0
    rz_matched = 0
    rz_mismatches: list[dict[str, Any]] = []

    if rizin_bin and rizin_bin.is_file():
        rz_vas = {
            int(rf["offset"]) for rf in (rizin_functions or []) if isinstance(rf.get("offset"), int)
        }
        non_ext = [
            f for f in functions
            if not f.get("is_external") and f.get("rva") and int(f.get("size", 0) or 0) > 0
        ]
        # Prioritize user_candidate / export_or_entry that Rizin also discovered when available
        non_ext.sort(key=lambda f: (
            0 if (not rz_vas or (addr_space.image_base + int(str(f["rva"]), 16)) in rz_vas) else 1,
            0 if f.get("category") in {"export_or_entry", "user_candidate"} else 1,
            -int(f.get("size", 0) or 0),
        ))
        selected = non_ext[:rizin_sample_functions]
        if selected:
            cmds = ["aaa"]
            vas = []
            for f in selected:
                va = addr_space.image_base + int(str(f["rva"]), 16)
                vas.append(va)
                cmds.append(f"afbj @ {hex(va)}")
            proc = subprocess.run(
                [str(rizin_bin), "-q", "-e", "scr.color=0", "-c", ";".join(cmds), str(target)],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180,
            )
            if proc.returncode == 0:
                cap_edges_by_addr: list[tuple[int, str]] = [
                    (int(frm, 16), to) for frm, to, _t in cap_cfg.get("all_direct_edges", set())
                ]
                indirect_ints = {int(a, 16) for a in cap_cfg.get("indirect_from_addrs", set())}
                for line in proc.stdout.splitlines():
                    line = line.strip()
                    if not line.startswith("["):
                        continue
                    try:
                        blocks = json.loads(line)
                    except ValueError:
                        continue
                    if not blocks or not isinstance(blocks, list) or not isinstance(blocks[0], dict):
                        continue
                    rz_checked += 1
                    rz_blocks += len(blocks)
                    for blk in blocks:
                        b_addr = blk.get("addr")
                        b_size = int(blk.get("size", 0) or 0)
                        if not isinstance(b_addr, int) or b_size <= 0:
                            continue
                        b_end = b_addr + b_size
                        if any(b_addr <= ia < b_end for ia in indirect_ints):
                            continue
                        for edge_key in ("jump", "fail"):
                            tgt = blk.get(edge_key)
                            if not isinstance(tgt, int):
                                continue
                            rz_edges_total += 1
                            to_va = hex(tgt)
                            # Match either a branch/fallthrough inside this basic block OR a fallthrough to block end (sequential merge)
                            if any(b_addr <= frm_int < b_end and to == to_va for frm_int, to in cap_edges_by_addr) or (
                                edge_key == "fail" and tgt == b_end
                            ) or (
                                edge_key == "jump" and tgt == b_end
                            ):
                                rz_matched += 1
                            else:
                                rz_mismatches.append({
                                    "block_start": hex(b_addr),
                                    "block_end": hex(b_end),
                                    "edge_kind": edge_key,
                                    "rizin_target": to_va,
                                })

    cap_summary = {k: v for k, v in cap_cfg.items() if k not in {"all_direct_edges", "indirect_from_addrs"}}
    return {
        "ok": True,
        "capstone_cfg": cap_summary,
        "rizin_cfg_sample": {
            "functions_queried": rz_checked,
            "basic_blocks": rz_blocks,
            "direct_branch_edges_checked": rz_edges_total,
            "matched_with_capstone": rz_matched,
            "unmatched_edges": rz_mismatches[:50],
        },
        "status": "CROSS_VALIDATED" if (rz_checked > 0 and len(rz_mismatches) == 0) else (
            "PARTIAL_CONFLICT" if rz_mismatches else "SINGLE_ENGINE_EVIDENCE"
        ),
    }
