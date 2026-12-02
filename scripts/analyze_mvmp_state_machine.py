"""Static CFG/control-write inventory for MVMP. Never executes target code.

The graph includes conditional alternatives. Reachability here is a syntactic
candidate, not a feasibility or semantic proof. Unknown computed edges remain
explicit; control-register data-flow is never replaced by a guessed Lua ISA.
"""
from __future__ import annotations
from collections import Counter, deque
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from resolve_hotgirl_pic import ELF
from decode_hotgirl_mvmp_instructions import HANDLERS, ARITIES
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "workspace/Mobot-layer4-analysis"
OUT = BASE / "mvmp_v3_isa/phase3b"
ASM = BASE / "mvmp_v3_isa/asm/00d6c930.asm"
START, END, GOT, LOOP, FETCH, DISPATCH = 0xD6C930, 0xD8EB4B, 0xEA78F0, 0xD6D8FC, 0xD6DF65, 0xD6E4FC
CONTROL_SLOTS = {0x0C: "userdata", 0x1C: "persistent_decode_state",
                 0x20: "effective_state", 0x38: "pc_saved",
                 0x70: "previous_opcode_or_mode", 0xD8: "header_hash",
                 0x11C: "flat_slot_count", 0x138: "L_addend", 0x13C: "L_multiplier",
                 0x164: "flags64_modulus28", 0x16C: "operand_cache_mode"}


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def emit(relative, data):
    path = (OUT / relative).resolve()
    if not path.is_relative_to(OUT.resolve()):
        raise ValueError("Phase3B boundary")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        if isinstance(data, str):
            stream.write(data)
        else:
            json.dump(data, stream, indent=2, ensure_ascii=True)


def record(i):
    return {"elf_va": hex(i.address), "ghidra_va": hex(i.address+0x10000),
            "bytes_hex": i.bytes.hex(), "mnemonic": i.mnemonic, "operands": i.op_str}


def build():
    image = ELF(BASE / "elf_copies/libhotgirl-x86.so")
    with image.path.open("rb") as stream:
        fdes = {int(e["initial_location"]): int(e["address_range"])
                for e in ELFFile(stream).get_dwarf_info().EH_CFI_entries() if isinstance(e, FDE)}
    if fdes[START] != END-START:
        raise ValueError("FDE mismatch")
    insns = list(image.decoder.disasm(image.read_file(START, END-START), START))
    by_va = {i.address: i for i in insns}
    parsed = []
    for line in ASM.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([0-9a-f]{8})\s+([0-9a-f]+)\s+", line)
        if not match:
            raise ValueError("Malformed prior ASM")
        parsed.append((int(match[1], 16), bytes.fromhex(match[2])))
    if parsed != [(i.address, bytes(i.bytes)) for i in insns]:
        raise ValueError("Prior ASM differs from shipped bytes / Capstone boundaries")
    next_va = {i.address: i.address+i.size for i in insns}
    tables, unknown, edges = {}, [], {}
    for position, i in enumerate(insns):
        following = i.address+i.size
        if i.mnemonic.startswith("ret"):
            edges[i.address] = []
        elif i.mnemonic == "jmp" and i.operands[0].type == X86_OP_IMM:
            edges[i.address] = [i.operands[0].imm]
        elif i.mnemonic.startswith("j") and i.mnemonic != "jmp":
            edges[i.address] = [i.operands[0].imm, following]
        elif i.mnemonic == "jmp":
            # Admit only the observed i386 PIC jump-table shape, retaining any
            # inferred selector extent separately from verified entry bytes.
            target_reg = i.op_str
            window = insns[max(0, position-6):position]
            addition = next((x for x in reversed(window) if x.mnemonic == "add" and
                             x.operands[0].type == X86_OP_REG and
                             x.reg_name(x.operands[0].reg) == target_reg and
                             x.operands[1].type == X86_OP_REG), None)
            source = next((x for x in reversed(window) if x.mnemonic == "mov" and
                           len(x.operands) == 2 and x.operands[0].type == X86_OP_REG and
                           x.reg_name(x.operands[0].reg) == target_reg and
                           x.operands[1].type == X86_OP_MEM and x.operands[1].mem.scale == 4 and
                           x.operands[1].mem.index), None)
            if source is None or addition is None or source.operands[1].mem.base != addition.operands[1].reg:
                edges[i.address] = []
                unknown.append(record(i))
                continue
            memory = source.operands[1].mem
            table = (GOT + memory.disp) & 0xFFFFFFFF
            selector = source.reg_name(memory.index)
            limit = None
            bound_site = None
            for x in reversed(insns[max(0, position-55):position]):
                if x.mnemonic == "cmp" and len(x.operands) == 2 and x.operands[0].type == X86_OP_REG and \
                        x.operands[1].type == X86_OP_IMM and 0 <= x.operands[1].imm < 64:
                    register = x.reg_name(x.operands[0].reg)
                    aliases = {selector, selector[-2:], selector[-2:-1]+"l"}
                    if register in aliases:
                        limit = x.operands[1].imm + 1
                        bound_site = x.address
                        break
            targets, displacements = [], []
            cap = limit if limit is not None else 64
            for n in range(cap):
                try:
                    relative = struct.unpack("<i", image.read_file(table+4*n, 4))[0]
                except ValueError:
                    break
                address = (GOT+relative) & 0xFFFFFFFF
                if address not in by_va:
                    break
                targets.append(address)
                displacements.append(relative)
            if not targets:
                edges[i.address] = []
                unknown.append(record(i))
                continue
            tables[i.address] = {
                "dispatch_elf_va": hex(i.address), "table_elf_va": hex(table),
                "selector_register": selector,
                "GOT_base": hex(GOT),
                "got_base_authority": "observed PIC load/add pattern; per-path register provenance not proved",
                "observed_targets": [hex(a) for a in targets],
                "relative_i32_entries": displacements,
                "table_bytes_hex": image.read_file(table, len(targets)*4).hex(),
                "nearby_selector_bound_candidate": limit,
                "bound_site_candidate": hex(bound_site) if bound_site else None,
                "selector_extent_verified": i.address == DISPATCH,
                "edge_authority": "native entries observed; selector feasibility unproven except root dispatch",
                "complete_edge_set_claim": i.address == DISPATCH,
            }
            edges[i.address] = list(set(targets))
        else:
            edges[i.address] = [following] if following < END else []
    if edges[DISPATCH] != list(set(int(h, 16) for h in HANDLERS)):
        raise ValueError("Main dispatch disagrees with prior verified table")
    leaders = {START, LOOP, FETCH, DISPATCH}
    for i in insns:
        if i.mnemonic.startswith("j") or i.mnemonic.startswith("ret"):
            leaders.update(t for t in edges[i.address] if t in by_va)
            if next_va[i.address] < END:
                leaders.add(next_va[i.address])
    blocks, current = [], []
    for i in insns:
        if i.address in leaders and current:
            blocks.append(current)
            current = []
        current.append(i)
    if current:
        blocks.append(current)
    owner = {i.address: b[0].address for b in blocks for i in b}
    graph = {b[0].address: sorted({owner[t] for t in edges[b[-1].address] if t in owner})
             for b in blocks}
    table_unknown = {va for va in tables if va != DISPATCH}
    opaque = {int(row["elf_va"], 16) for row in unknown}
    stop = {LOOP, FETCH, DISPATCH}
    # Syntax-only control-write inventory. Explicit ESP displacement is retained:
    # temporary pushes can alias a canonical slot, so no universal alias proof.
    control = []
    for pos, i in enumerate(insns):
        for operand in i.operands:
            if operand.type == X86_OP_MEM and operand.access & CS_AC_WRITE:
                memory = operand.mem
                if memory.base and i.reg_name(memory.base) == "esp" and not memory.index and memory.disp in CONTROL_SLOTS:
                    control.append({**record(i), "slot_displacement": hex(memory.disp),
                                    "candidate_role": CONTROL_SLOTS[memory.disp],
                                    "canonical_stack_depth_proven": False,
                                    "block_elf_va": hex(owner[i.address]),
                                    "local_backward_slice": [record(x) for x in insns[max(0,pos-14):pos+1]]})
    per_handler = []
    for op, handler in enumerate(HANDLERS):
        entry = int(handler, 16)
        queue, seen, terminal = deque([entry]), set(), set()
        while queue:
            address = queue.popleft()
            if address in stop:
                terminal.add(address)
                continue
            if address in seen or address not in by_va:
                continue
            seen.add(address)
            queue.extend(edges[address])
        writes = [row for row in control if int(row["elf_va"], 16) in seen]
        backedges = [record(by_va[a]) for a in sorted(seen)
                     if any(t in stop for t in edges[a])]
        per_handler.append({
            "opcode_id": op, "entry_elf_va": handler, "base_slot_width": ARITIES[op],
            "reachable_native_instructions_syntactic": len(seen),
            "terminal_loop_entries": [hex(a) for a in sorted(terminal)],
            "backedge_sites": backedges,
            "control_write_sites": [{k: value for k,value in row.items() if k != "local_backward_slice"}
                                    for row in writes],
            "return_sites": [hex(a) for a in sorted(seen) if by_va[a].mnemonic.startswith("ret")],
            "unresolved_computed_edges": [hex(a) for a in sorted(seen & opaque)],
            "computed_edge_candidates": [hex(a) for a in sorted(seen & table_unknown)],
            "call_sites": [{"site": hex(a), "target": by_va[a].op_str}
                           for a in sorted(seen) if by_va[a].mnemonic == "call"],
            "pc_transition": None, "effective_state_transition": None,
            "all_paths_proved": False,
            "status": "CFG_INVENTORY_NOT_SEMANTIC_PROOF",
        })
    return image, insns, by_va, graph, blocks, control, tables, unknown, per_handler, fdes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("--transitions", action="store_true")
    args = parser.parse_args()
    if args.transitions:
        transitions()
        return
    image, insns, by_va, graph, blocks, control, tables, unknown, handlers, fdes = build()
    data = {
        "target_sha256": image.sha, "source_asm_sha256": sha(ASM),
        "source_asm": str(ASM.relative_to(ROOT)), "asm_bytes_independently_verified": True,
        "FDE_start": hex(START), "FDE_end_exclusive": hex(END),
        "native_instruction_count": len(insns), "basic_block_count": len(blocks),
        "CFG": [{"start_elf_va": hex(b[0].address),
                 "end_exclusive_elf_va": hex(b[-1].address+b[-1].size),
                 "instruction_count": len(b),
                 "successors": [hex(t) for t in graph[b[0].address]]} for b in blocks],
        "computed_jump_tables": list(tables.values()), "unresolved_computed_jumps": unknown,
        "control_slot_candidates": {hex(k): value for k,value in CONTROL_SLOTS.items()},
        "control_writes": control,
        "limitations": [
            "Native CFG is an overapproximation; paths and computed selector limits can be infeasible.",
            "ESP temporary-depth aliases and opaque helper effects remain unresolved in this inventory.",
            "No native/MVMP interpreter or emulator is executed.",
        ],
    }
    emit("evidence/native_cfg_inventory.json", data)
    emit("evidence/state_handler_candidates.json", handlers)
    supplemental = []
    for address in (0xD90052, 0xD8EF17, 0xD42B3F, 0xD416BD):
        if address not in fdes:
            continue
        raw = image.read_file(address, fdes[address])
        instructions = list(image.decoder.disasm(raw,address))
        path = f"asm/{address:08x}.asm"
        emit(path, "\n".join(f"{i.address:08x}  {i.bytes.hex():32} {i.mnemonic:8} {i.op_str}"
                             for i in instructions)+"\n")
        supplemental.append({
            "elf_va": hex(address), "ghidra_va": hex(address+0x10000),
            "end_exclusive_elf_va": hex(address+len(raw)),
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "decoded_bytes": sum(i.size for i in instructions), "FDE_bytes": len(raw),
            "asm_path": path, "asm_sha256": sha(OUT/path)})
    emit("evidence/supplemental_asm_manifest.json", supplemental)
    print(json.dumps({
        "instructions": len(insns), "basic_blocks": len(blocks),
        "computed_jump_tables": len(tables), "unresolved_computed_jumps": len(unknown),
        "control_write_candidates": len(control),
        "handler_candidate_sizes": {row["opcode_id"]:row["reachable_native_instructions_syntactic"]
                                    for row in handlers}},indent=2))


def transitions():
    """Review byte-anchored transitions without executing the native/VM program."""
    image, insns, by_va, _, _, _, tables, _, handlers, fdes = build()
    anchors = {}

    def anchor(label, lo, hi):
        selected = [i for i in insns if lo <= i.address < hi]
        if not selected or selected[0].address != lo or selected[-1].address+selected[-1].size != hi:
            raise ValueError(f"Non-instruction boundary: {label}")
        raw = image.read_file(lo, hi-lo)
        anchors[label] = {"elf_va": hex(lo), "ghidra_va": hex(lo+0x10000),
                         "end_exclusive": hex(hi), "bytes_hex": raw.hex(),
                         "file_offset": image.section(lo)["offset"]+lo-image.section(lo)["addr"],
                         "instructions": [record(i) for i in selected]}
        return label

    ranges = [
        ("common_F", 0xD6D970, 0xD6D9B6),
        ("bypass_F", 0xD6DF5D, 0xD6DF65),
        ("state_effective_to_persistent", 0xD6E20B, 0xD6E213),
        ("branch_source_pair", 0xD72369, 0xD723B2),
        ("branch_mode_minus_one", 0xD881E8, 0xD881F4),
        ("branch_target_bounds", 0xD722F1, 0xD72325),
        ("branch_common", 0xD881A1, 0xD881F4),
        ("op13_source_pair_prefix", 0xD6EF0A, 0xD6EF2D),
        ("op15_dest_and_type", 0xD78BB7, 0xD78C30),
        ("op15_integer64_state", 0xD7E157, 0xD7E1EA),
        ("op15_double_state", 0xD83565, 0xD8360C),
        ("op15_string_lookup", 0xD7BB56, 0xD7BBCF),
        ("op15_aux_value", 0xD78C49, 0xD78CC6),
        ("op15_nil", 0xD78C30, 0xD78C49),
        ("op15_boolean", 0xD78E2F, 0xD78E66),
        ("op15_integer64_raw", 0xD78DAB, 0xD78E02),
        ("op15_double_raw", 0xD78E02, 0xD78E2F),
        ("op21_runtime_state", 0xD7C52E, 0xD7C594),
        ("op22_extra_state", 0xD813B2, 0xD813F5),
    ]
    # Some end addresses are instruction-aligned dynamically to avoid a
    # hand-written byte span silently cutting an instruction.
    for label, lo, hi in ranges:
        if hi not in by_va:
            hi = next(i.address+i.size for i in insns if i.address < hi <= i.address+i.size)
        anchor(label, lo, hi)
    exits = {
        2: [0xD74E38,0xD78FEC], 3:[0xD8B062,0xD8D5D6],4:[0xD87FDE],
        5:[0xD7BFB0],6:[0xD7EE20,0xD7F237],7:[0xD86C7F,0xD87D56],
        8:[0xD85D63],9:[0xD794EC],11:[0xD737F0],14:[0xD7345D],
        16:[0xD731DF],17:[0xD787A1],18:[0xD76E6E],
        20:[0xD8D417,0xD8D457],26:[0xD8A05F,0xD8A09F],27:[0xD85ABC]}
    for op, starts in exits.items():
        for lo in starts:
            selected = []
            for i in insns:
                if i.address < lo:
                    continue
                selected.append(i)
                if i.mnemonic == "jmp" and i.op_str == hex(LOOP):
                    break
                if len(selected) > 20:
                    raise ValueError("Unbounded epilogue")
            anchor(f"op{op}_exit_{lo:x}",lo,selected[-1].address+selected[-1].size)

    rows = []
    normal = {2,3,5,6,7,8,9,14,17,20,26}
    for op, row in enumerate(handlers):
        row = dict(row)
        row.pop("call_sites", None)
        row["status"] = "PARTIAL_NATIVE_CONTROL_PROOF"
        row["all_paths_proved"] = False
        row["normal_return_pc"] = f"pc+{ARITIES[op]}" if op in normal else None
        row["next_effective_state"] = "F(S,H)" if op in normal else None
        row["scope"] = "normal continuation only; runtime errors/exceptions are not bytecode fallthrough"
        row["proof_anchors"] = [key for key in anchors if key.startswith(f"op{op}_exit_")]
        row["remaining_frontier"] = "Operand/predicate and helper side effects not fully semantically lifted."
        if op in (0,1,14):
            row["guarded_legacy_variants"] = "Reuse byte-reviewed boundary_walk guard, not generic pseudo-slot handling."
        if op in (4,10,11,16,18,19):
            row["taken_branch_formula"] = "pc'=pc+relative_operand; S'=F(S,H)^pair_map[pc_source]; mode'=-1"
            row["proof_anchors"] += ["branch_source_pair","branch_common","branch_mode_minus_one"]
            row["remaining_frontier"] = ("Relative numeric jump admitted for opcode19; "
                "other predicates/operand ordinal must be separately proved.")
        if op == 19:
            row["normal_return_pc"] = "pc+operand1"
            row["next_effective_state"] = "F(S,H)^pair_map[pc_source] (zero when map absent)"
        if op == 13:
            row["prefix_state_update"] = "persistent_state ^= pair_map[pc_source], if map exists"
            row["proof_anchors"] += ["op13_source_pair_prefix"]
            row["remaining_frontier"] = "Continuation from 0xd70246 may return/reinitialize VM frame; prefix is not whole opcode."
        if op == 15:
            row["guarded_local_destination"] = "1 <= B <= userdata+0x38"
            row["normal_return_pc"] = "pc+3"
            row["next_effective_state"] = (
                "type1 with -2147483647<=x<=2147483647 integer: "
                "T=F(S,H); T^u32(mixByte(T^u32(x)^(u32(x)>>16),M)+A); mode=-1. "
                "Other reviewed local literal variants: F(S,H).")
            row["proof_anchors"] += [key for key in anchors if key.startswith("op15_")]
            row["remaining_frontier"] = "Pseudo destinations and shared/opaque variants remain outside admitted local path."
        if op == 21:
            row["proof_anchors"] += ["op21_runtime_state"]
            row["remaining_frontier"] = "Reads GOT+0x3580a4 / GOT+0x35807c; values and operand provenance not proved."
        if op == 22:
            row["next_effective_state"] = "F(S,H) XOR extra_operand_value; mode=-1"
            row["proof_anchors"] += ["op22_extra_state"]
            row["remaining_frontier"] = "Proven tail formula; ESI extra operand provenance not proved."
        if op == 23:
            row["remaining_frontier"] = "State-dependent comparison/avalanche at 0xd7d3bf; flags affect width."
        rows.append(row)
    # Static import identities support cutting normal-return edges of the
    # error helper, rather than treating error avalanches as normal state.
    with image.path.open("rb") as stream:
        elf = ELFFile(stream)
        sym = elf.get_section_by_name(".dynsym")
        plt = elf.get_section_by_name(".plt")
        imports = [{"plt_elf_va": hex(plt["sh_addr"]+16*(j+1)),
                    "got_slot_elf_va": hex(r["r_offset"]),
                    "symbol": sym.get_symbol(r["r_info_sym"]).name}
                   for j,r in enumerate(elf.get_section_by_name(".rel.plt").iter_relocations())
                   if plt["sh_addr"]+16*(j+1) in (0xE6F350,0xE6FA90)]
    if {r["symbol"] for r in imports} != {"abort","longjmp"}:
        raise ValueError("Error exits import identity mismatch")
    emit("evidence/mvmp_state_transition_28.json", {
        "schema":"phase3b-native-state-transitions-v1","target_sha256":image.sha,
        "fully_solved_28_handlers":False,
        "coordinate_system":"ELF VA bias 0; Ghidra VA=ELF VA+0x10000",
        "control_slots":{hex(k):v for k,v in CONTROL_SLOTS.items()},
        "fetch_loop":hex(LOOP),"fetch":hex(FETCH),"dispatch":hex(DISPATCH),
        "equations":{"u32":"modulo 2**32","mixByte":"t=u32((x&255)*M); t^=t>>15; t^=t>>16",
                     "F":"u32((S>>5)^u32(mixByte(S^H,M)+A))"},
        "branch_sync":{"source_checkpoint_proved":True,"destination_lookup_proved":False,
                       "pure_function_of_pc_proved":False,
                       "compiler_merge_checkpoint_insertion_proved":False},
        "error_chain":{"calls":["0xd551d4","0xd42b3f","0xd43c40","0xd4415c"],
                       "static_imports":imports,
                       "assembly":["asm/00d42b3f.asm","asm/00d43c40.asm","asm/00d4415c.asm"],
                       "meaning":"abort terminates; longjmp transfers nonlocally; panic callback then abort"},
        "opcodes":rows,"anchors":anchors,
        "limitations":["Syntactic CFG is not a feasibility proof.",
                       "Unknown handler predicates must remain frontiers; no stock Lua opcode assumptions.",
                       "No target native or VM register execution performed."]})
    print(json.dumps({"transition_rows":28,"byte_anchors":len(anchors),
                      "fully_solved_28_handlers":False}))


if __name__ == "__main__":
    main()
