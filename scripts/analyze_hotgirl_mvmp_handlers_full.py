"""Build byte-bound local CFG evidence for every MVMP opcode without execution."""
from __future__ import annotations

import argparse
from collections import Counter, deque
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
from capstone import CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from resolve_hotgirl_pic import BASE, ELF, EXPECTED

DEEP = BASE / "deep_static"
OUT = DEEP / "hotgirl_mvmp_opcode_table_full.json"
ASM = DEEP / "mvmp_executor_native/00d6c930.asm"
ISA = BASE / "mvmp_v3_isa/evidence/mvmp_v3_isa_table.json"
BATCH = BASE / "mvmp_v3_isa/evidence/new_ghidra_batch_inventory.json"
START, END, GOT = 0xD6C930, 0xD8EB4B, 0xEA78F0
FIRST_HANDLER = 0xD6E4FE
DISPATCH = 0xD6E4FC
ARITY_VA, TABLE_VA = 0x97AED, 0x9624C


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def identity(path):
    raw = path.read_bytes()
    return {"path": path.relative_to(BASE).as_posix(),
            "sha256": sha(raw), "bytes": len(raw)}


def reg(insn, operand):
    return insn.reg_name(operand.reg) if operand.type == X86_OP_REG else None


def root(name):
    aliases = {"al": "eax", "ah": "eax", "ax": "eax",
               "bl": "ebx", "bh": "ebx", "bx": "ebx",
               "cl": "ecx", "ch": "ecx", "cx": "ecx",
               "dl": "edx", "dh": "edx", "dx": "edx",
               "si": "esi", "di": "edi", "bp": "ebp", "sp": "esp"}
    return aliases.get(name, name)


def immediate(insn):
    return insn.operands[0].imm if insn.operands and insn.operands[0].type == X86_OP_IMM else None


class Evidence:
    def __init__(self):
        self.elf = ELF(BASE / "elf_copies/libhotgirl-x86.so")
        self.instructions = list(self.elf.decoder.disasm(
            self.elf.read_file(START, END - START), START))
        self.by_va = {i.address: i for i in self.instructions}
        self.positions = {i.address: n for n, i in enumerate(self.instructions)}
        if (self.instructions[-1].address + self.instructions[-1].size != END
                or sum(i.size for i in self.instructions) != END - START):
            raise ValueError("executor disassembly does not consume exact FDE range")
        self.asm_lines = {}
        for number, line in enumerate(ASM.read_text(encoding="utf-8").splitlines(), 1):
            match = re.match(r"^([0-9a-f]{8})  ([0-9a-f]+)\s+", line)
            if not match:
                raise ValueError("unexpected ASM format")
            address, raw = int(match[1], 16), bytes.fromhex(match[2])
            if address not in self.by_va or bytes(self.by_va[address].bytes) != raw:
                raise ValueError(f"ASM byte identity mismatch at {address:#x}")
            self.asm_lines[address] = number
        if set(self.asm_lines) != set(self.by_va):
            raise ValueError("ASM instruction inventory differs from fresh ELF disassembly")
        self.direct_targets = {immediate(i) for i in self.instructions
                               if i.group(1) and immediate(i) is not None}
        self.tables, self.unresolved_tables = self.discover_tables()
        self.table_by_jump = {int(t["dispatch_elf_va"], 0): t for t in self.tables}

    def witness(self, start, end=None):
        end = end or (start + self.by_va[start].size)
        raw = self.elf.read_file(start, end - start)
        return {"elf_va": hex(start), "end_exclusive_elf_va": hex(end),
                "bytes_hex": raw.hex(), "sha256": sha(raw),
                "asm_line": self.asm_lines.get(start),
                "instructions": [
                    {"elf_va": hex(i.address), "asm": i.mnemonic + " " + i.op_str}
                    for i in self.instructions[
                        self.positions[start]:] if i.address < end]}

    def row(self, insn):
        return {"elf_va": hex(insn.address), "asm_line": self.asm_lines[insn.address],
                "bytes_hex": bytes(insn.bytes).hex(),
                "asm": (insn.mnemonic + " " + insn.op_str).rstrip()}

    def discover_tables(self):
        """Admit guarded signed-offset tables with a local saved-GOT reload."""
        tables, unknown = [], []
        for pos, jump in enumerate(self.instructions):
            if jump.mnemonic != "jmp" or immediate(jump) is not None:
                continue
            jr = reg(jump, jump.operands[0])
            prefix = self.instructions[max(0, pos - 16):pos]
            found = None
            for n in range(len(prefix) - 1, -1, -1):
                add = prefix[n]
                if (add.mnemonic == "add" and len(add.operands) == 2
                        and reg(add, add.operands[0]) == jr
                        and add.operands[1].type == X86_OP_REG):
                    found = n
                    break
                if any(root(jump.reg_name(r)) == root(jr) for r in add.regs_access()[1]):
                    break
            if found is None or found < 1:
                unknown.append({"dispatch_elf_va": hex(jump.address),
                                "reason": "no locally proven register offset addition"})
                continue
            add = prefix[found]
            load = prefix[found - 1]
            br = reg(add, add.operands[1])
            if not (load.mnemonic == "mov" and reg(load, load.operands[0]) == jr
                    and load.operands[1].type == X86_OP_MEM):
                unknown.append({"dispatch_elf_va": hex(jump.address),
                                "reason": "no adjacent signed-offset table load"})
                continue
            mem = load.operands[1].mem
            if not (load.reg_name(mem.base) == br and mem.index and mem.scale == 4):
                unknown.append({"dispatch_elf_va": hex(jump.address),
                                "reason": "table address form is not base+index*4"})
                continue
            index = load.reg_name(mem.index)
            got_load = None
            for candidate in reversed(prefix[:found - 1]):
                if br not in [root(candidate.reg_name(r)) for r in candidate.regs_access()[1]]:
                    continue
                ops = candidate.operands
                if (candidate.mnemonic == "mov" and reg(candidate, ops[0]) == br
                        and ops[1].type == X86_OP_MEM
                        and candidate.reg_name(ops[1].mem.base) == "esp"
                        and not ops[1].mem.index and ops[1].mem.disp == 0x10):
                    got_load = candidate
                break
            table_va = (GOT + mem.disp) & 0xFFFFFFFF
            if got_load is None:
                unknown.append({"dispatch_elf_va": hex(jump.address),
                                "candidate_table_elf_va": hex(table_va),
                                "reason": "GOT base not freshly reloaded from saved slot in local window"})
                continue
            guard, compare, count = None, None, None
            for j in range(found - 2, -1, -1):
                candidate = prefix[j]
                if candidate.mnemonic != "ja" or j < 1:
                    continue
                cmp_pos = j - 1
                while cmp_pos >= 0 and prefix[cmp_pos].mnemonic == "mov":
                    cmp_pos -= 1
                cmp = prefix[cmp_pos] if cmp_pos >= 0 else None
                if not cmp or cmp.mnemonic != "cmp" or cmp.operands[1].type != X86_OP_IMM:
                    continue
                compared = reg(cmp, cmp.operands[0])
                if not compared or not 0 <= cmp.operands[1].imm <= 255:
                    continue
                bounded = root(compared) == index and cmp.operands[0].size == 4
                for transform in prefix[cmp_pos + 1:found - 1]:
                    if (transform.mnemonic == "movzx" and reg(transform, transform.operands[0]) == index
                            and reg(transform, transform.operands[1]) == compared):
                        bounded = True
                if not bounded:
                    for transform in prefix[max(0, cmp_pos - 3):cmp_pos]:
                        if (transform.mnemonic == "movzx" and reg(transform, transform.operands[0]) == index
                                and reg(transform, transform.operands[1]) == compared):
                            bounded = True
                if bounded:
                    guard, compare, count = candidate, cmp, cmp.operands[1].imm + 1
                    break
            if guard is None:
                unknown.append({"dispatch_elf_va": hex(jump.address),
                                "candidate_table_elf_va": hex(table_va),
                                "reason": "no local unsigned bounded index proof"})
                continue
            index_changes = []
            for candidate in prefix:
                if not compare.address < candidate.address < load.address:
                    continue
                if index not in [root(candidate.reg_name(r)) for r in candidate.regs_access()[1]]:
                    continue
                if (candidate.mnemonic == "movzx"
                        and reg(candidate, candidate.operands[0]) == index
                        and root(reg(candidate, candidate.operands[1])) == index):
                    continue
                index_changes.append(hex(candidate.address))
            if index_changes:
                unknown.append({"dispatch_elf_va": hex(jump.address),
                                "candidate_table_elf_va": hex(table_va),
                                "reason": "index is modified between comparison and table load",
                                "index_write_sites": index_changes})
                continue
            between = [i for i in prefix if guard.address < i.address <= load.address]
            bypass = [i.address for i in between if i.address in self.direct_targets]
            if bypass:
                unknown.append({"dispatch_elf_va": hex(jump.address),
                                "candidate_table_elf_va": hex(table_va),
                                "reason": "direct target can bypass local guard",
                                "bypass_targets": [hex(a) for a in bypass]})
                continue
            raw = self.elf.read_file(table_va, 4 * count)
            offsets = struct.unpack("<" + "i" * count, raw)
            destinations = [(GOT + x) & 0xFFFFFFFF for x in offsets]
            if any(a not in self.by_va for a in destinations):
                raise ValueError(f"table has target outside exact executor boundaries: {table_va:#x}")
            tables.append({
                "dispatch_elf_va": hex(jump.address), "table_elf_va": hex(table_va),
                "index_register": index, "entry_count": count,
                "signed_offset_base_elf_va": hex(GOT), "table_bytes_hex": raw.hex(),
                "table_sha256": sha(raw),
                "entries": [{"index": n, "slot_elf_va": hex(table_va + n * 4),
                             "signed_i32": value, "target_elf_va": hex(destinations[n])}
                            for n, value in enumerate(offsets)],
                "guard": self.row(guard), "compare": self.row(compare),
                "saved_got_load": self.row(got_load),
                "machine_witness": self.witness(compare.address, jump.address + jump.size),
                "proof_scope": "guard fallthrough; static potential targets, without feasibility assertion",
            })
        return tables, unknown

    def successors(self, address):
        insn = self.by_va[address]
        target = immediate(insn)
        nxt = address + insn.size
        if insn.mnemonic == "jmp":
            if target is not None:
                return [(target, "direct_jump")]
            table = self.table_by_jump.get(address)
            if table:
                return [(int(row["target_elf_va"], 0), "guarded_signed_table")
                        for row in table["entries"]]
            return []
        if insn.group(1):
            return [(target, "conditional_taken"), (nxt, "conditional_fallthrough")]
        if insn.mnemonic.startswith("ret") or insn.mnemonic in ("ud2", "hlt"):
            return []
        return [(nxt, "call_return_assumed" if insn.mnemonic == "call" else "fallthrough")]

    def reachable(self, entry):
        seen, edges, exits, queue, parent = set(), [], [], deque([entry]), {}
        while queue:
            address = queue.popleft()
            if address in seen:
                continue
            if address < FIRST_HANDLER or address not in self.by_va or address == DISPATCH:
                exits.append({"target_elf_va": hex(address),
                              "kind": "executor_iteration_or_external_boundary"})
                continue
            seen.add(address)
            insn = self.by_va[address]
            successors = self.successors(address)
            if not successors:
                exits.append({"source_elf_va": hex(address),
                              "kind": "unresolved_computed_jump" if insn.mnemonic == "jmp"
                              else "native_return_or_trap"})
            for destination, kind in successors:
                if destination is None:
                    continue
                edges.append((address, destination, kind))
                if destination not in parent:
                    parent[destination] = (address, kind)
                queue.append(destination)
        return seen, sorted(set(edges)), exits, parent

    def path(self, entry, target, parents):
        addresses, current = [target], target
        while current != entry and current in parents and len(addresses) <= len(parents):
            current = parents[current][0]
            addresses.append(current)
        if current != entry:
            return None
        addresses.reverse()
        raw = b"".join(bytes(self.by_va[a].bytes) for a in addresses if a in self.by_va)
        return {"entry_elf_va": hex(entry), "target_elf_va": hex(target),
                "instruction_vas": [hex(a) for a in addresses],
                "ordered_instruction_bytes_sha256": sha(raw),
                "path_feasibility": "not established; CFG reachability only"}

    def summarize(self, opcode, arity, entry, prior):
        seen, edges, exits, parents = self.reachable(entry)
        selected = [self.by_va[a] for a in sorted(seen)]
        calls, memory_writes, stack_writes, comparisons = [], [], [], []
        for insn in selected:
            if insn.mnemonic == "call":
                calls.append({**self.row(insn),
                              "target_elf_va": None if immediate(insn) is None else hex(immediate(insn)),
                              "callee_semantics": "unresolved"})
            for operand in insn.operands:
                if operand.type != X86_OP_MEM or not operand.access & CS_AC_WRITE:
                    continue
                row = {**self.row(insn), "memory_operand": insn.op_str.split(",")[0],
                       "bytes_written": operand.size,
                       "stack_base": insn.reg_name(operand.mem.base) == "esp",
                       "index_register": insn.reg_name(operand.mem.index) or None,
                       "displacement": operand.mem.disp}
                if row["stack_base"] and not operand.mem.index:
                    stack_writes.append(row)
                else:
                    memory_writes.append(row)
            if insn.mnemonic in ("cmp", "test"):
                comparisons.append(self.row(insn))
        digest = sha(json.dumps(edges, separators=(",", ":")).encode("utf-8"))
        unique_calls = Counter(row["target_elf_va"] or "computed" for row in calls)
        status = {
            "opcode_id": opcode, "handler_elf_va": hex(entry),
            "handler_ghidra_va": hex(entry + 0x10000),
            "dispatch_slot_elf_va": hex(TABLE_VA + opcode * 4),
            "arity_table_slot_elf_va": hex(ARITY_VA + opcode),
            "base_slot_count": arity,
            "slot_count_formula": "3 + ((flags >> 4) & 1)" if opcode == 13 else
            "2 | ((flags >> 5) & 1)" if opcode == 23 else str(arity),
            "coverage_status": "all_dispatch_entries_reviewed_local_cfg_partial_semantics",
            "complete_handler_semantics": False,
            "prior_semantics": prior.get("exact_semantics"),
            "semantic_review_owner": "parent" if opcode == 15 else "this_analysis",
            "local_cfg": {
                "reachable_instruction_count": len(seen), "potential_edge_count": len(edges),
                "edge_sha256": digest, "instruction_vas": [hex(a) for a in sorted(seen)],
                "computed_table_sites": [t["dispatch_elf_va"] for t in self.tables
                                         if int(t["dispatch_elf_va"], 0) in seen],
                "exits": exits,
                "guard_feasibility": "not evaluated",
                "call_policy": "do not descend; continuation is a may-return edge",
            },
            "direct_callee_counts": dict(sorted(unique_calls.items())),
            "calls": calls,
            "nonstack_or_indexed_memory_writes": memory_writes,
            "stack_writes": stack_writes,
            "comparisons": comparisons,
            "entry_witness": self.witness(entry, entry + self.by_va[entry].size),
            "functional_effects": [],
            "operand_resolution": {"status": "partial",
                                   "source": "typed numeric, parser type and auxiliary arrays",
                                   "unresolved": "per-op guarded register/pseudo-slot resolution"},
            "pc_and_state_effects": {
                "status": "stack-slot write observations; context-sensitive semantics require witnesses",
                "literal_esp_pc_0x38_writes": [x for x in stack_writes if x["displacement"] == 0x38],
                "literal_esp_state_0x1c_0x20_0xd8_writes": [
                    x for x in stack_writes if x["displacement"] in (0x1C, 0x20, 0xD8)],
                "stack_base_caveat": "raw ESP displacements are not normalized across temporary call arguments",
            },
            "unknowns": ["CFG includes mutually exclusive and potentially infeasible paths.",
                         "Unresolved computed jumps stop traversal; no Lua opcode-number analogy is used.",
                         "Memory-write inventory alone does not establish table/key/call semantics."],
        }
        for insn in selected:
            if insn.mnemonic != "jmp" or immediate(insn) != 0xD6D8FC:
                continue
            pos = self.positions[insn.address]
            window = self.instructions[max(0, pos - 12):pos + 1]
            status["pc_and_state_effects"].setdefault("iteration_exit_windows", []).append({
                "window": self.witness(window[0].address, insn.address + insn.size),
                "path": self.path(entry, insn.address, parents),
                "interpretation": "EDI is the next slot PC at common iteration boundary; "
                                  "stack+0x70 is the handler marker"})
        return status, (seen, edges, parents)


EFFECTS = {
    0: [("guarded_tvalue_copy", "Guarded local path copies all 12 bytes of source TValue "
         "to destination; other pseudo-slot variants remain partial.", 0xD7C8FD, 0xD7C921)],
    1: [("guarded_integer_literal", "Integer-literal path writes TValue tag0x15 and its "
         "64-bit payload; integer pseudo-slot destinations have separate branches.",
         0xD7C733, 0xD7C759)],
    2: [("guarded_integer_result", "A reachable result path writes tag0x15 and a zero "
         "64-bit payload, then advances PC by5. Another copies the top TValue to a "
         "local slot and pops one TValue. Operator identity remains unresolved.",
         0xD74E05, 0xD74E4A),
        ("guarded_result_transfer", "Copy top 12-byte TValue to local destination, pop12 "
         "bytes from Lua top, then PC+=5 and marker=2.", 0xD78FBE, 0xD79000)],
    3: [("guarded_float_arithmetic_result", "Reachable floating branches perform subtraction, "
         "multiplication or division and store a double TValue tag5 at the resolved "
         "local destination; PC+=5. Selector association is not yet complete.",
         0xD8B030, 0xD8B074),
        ("guarded_integer_result", "Reachable integer branch stores 64-bit result with "
         "tag0x15, PC+=5 and marker3.", 0xD8D5B5, 0xD8D5E6)],
    4: [("conditional_pc_fallthrough", "A resolved predicate can be inverted by a decoded "
         "mode field; true fallthrough advances PC by6 and records marker4. Alternative "
         "branch target and complete predicate semantics remain unresolved.",
         0xD87FC1, 0xD87FF4)],
    5: [("guarded_result_transfer", "Copy top12-byte TValue to a local destination, pop12 "
         "bytes, then PC+=4 and marker5. The operation producing that result is partial.",
         0xD7BF7E, 0xD7BFC4)],
    6: [("guarded_result_transfer", "One reachable path copies Lua-top TValue to a local "
         "destination and pops12 bytes, then PC+=5 and marker6.", 0xD7EDF6, 0xD7EE38),
        ("guarded_nil_result", "A native-helper result test can select a nil tag0 at a "
         "local destination, followed by PC+=5 and marker6.", 0xD7F20F, 0xD7F24B)],
    7: [("guarded_indexed_tvalue_write", "An indexed object location receives an entire "
         "12-byte TValue after an optional write-barrier helper, followed by PC+=5 "
         "and marker7. Table/key operand association remains partial.",
         0xD86C4E, 0xD86C93)],
    8: [("guarded_result_transfer", "Copy Lua-top TValue to a local destination and pop12 "
         "bytes, then PC+=3 and marker8.", 0xD85D39, 0xD85D7B)],
    9: [("guarded_helper_update", "Calls helper0xd8f441 with per-PC auxiliary cache and "
         "resolved slot pointer; a nonzero return continues at PC+3, marker9. Exact "
         "object/index semantics require the helper proof.",
         0xD77B88, 0xD77BCB)],
    10: [("guarded_numeric_conversion", "A reachable path tests helper0xd4155b on the "
          "value at object+0x10 and branches on its integer result. Relative-PC and "
          "type-conversion variants remain unresolved.", 0xD7A2B2, 0xD7A2D0)],
    11: [("numeric_loop_state", "Guarded local path reads three consecutive12-byte TValues. "
          "Integer and double variants use current/limit/step, write a fourth TValue "
          "holding current, update current or replace it with false, and branch through "
          "PC+3+decoded_delta. Full boundary/type guards are retained in CFG.",
          0xD73715, 0xD73953)],
    12: [("native_call_and_frame", "Calls native0xd42727 with Lua state plus decoded "
          "stack arguments, restores saved frame bookkeeping and can re-enter the "
          "executor frame-setup path. This is a call boundary, not assumed fallthrough.",
          0xD8155B, 0xD81591)],
    13: [("pair_map_state_xor", "If proto+0x78 pair-map exists, persistent state at stack+0x1c "
          "is XORed with map[PC]; execution then resolves additional operands and "
          "frame state, so this opcode cannot be treated as NOP.",
          0xD6EF0A, 0xD6EF2D),
         ("conditional_close_helper", "A reachable frame path invokes0xd45e68 when "
          "Lua-state+0x24 is nonzero, then tests proto flags bit0x10. Complete return/"
          "frame outcome remains partial.", 0xD787F2, 0xD78825)],
    14: [("guarded_local_tvalue_copy", "Copies12 bytes slot[A-1] to slot[B-1] on the "
          "validated local-slot path; PC+=3 and marker14.", 0xD7343A, 0xD7346D)],
    16: [("guarded_iterator_result", "A nonzero resolved result copies the next TValue "
          "to the preceding local slot and falls through PC+4 with marker16; zero "
          "takes a different control-flow path.", 0xD731B7, 0xD731F3)],
    17: [("guarded_result_transfer", "Copy Lua-top TValue to local destination, pop12 "
          "bytes, then PC+=4 and marker17.", 0xD7876F, 0xD787B5)],
    18: [("truth_test_conditional_relative_jump", "A local TValue is false-like when tag0, "
          "or tag2 with zero payload; all other tags are truthy. Decoded mode1 branches "
          "on truth, other modes invert it. One branch sets PC+=4/marker18; the other "
          "uses PC+decoded_delta and updates persistent decode state with the pair-map.",
          0xD76E31, 0xD76EC4),
         ("branch_decode_state_mix", "Taken relative-branch state is "
          "(old_state>>5) XOR (mix_byte((old_state XOR header_hash)&255,Lmul)+Ladd), "
          "then optional pair_map[old_PC]; marker becomes-1.",
          0xD76F04, 0xD76F4A)],
    19: [("relative_slot_pc_jump", "Sets next_PC=old_PC+decoded_operand_A, with bounds "
          "1..instruction_value_count; an invalid bound enters diagnostic/state-mix "
          "path. Successful path updates persistent state with low-byte L mix and "
          "optional pair_map[old_PC], then marker=-1.",
          0xD722EB, 0xD723B2)],
    20: [("guarded_nil_or_copy_result", "A fast-path lookup result is nil when absent, "
          "otherwise a full12-byte TValue copy to resolved destination, then PC+=6 "
          "and marker20. Lookup source/key roles remain partial.",
          0xD8D42F, 0xD8D46B)],
    21: [("state_mutation_from_locals_and_globals", "Persistent state mixes local numeric "
          "values, oldPC*0x1e2b, globals GOT+0x3580a4/GOT+0x35807c, masks a component "
          "to0x3fffffff, multiplies by0x9e3779b9 and avalanches with0x7feb352d/"
          "0x846ca68b. Then PC+=3, marker21. Global meanings are unknown.",
          0xD7C52A, 0xD7C594)],
    22: [("context_dependent_state_update", "Reachable exits change persistent state and "
          "set marker=-1 through a shared branch-state boundary. Exact local inputs/"
          "predicate and full operand roles remain unresolved.",
          0xD813D4, 0xD813EE)],
    23: [("call_context_fingerprint", "Walks up to four linked records, checking nested "
          "closure/userdata magic0x4d564d50 and field+0x28. Mixes a fingerprint and "
          "compares its low30 bits to a decoded value; mismatch avalanches persistent "
          "state. This path ends at PC+3 with marker23; optional shorter variant remains "
          "incomplete.", 0xD7D329, 0xD7D416)],
    24: [("native_call_frame_path", "A guarded mode28 path shares native0xd42727 call "
          "and frame-bookkeeping code with opcode12. Remaining closure and computed "
          "dispatch paths remain unresolved.", 0xD8155B, 0xD81591)],
    25: [("native_call_frame_path", "A guarded mode28 path reaches native0xd42727 call "
          "and frame bookkeeping. Indexed table and closure binding roles remain "
          "unresolved.", 0xD8155B, 0xD81591)],
    26: [("guarded_nil_or_copy_result", "Fast-path result selects nil tag0 or copies a "
          "12-byte TValue to destination, then PC+=4 and marker26. Exact key/source "
          "operand roles remain partial.", 0xD8A077, 0xD8A0B3)],
    27: [("guarded_numeric_or_helper_result", "Numeric fast path stores tag0x15/int64 or "
          "tag5/double, then PC+=6 and marker27. The helper result can branch to "
          "additional paths; complete operator association remains unresolved.",
          0xD849C8, 0xD84A13)],
}


def attach_effects(evidence, row, graph):
    seen, _, parents = graph
    entry = int(row["handler_elf_va"], 0)
    for kind, text, start, end in EFFECTS.get(row["opcode_id"], []):
        if start not in seen:
            raise ValueError(f"effect is not CFG reachable: opcode{row['opcode_id']} {start:#x}")
        row["functional_effects"].append({
            "kind": kind, "status": "proven_native_subpath_partial_opcode",
            "effect": text, "machine_witness": evidence.witness(start, end),
            "entry_to_effect_cfg_path": evidence.path(entry, start, parents),
            "guards": "all branch predicates on the native path; see CFG/witness",
            "all_operand_combinations_proven": False,
        })
    row["operand_resolution"]["native_cache_geometry"] = (
        "16 direct-mapped decode-cache records,28 bytes each, keyed by PC and "
        "effective state; flags select operand-key fields; cache occupancy does "
        "not change the underlying operand equation")
    row["operand_resolution"]["exact_operand_roles"] = None
    row["operand_resolution"]["complete"] = False


def build(evidence):
    prior = read_json(ISA)
    if prior["target_sha256"] != EXPECTED:
        raise ValueError("prior ISA target mismatch")
    arities = list(evidence.elf.read_file(ARITY_VA, 28))
    offsets = struct.unpack("<28i", evidence.elf.read_file(TABLE_VA, 28 * 4))
    entries = [(GOT + x) & 0xFFFFFFFF for x in offsets]
    rows = []
    for opcode, (arity, entry) in enumerate(zip(arities, entries, strict=True)):
        row, graph = evidence.summarize(opcode, arity, entry, prior["opcodes"][opcode])
        attach_effects(evidence, row, graph)
        rows.append(row)
    return {
        "schema": "hotgirl-mvmp-all-opcode-native-cfg-v1",
        "artifact_sha256": EXPECTED, "native_or_payload_execution": False,
        "executor_fde": {"start_elf_va": hex(START), "end_exclusive_elf_va": hex(END),
                         "body_sha256": sha(evidence.elf.read_file(START, END - START)),
                         "instruction_count": len(evidence.instructions),
                         "every_instruction_matches_retained_asm": True},
        "sources": [identity(ASM), identity(ISA), identity(BATCH)],
        "got_provenance": {
            "got_elf_va": hex(GOT), "saved_stack_offset": "0x10",
            "definition": evidence.witness(0xD6C93F, 0xD6C94B),
            "store": evidence.witness(0xD6C988, 0xD6C98C),
            "scope": "executor frame; reload witnesses retained per admitted computed table"},
        "table_and_arity": {
            "dispatch_table_elf_va": hex(TABLE_VA),
            "dispatch_table_bytes_hex": evidence.elf.read_file(TABLE_VA, 112).hex(),
            "arity_table_elf_va": hex(ARITY_VA), "arity_bytes_hex": bytes(arities).hex(),
            "main_dispatch_witness": evidence.witness(0xD6E4D5, 0xD6E4FE)},
        "guarded_computed_tables": evidence.tables,
        "unresolved_computed_tables": evidence.unresolved_tables,
        "opcodes": rows,
        "coverage": {"dispatch_entries": len(rows),
                     "unique_handlers": len(set(entries)),
                     "machine_admitted_computed_tables": len(evidence.tables),
                     "unresolved_computed_jumps": len(evidence.unresolved_tables),
                     "opcodes_with_concrete_partial_effects": sum(bool(r["functional_effects"]) for r in rows),
                     "full_semantics_opcodes": 0,
                     "complete_ISA": False},
        "limitations": [
            "Potential local CFG reachability is not a concrete execution trace.",
            "Bounded tables require local index guard and saved-GOT materialization.",
            "Calls are retained without executing target code or interpreting their effects.",
            "Opcode 15 semantic integration is owned by the parent analysis.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inspect", type=int, choices=range(28))
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args()
    evidence = Evidence()
    result = build(evidence)
    if args.inspect is not None:
        row = result["opcodes"][args.inspect]
        print(json.dumps({k: v for k, v in row.items() if k not in (
            "comparisons", "nonstack_or_indexed_memory_writes", "stack_writes",
            "local_cfg", "calls")},
            indent=2))
        return
    if not args.no_write:
        OUT.write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(json.dumps(result["coverage"], indent=2))


if __name__ == "__main__":
    main()
