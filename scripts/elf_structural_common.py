"""Shared read-only primitives for the December 2026 ELF structural pass."""
import bisect
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
from resolve_elf_pic_bss import ELF, EXPECTED, OUT, ROOT, Rejected, engine

DEEP = OUT / "deep_static"
TARGET = OUT / "elf_copies/libhotgirl-x86.so"
PROTECTED = [
    DEEP / "hotgirl_bss_overlay.json", DEEP / "bss_unicorn_checks.json",
    DEEP / "data_layout_followup.json", OUT / "LAYER4_STRINGS_AND_DATA.md",
    DEEP / "initializer_inventory.json", DEEP / "data_structure.json",
]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(name):
    return json.loads((DEEP / name).read_text(encoding="utf-8"))


def original_cohort(elf, inventory):
    """Re-evaluate the original strict BSS-only rule without rewriting outputs."""
    from resolve_elf_pic_bss import Arithmetic, get_code
    admitted, remaining = [], []
    for row in inventory["arrays"][".init_array"]["rows"]:
        va = int(row["raw_pointer_addend"], 16)
        identity = dict(slot_index=row["slot_index"], initializer_va=hex(va))
        if row["classification"] != "straight_line_candidate_needs_value_analysis":
            remaining.append(dict(**identity, reason="outside prior 213-candidate set"))
            continue
        try:
            code = get_code(elf, va)
            models = [Arithmetic(elf, b).run(code) for b in (0, 0x10000000)]
            if not models[0].writes:
                raise Rejected("no explicit BSS write")
            writes = [dict(**w, sampled_values={hex(b): models[n].writes[j]["value"]
                                                for n, b in enumerate((0, 0x10000000))})
                      for j, w in enumerate(models[0].writes)]
            admitted.append(dict(**identity, writes=writes))
        except Rejected as error:
            remaining.append(dict(**identity, reason=str(error)))
    return admitted, remaining


def start():
    snapshots = {str(p): sha(p) for p in [TARGET, *PROTECTED]}
    if snapshots[str(TARGET)] != EXPECTED:
        raise ValueError("ELF SHA-256 mismatch")
    return ELF(TARGET.read_bytes()), snapshots


def finish(snapshots):
    if any(sha(p) != digest for p, digest in snapshots.items()):
        raise ValueError("ELF or protected prior artifact changed")


def provenance(script, inputs, passed=True):
    paths = list(dict.fromkeys([TARGET, *PROTECTED, Path(__file__), ROOT / "scripts/resolve_elf_pic_bss.py",
                               *[Path(x) for x in inputs]]))
    return dict(schema_version=1, generated_at_utc=datetime.now(timezone.utc).isoformat(),
                coordinate_system="ELF_VA zero-based; end exclusive; no Ghidra image-base adjustment",
                script=dict(path=str(Path(script).resolve()), sha256=sha(script)),
                inputs=[dict(path=str(p.resolve()), sha256=sha(p)) for p in paths],
                self_test_passed=passed)


def publish(name, value, script, inputs, snapshots):
    finish(snapshots)
    value["provenance"] = provenance(script, inputs)
    destination = DEEP / name
    if destination in PROTECTED:
        raise ValueError("protected artifact")
    destination.write_text(json.dumps(value, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def entropy(data):
    if not data:
        return 0.0
    size = len(data)
    return math.log2(size) - sum(n * math.log2(n) for n in Counter(data).values()) / size


def merge_ranges(ranges):
    result = []
    for lo, hi in sorted(ranges):
        if result and lo <= result[-1][1]:
            result[-1][1] = max(hi, result[-1][1])
        else:
            result.append([lo, hi])
    return result


def leb(data, p, signed=False):
    value, shift = 0, 0
    while p < len(data):
        byte = data[p]
        p += 1
        value |= (byte & 127) << shift
        shift += 7
        if not byte & 128:
            if signed and byte & 64:
                value -= 1 << shift
            return value, p
        if shift > 64:
            break
    raise ValueError("invalid LEB128")


def encoded(data, p, encoding, section_va, apply=True):
    if encoding == 255:
        raise ValueError("omitted encoded pointer")
    origin = p
    form = encoding & 15
    if form in (1, 9):
        value, p = leb(data, p, form == 9)
    else:
        fmt = {0: "<I", 2: "<H", 3: "<I", 4: "<Q",
               10: "<h", 11: "<i", 12: "<q"}.get(form)
        if fmt is None:
            raise ValueError("unsupported pointer encoding")
        value = struct.unpack_from(fmt, data, p)[0]
        p += struct.calcsize(fmt)
    if apply:
        application = encoding & 0x70
        if application == 0x10:
            value += section_va + origin
        elif application:
            raise ValueError("unsupported relative pointer base")
        if encoding & 0x80:
            raise ValueError("indirect pointer cannot establish FDE range")
    return value, p


def fde_ranges(elf):
    """Decode CIE/FDE ranges, not CFA instructions. Reject unsupported records."""
    section = elf.by_name[".eh_frame"]
    data, base = elf.blob(section), section["addr"]
    cies, ranges, issues, cursor = {}, [], [], 0
    while cursor + 4 <= len(data):
        record = cursor
        length = struct.unpack_from("<I", data, cursor)[0]
        if length == 0:
            break
        if length == 0xFFFFFFFF or length < 4 or cursor + 4 + length > len(data):
            raise ValueError("unsupported/truncated EH frame record")
        end = cursor + 4 + length
        pointer_pos = cursor + 4
        identity = struct.unpack_from("<I", data, pointer_pos)[0]
        p = pointer_pos + 4
        try:
            if identity == 0:
                version = data[p]
                p += 1
                aug_end = data.index(0, p, end)
                aug = data[p:aug_end].decode("ascii")
                p = aug_end + 1
                if version not in (1, 3):
                    raise ValueError("unsupported CIE version")
                _, p = leb(data, p)
                _, p = leb(data, p, True)
                if version == 1:
                    p += 1
                else:
                    _, p = leb(data, p)
                encoding = 0
                if aug.startswith("z"):
                    aug_size, p = leb(data, p)
                    aug_limit = p + aug_size
                    for char in aug[1:]:
                        if char == "R":
                            encoding = data[p]
                            p += 1
                        elif char == "L":
                            p += 1
                        elif char == "P":
                            pe = data[p]
                            p += 1
                            # Personality value is skipped, never dereferenced.
                            _, p = encoded(data, p, pe & 15, base, False)
                        elif char != "S":
                            raise ValueError("unsupported CIE augmentation")
                    if p > aug_limit or aug_limit > end:
                        raise ValueError("invalid CIE augmentation size")
                elif aug:
                    raise ValueError("unrecognized non-z CIE augmentation")
                cies[record] = dict(encoding=encoding, augmentation=aug)
            else:
                cie = cies[pointer_pos - identity]
                lo, p = encoded(data, p, cie["encoding"], base)
                size, p = encoded(data, p, cie["encoding"] & 15, base, False)
                if size <= 0 or p > end:
                    raise ValueError("invalid FDE range")
                if cie["augmentation"].startswith("z"):
                    size_aug, p = leb(data, p)
                    if p + size_aug > end:
                        raise ValueError("invalid FDE augmentation")
                owner = elf.section(lo, size)
                if not owner["flags"] & 4:
                    raise ValueError("FDE outside executable section")
                ranges.append(dict(start=lo, end=lo + size, fde_va=base + record,
                                   cie_va=base + pointer_pos - identity))
        except (ValueError, KeyError, IndexError, struct.error) as exc:
            issues.append(dict(record_va=hex(base + record), reason=str(exc)))
        cursor = end
    unique = {(r["start"], r["end"]): r for r in ranges}
    ranges = sorted(unique.values(), key=lambda r: (r["start"], r["end"]))
    return ranges, dict(cie_count=len(cies), fde_count=len(ranges), issues=issues,
                        section_sha256=hashlib.sha256(data).hexdigest())


def symbol_name(elf, symtab, index):
    table = elf.sections[symtab]
    if table["entsize"] != 16 or (index + 1) * 16 > table["size"]:
        raise ValueError("symbol out of bounds")
    name = struct.unpack_from("<I", elf.raw, table["offset"] + index * 16)[0]
    strings = elf.blob(elf.sections[table["link"]])
    end = strings.find(b"\0", name)
    if not 0 <= name <= end:
        raise ValueError("invalid symbol name")
    return strings[name:end].decode("utf-8", errors="replace")


def plt_map(elf):
    from capstone.x86 import X86_OP_MEM
    section = elf.by_name[".plt"]
    mapping, evidence = {}, []
    slots = {p: r for p, r in elf.relocations.items() if r["table"] == ".rel.plt"}
    got = elf.by_name[".got.plt"]["addr"]
    # Verify each actual jmp operand against its relocation cell.
    for ins in engine().disasm(elf.blob(section), section["addr"]):
        if ins.mnemonic != "jmp" or not ins.operands or ins.operands[0].type != X86_OP_MEM:
            continue
        mem = ins.operands[0].mem
        if mem.index or mem.segment:
            continue
        reg = ins.reg_name(mem.base) if mem.base else None
        if reg not in (None, "ebx"):
            continue
        cell = ((got if reg else 0) + mem.disp) & 0xFFFFFFFF
        if cell in slots:
            r = slots[cell]
            name = symbol_name(elf, r["symtab"], r["symbol"])
            mapping[ins.address] = name
            evidence.append(dict(plt_va=hex(ins.address), got_cell_va=hex(cell),
                                 symbol_name=name, relocation_type=r["type"]))
    return mapping, evidence


def cfg(elf, entry, ranges, plt, max_instructions=30000):
    """Reachability within FDE, bounded DFS otherwise; indirect edges stay unknown."""
    from capstone import CS_GRP_JUMP, CS_GRP_RET
    from capstone.x86 import X86_OP_IMM
    owners = [r for r in ranges if r["start"] <= entry < r["end"]]
    owner = min(owners, key=lambda r: r["end"] - r["start"]) if owners else None
    text = elf.by_name[".text"]
    lo, hi = (owner["start"], owner["end"]) if owner else (
        entry, min(entry + 65536, text["addr"] + text["size"]))
    source = "eh_frame_FDE" if owner else "cfg_dfs_fallback"
    instructions, edges, unresolved, external = {}, [], [], []
    todo, leaders = [entry], {entry}
    md = engine()
    while todo:
        pc = todo.pop()
        while lo <= pc < hi and pc not in instructions:
            if len(instructions) >= max_instructions:
                unresolved.append(dict(va=hex(pc), reason="instruction_budget"))
                todo.clear()
                break
            ins = next(md.disasm(elf.read(pc, min(15, hi - pc)), pc, count=1), None)
            if ins is None:
                unresolved.append(dict(va=hex(pc), reason="undecodable"))
                break
            instructions[pc] = ins
            following = pc + ins.size
            jump = ins.group(CS_GRP_JUMP) or ins.mnemonic.startswith("loop")
            if ins.group(CS_GRP_RET) or ins.mnemonic in ("ud2", "hlt", "int", "sysenter"):
                break
            if jump:
                if ins.operands[0].type == X86_OP_IMM:
                    dest = ins.operands[0].imm & 0xFFFFFFFF
                    if lo <= dest < hi:
                        edges.append((pc, dest))
                        leaders.add(dest)
                        todo.append(dest)
                    else:
                        external.append(dict(insn_va=hex(pc), target_va=hex(dest),
                                             plt_symbol=plt.get(dest)))
                else:
                    unresolved.append(dict(va=hex(pc), reason="indirect_jump"))
                if ins.mnemonic == "jmp":
                    break
                if following < hi:
                    edges.append((pc, following))
                    leaders.add(following)
                    todo.append(following)
                break
            # Calls are counted but never followed.
            if following < hi:
                edges.append((pc, following))
            pc = following
    addresses = set(instructions)
    ordered = sorted(instructions.values(), key=lambda i: i.address)
    for a, b in edges:
        if b not in addresses:
            unresolved.append(dict(va=hex(a), target_va=hex(b), reason="edge_target_unavailable"))
    # Cyclic DFS edges, distinct from backward-address edges.
    adjacency = {}
    for a, b in edges:
        if a in addresses and b in addresses:
            adjacency.setdefault(a, []).append(b)
    color, backs = {}, []
    if entry in addresses:
        stack = [(entry, False)]
        while stack:
            node, done = stack.pop()
            if done:
                color[node] = 2
                continue
            if color.get(node):
                continue
            color[node] = 1
            stack.append((node, True))
            for child in reversed(adjacency.get(node, [])):
                if color.get(child) == 1:
                    backs.append((node, child))
                elif not color.get(child):
                    stack.append((child, False))
    plt_calls, internal_calls, indirect_calls = Counter(), Counter(), []
    for ins in ordered:
        if ins.mnemonic != "call":
            continue
        if ins.operands[0].type == X86_OP_IMM:
            dest = ins.operands[0].imm & 0xFFFFFFFF
            if dest in plt:
                plt_calls[plt[dest]] += 1
            elif dest != ins.address + ins.size:
                internal_calls[hex(dest)] += 1
        else:
            indirect_calls.append(hex(ins.address))
    result = dict(boundary_source=source, start_va=hex(lo), end_va=hex(hi),
                  fde_va=hex(owner["fde_va"]) if owner else None,
                  entry_inside_fde=bool(owner and owner["start"] != entry),
                  instruction_count=len(instructions),
                  basic_blocks=len(leaders & addresses),
                  jcc=sum(i.mnemonic != "jmp" and (
                      i.group(CS_GRP_JUMP) or i.mnemonic.startswith("loop")) for i in ordered),
                  back_edges=[dict(source_va=hex(a), target_va=hex(b)) for a, b in backs],
                  backward_address_edges=sum(b <= a for a, b in edges),
                  plt_calls=dict(plt_calls), internal_calls=dict(internal_calls),
                  indirect_calls=indirect_calls,
                  tail_call_or_chunked_function=bool(external), outside_boundary_branches=external,
                  unresolved_edges=unresolved)
    return result, ordered, edges


def self_test():
    assert leb(b"\xe5\x8e\x26", 0) == (624485, 3)
    assert leb(b"\x7c", 0, True) == (-4, 1)
    assert merge_ranges([[1, 3], [2, 5], [7, 8]]) == [[1, 5], [7, 8]]
    cie_body = struct.pack("<I", 0) + b"\x01zR\0\x01\x7c\x08\x01\x1b" + b"\0" * 3
    cie = struct.pack("<I", len(cie_body)) + cie_body
    pointer_position = len(cie) + 4
    initial_position = pointer_position + 4
    body = struct.pack("<IiI", pointer_position, 0x400000 - (0x1000 + initial_position), 32) + bytes(4)
    data = cie + struct.pack("<I", len(body)) + body + bytes(4)
    class Fixture:
        by_name = {".eh_frame": dict(addr=0x1000)}
        def blob(self, section): return data
        def section(self, va, size):
            assert (va, size) == (0x400000, 32)
            return dict(flags=6)
    ranges, info = fde_ranges(Fixture())
    assert len(ranges) == 1 and ranges[0]["start"] == 0x400000 and not info["issues"]
    return dict(passed=True, cases=["uleb", "sleb", "range_union", "pcrel_zR_fde"])


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", required=True)
    parser.parse_args()
    print(json.dumps(self_test()))
