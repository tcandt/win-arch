"""Static MPK core def-use and control-flow evidence; never executes chunks."""
from __future__ import annotations

import collections
import hashlib
import json
import re
import struct
import sys

sys.dont_write_bytecode = True
from inspect_hotgirl_mpk_chunks import Chunk
from resolve_hotgirl_pic import BASE, EXPECTED, ELF, md, save


TARGETS = {
    "0x33c72bf1db6a3da8": "mpk/core/ActivityManager.mpk",
    "0xe0c095e488fd2e65": "mpk/core/Goal.mpk",
    "0x63b304f52afe7126": "mpk/core/GoalComposite.mpk",
    "0x13d1042b3313da3d": "mpk/core/TriggerManager.mpk",
}
ASM = BASE / "deep_static/mvmp_executor_native/00d527bc.asm"
OUTPUT = BASE / "deep_static/hotgirl_mpk_core_fsm.json"
REPORT = BASE / "reports/MPK_CORE_FSM.md"
NUMFOR_OUTPUT = BASE / "deep_static/hotgirl_ordinary_39_40_evidence.json"
SUPPLEMENT_OUTPUT = BASE / "deep_static/hotgirl_structures_supplement_provenance.json"
SUPPLEMENT_REPORT = BASE / "reports/STRUCTURES_SUPPLEMENT_PROVENANCE.md"

# Every mnemonic is attached to instructions read in the selected native VM.
SPECS = {
    0: ("MOVE", "d548dd", ["d548e1", "d548e4", "d548e7", "d548eb", "d548ee", "d548f3"],
        "R[A] = R[B]; TValue stride 12"),
    1: ("LOADK", "d52f98", ["d52f9c", "d52f9f", "d52fa6", "d52faa", "d52fae", "d52fb8"],
        "R[A] = K[Bx]"),
    3: ("LOADBOOL", "d52ef1", ["d52ef7", "d52efa", "d52efe", "d52f04", "d52f14"],
        "R[A] = boolean(B); skip next word if C != 0"),
    4: ("LOADNIL", "d52c4f", ["d52c53", "d52c58", "d52c5e", "d52c61"],
        "nil tag 0 in R[A] through R[A+B]"),
    5: ("GETUPVAL", "d5309f", ["d530a3", "d530aa", "d530ae", "d530b3", "d530ba"],
        "R[A] = dereferenced closure upvalue[B]"),
    6: ("GETTABUP", "d531b1", ["d531bb", "d531c0", "d531e9", "d531ed", "d53207", "d53218", "d53226"],
        "R[A] = upvalue[B][RK(C)]; native table lookup"),
    7: ("GETTABLE", "d52f1c", ["d52f26", "d52f2b", "d52f50", "d52f5f", "d52f69", "d52f6d", "d53218"],
        "R[A] = R[B][RK(C)]; native table lookup"),
    8: ("SETTABUP", "d533d8", ["d533e0", "d533f0", "d53414", "d53458", "d534a6", "d534b0"],
        "upvalue[A][RK(B)] = RK(C)"),
    10: ("SETTABLE", "d534bd", ["d534c7", "d534eb", "d53516", "d5351a", "d5353a", "d53597", "d5359a", "d535a1"],
         "R[A][RK(B)] = RK(C)"),
    11: ("NEWTABLE", "d52ab4", ["d52ad9", "d52ae5", "d52af5"],
         "allocate table, store pointer and table tag 0x43 in R[A]"),
    12: ("SELF", "d52c69", ["d52c6f", "d52c7b", "d52cad", "d52cb1", "d52cb4", "d52cbd", "d52cdb", "d53218"],
         "R[A+1] = R[B]; R[A] = R[B][RK(C)]"),
    13: ("ADD", "d53233", ["d53241", "d5324e", "d5325e", "d53261", "d5327e", "d532a2", "d532ab", "d532c4", "d532c8", "d54601"],
         "number/add helper; native integer fast path adds RK(B) and RK(C); R[A] overwritten"),
    14: ("SUB", "d529a5", ["d529b3", "d529c0", "d529d0", "d529d3", "d529f0", "d52a10", "d52a19", "d52a32", "d52a36", "d52a42", "d52a46"],
         "number/sub helper; native integer fast path subtracts RK(C) from RK(B); R[A] overwritten"),
    28: ("LENGTH_HELPER_d523d7", "d53847", ["d5384b", "d53851", "d5385b", "d5385c", "d53860", "d52452", "d52455", "d5245b", "d5245e", "d52461", "d5246b"],
         "R[A] output from helper d523d7 on R[B]; string fast paths use short/long length fields, table/metamethod slow paths"),
    29: ("RANGE_HELPER_d520fd", "d5386d", ["d53873", "d5387a", "d5387d", "d53886", "d53893", "d53897", "d5389e", "d538b0", "d538b7", "d538c0", "d53902"],
         "helper d520fd on range R[B..C], then R[A] copied from R[B]; helper semantics not lifted"),
    30: ("JMP", "d535aa", ["d535aa", "d535c8", "d535d2", "d535d6", "d535df", "d535e6"],
         "optional close; PC after fetch += (Bx - 131071)*4"),
    31: ("COMPARE_HELPER_d51e77", "d5303c", ["d53095", "d5364e", "d53658", "d5368d", "d53690", "d5369d"],
         "compare helper(RK(B),RK(C)); consume next JMP if result == A, otherwise skip it"),
    32: ("COMPARE_HELPER_d51a20", "d535ed", ["d53646", "d5364e", "d53658", "d5368d", "d53690", "d5369d"],
         "compare helper(RK(B),RK(C)); consume next JMP if result == A, otherwise skip it"),
    33: ("COMPARE_HELPER_d51c7f", "d52a51", ["d52aaa", "d5364e", "d53658", "d5368d", "d53690", "d5369d"],
         "compare helper(RK(B),RK(C)); consume next JMP if result == A, otherwise skip it"),
    34: ("TEST", "d5287d", ["d5287d", "d52885", "d52899", "d540a2", "d540af", "d540b6", "d540be", "d540fb", "d54105"],
         "truthiness of R[A]; consume following JMP when truthiness == boolean(C)"),
    35: ("TESTSET", "d549d7", ["d549df", "d549e5", "d549eb", "d54040", "d54046", "d5404d", "d5408b", "d54094", "d5409b"],
         "conditional R[A] = R[B], next-JMP/skip branching"),
    36: ("CALL", "d54a1b", ["d54a21", "d54a24", "d54a31", "d54a39", "d54a3f", "d54a48"],
         "callee R[A]; B-1 arguments (B=0 dynamic top); C-1 results (C=0 dynamic)"),
    37: ("TAILCALL", "d549a6", ["d549aa", "d549b0", "d549b5", "d549b8", "d549be", "d549c2", "d549cc"],
         "callee R[A]; B-1 arguments (B=0 dynamic); precall with result count -1"),
    38: ("RETURN", "d54a64", ["d54a64", "d54a96", "d54aaf", "d54ab1"],
         "return B-1 values from R[A], or dynamic top when B=0"),
    39: ("NUMFOR_LOOP", "d528b2", ["d528b6", "d528c1", "d528c4", "d528cb", "d528cf", "d528dd",
          "d528df", "d528e5", "d528ef", "d528f9", "d528fd", "d54622", "d54626", "d5462c",
          "d54636", "d54640", "d54649", "d54650", "d5465a", "d5465d", "d54667", "d5466a",
          "d5466d", "d53b03", "d53b0a", "d53b19", "d53b21", "d53b25", "d53b2b", "d53b2f",
          "d54592", "d54596", "d545a9", "d545b0", "d545b6", "d545ba", "d545bf"],
         "R[A] internal index, R[A+1] limit, R[A+2] step, R[A+3] visible index; "
         "compute index+step; if signed/ordered bounds admit, update R[A]/R[A+3] and PC += sBx*4; else fallthrough"),
    40: ("NUMFOR_PREP", "d53348", ["d5334c", "d5334f", "d53352", "d53359", "d5335f",
          "d53362", "d53368", "d5336f", "d53372", "d53381", "d5338b", "d533ac", "d533af",
          "d533b7", "d533ba", "d533bd", "d533c0", "d533c3", "d533c5", "d533d3",
          "d546d7", "d546f6", "d54700", "d54718", "d54730", "d54749", "d54755",
          "d54766", "d5478b", "d54795", "d547af", "d547b9", "d547d8", "d547e5",
          "d547fb", "d54805", "d5482d", "d54837", "d54857", "d5485d", "d54861", "d54867",
          "d5486c", "d54873"],
         "normalize limit/step/index through integer/number conversion paths, "
         "R[A] = initial-index - step; PC after fetch += sBx*4 on normal completion; conversion errors can throw"),
    41: ("TFORCALL", "d548fc", ["d548fc", "d54902", "d54914", "d54923", "d5492b", "d54946", "d5494d", "d54950"],
         "copy iterator triplet to R[A+3..A+5], call with two arguments and C results"),
    42: ("TFORLOOP", "d54982", ["d54984", "d54988", "d54990", "d54996", "d5499d", "d549a1", "d535d2"],
         "if R[A+1] tag nonzero copy R[A+1] to R[A] and take sBx jump"),
    44: ("CLOSURE", "d53930", ["d53943", "d5394a", "d5394d", "d53975", "d5397a", "d53981", "d53991", "d539b5", "d539bd"],
         "R[A] = Lua closure from direct child Proto[Bx], capture upvalues by descriptors"),
    45: ("VARARG", "d539c8", ["d539d4", "d539f3", "d53a02", "d53a0e", "d5416d", "d54194", "d54198", "d5419c", "d541a1", "d541cd", "d541d0"],
         "copy vararg values to R[A..]; B-1 values, B=0 dynamic top; unfilled output slots get nil"),
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def native_evidence():
    text = ASM.read_text(encoding="utf8")
    lines = {}
    for line in text.splitlines():
        match = re.match(r"([0-9a-f]{8})\s+([0-9a-f]+)\s+(.+)", line)
        if match:
            lines[int(match[1], 16)] = (match[2], line)
    elf = ELF(BASE / "elf_copies/libhotgirl-x86.so")
    for instruction in md().disasm(elf.read_file(0xd523d7, 0xe3), 0xd523d7):
        lines[instruction.address] = (
            instruction.bytes.hex(),
            f"{instruction.address:08x} {instruction.bytes.hex()} {instruction.mnemonic} {instruction.op_str}")
    result = {}
    checks = 0
    table_words = struct.unpack("<46i", elf.read_file(0x95df0, 46 * 4))
    for opcode, (name, handler, anchors, effect) in SPECS.items():
        assert 0xea78f0 + table_words[opcode] == int(handler, 16)
        proof = []
        for anchor in anchors:
            va = int(anchor, 16)
            assert va in lines, (opcode, anchor)
            raw, line = lines[va]
            assert elf.read_file(va, len(raw) // 2).hex() == raw
            proof.append({"elf_va": hex(va), "bytes_hex": raw, "x86": line})
            checks += 1
        result[opcode] = {"name": name, "handler_elf_va": hex(int(handler, 16)),
                          "effect": effect, "anchors": proof,
                          "dispatch_entry_elf_va": hex(0x95df0 + 4 * opcode),
                          "dispatch_entry_signed_got_displacement": table_words[opcode]}
    return result, checks


def full_constants(raw, proto):
    reader = Chunk(raw)
    reader.p = int(proto["instruction_offset"], 16) + 4 * proto["instruction_count"]
    count = reader.count()
    assert count == proto["constant_count"]
    constants = []
    for index in range(count):
        offset, tag = reader.p, reader.integer(1)
        row = {"index": index, "file_offset": offset, "tag": tag}
        if tag in (8, 24):
            value = reader.string()
            row["text"] = (value or b"").decode("utf8", "replace")
            row["raw_hex"] = (value or b"").hex()
        elif tag in (5, 21):
            value = reader.take(8)
            row["raw_hex"] = value.hex()
            row["signed_le_i64_representation"] = struct.unpack("<q", value)[0]
            # Keep bit identity; numerical type is not assumed from Lua's tags.
        elif tag == 2:
            row["boolean_payload"] = reader.integer(1)
        elif tag != 0:
            raise ValueError((tag, offset))
        constants.append(row)
    count = reader.count()
    upvalues = [{"instack": reader.integer(1), "index": reader.integer(1)}
                for _ in range(count)]
    assert count == proto["upvalue_count"]
    return constants, upvalues


def fmt(value):
    if value is None:
        return "?"
    kind, *parts = value
    if kind == "arg":
        return f"arg{parts[0]}"
    if kind == "up":
        return f"UP{parts[0]}"
    if kind == "const":
        return json.dumps(parts[1], ensure_ascii=True) if parts[0] in (8, 24) else f"tag{parts[0]}:{parts[1]}"
    if kind == "field":
        return f"{fmt(parts[0])}[{fmt(parts[1])}]"
    if kind == "table":
        return f"table@{parts[0]}"
    if kind == "closure":
        return f"closure@{parts[0]}"
    if kind == "result":
        return f"result{parts[2]}({fmt(parts[1])}@pc{parts[0]})"
    if kind == "operator":
        return f"{parts[0]}({', '.join(fmt(p) for p in parts[1:])})"
    if kind == "numeric_loop_index":
        return f"numeric_index({parts[0]}:pc{parts[1]}:R{parts[2]})"
    return repr(value)


def const_expr(c):
    if "text" in c:
        return ("const", c["tag"], c["text"])
    if "boolean_payload" in c:
        return ("const", c["tag"], c["boolean_payload"])
    return ("const", c["tag"], c.get("raw_hex", None))


def bounded(value):
    return value if len(repr(value)) < 1400 else None


def meet_expr(left, right):
    if left == right:
        return left
    if (isinstance(left, tuple) and isinstance(right, tuple)
            and len(left) == len(right) and left[0] == right[0]
            and left[0] in ("field", "operator", "result")):
        return bounded(tuple([left[0]] + [meet_expr(x, y) for x, y in zip(left[1:], right[1:])]))
    return None


def analyze_proto(proto, constants, children, semantics, captured=None):
    ins = proto["instructions"]
    n, stack = len(ins), proto["max_stack"]
    up = captured or {}
    consumed = set()
    edges, unresolved_control = {}, []
    for i in ins:
        pc, op = i["pc"], i["opcode"]
        nxt = []
        if pc in consumed:
            edges[pc] = []
            continue
        if op in (30, 40):
            nxt = [{"to": pc + 1 + i["sBx"],
                    "condition": "JMP" if op == 30 else "NUMFOR_PREP normal completion"}]
        elif op == 39:
            nxt = [{"to": pc + 1 + i["sBx"], "condition": "NUMFOR bounds admit",
                    "writes_visible_index": True},
                   {"to": pc + 1, "condition": "NUMFOR bounds reject",
                    "writes_visible_index": False}]
        elif op in (31, 32, 33, 34, 35):
            if pc + 1 < n and ins[pc + 1]["opcode"] == 30:
                consumed.add(pc + 1)
                target = pc + 2 + ins[pc + 1]["sBx"]
                nxt = [{"to": target, "condition": "consume_next_JMP"},
                       {"to": pc + 2, "condition": "skip_next_JMP"}]
            else:
                unresolved_control.append({"pc": pc, "reason": "conditional lacks proven following JMP"})
        elif op == 42:
            nxt = [{"to": pc + 1 + i["sBx"], "condition": "R[A+1] non-nil"},
                   {"to": pc + 1, "condition": "R[A+1] nil"}]
        elif op in (37, 38):
            nxt = []
        elif op == 3:
            nxt = [{"to": pc + (2 if i["C"] else 1), "condition": "LOADBOOL skip" if i["C"] else "fallthrough"}]
        elif op not in semantics:
            unresolved_control.append({"pc": pc, "opcode": op,
                                       "reason": "native transfer not admitted; no successor/dataflow asserted"})
        else:
            nxt = [{"to": pc + 1, "condition": "fallthrough"}]
        assert all(0 <= e["to"] < n for e in nxt), (proto["offset"], i, nxt)
        edges[pc] = nxt

    def execute(pc, state, emit=False):
        i = ins[pc]
        op, a, b, c, bx = (i[k] for k in ("opcode", "A", "B", "C", "Bx"))
        regs = list(state)
        events = []

        def get(r):
            return regs[r] if r < len(regs) else None

        def put(r, value):
            if r < len(regs):
                regs[r] = bounded(value)

        def rk(v):
            return const_expr(constants[v & 255]) if v & 256 else get(v)

        def event(kind, **fields):
            if emit:
                events.append({"kind": kind, "prototype_offset": proto["offset"], "pc": pc,
                               "instruction_file_offset": i["file_offset"], "word_u32": i["word_u32"],
                               "opcode": op, "handler_elf_va": semantics[op]["handler_elf_va"], **fields})

        if op == 0:
            put(a, get(b))
        elif op == 1:
            put(a, const_expr(constants[bx]))
        elif op == 3:
            put(a, ("const", 2, b))
        elif op == 4:
            for r in range(a, a + b + 1):
                put(r, ("const", 0, None))
        elif op == 5:
            put(a, up.get(b, ("up", b)))
        elif op == 6:
            put(a, ("field", up.get(b, ("up", b)), rk(c)))
        elif op == 7:
            put(a, ("field", get(b), rk(c)))
        elif op in (8, 10):
            table = up.get(a, ("up", a)) if op == 8 else get(a)
            key, value = rk(b), rk(c)
            event("field_write", table=fmt(table), key=fmt(key), value=fmt(value),
                  key_literal=key[2] if key and key[0] == "const" and key[1] in (8, 24) else None,
                  key_constant_index=b & 255 if b & 256 else None,
                  value_constant_index=c & 255 if c & 256 else None,
                  closure_child_offset=value[1] if value and value[0] == "closure" else None)
        elif op == 11:
            put(a, ("table", f"{proto['offset']}:{pc}"))
        elif op == 12:
            obj, key = get(b), rk(c)
            put(a + 1, obj)
            put(a, ("field", obj, key))
        elif op in (13, 14):
            put(a, ("operator", semantics[op]["name"], rk(b), rk(c)))
        elif op == 28:
            put(a, ("operator", "LENGTH_HELPER_d523d7", get(b)))
        elif op == 29:
            put(a, ("operator", "RANGE_HELPER_d520fd", *(get(r) for r in range(b, c + 1))))
            for r in range(b, c + 1):
                if r != a:
                    put(r, None)
        elif op in (31, 32, 33):
            event("predicate", expression=f"{semantics[op]['name']}({fmt(rk(b))}, {fmt(rk(c))}) == {a}")
        elif op in (34, 35):
            value = get(a if op == 34 else b)
            event("predicate", expression=f"truthy({fmt(value)}) == {bool(c)}")
            if op == 35:
                # The outgoing branches differ; retain no shared R[A] fact.
                put(a, None)
        elif op in (36, 37):
            callee = get(a)
            args = [fmt(get(r)) for r in range(a + 1, a + b)] if b else None
            event("call", callee=fmt(callee), arguments=args, dynamic_arguments=b == 0,
                  tailcall=op == 37, callee_resolved_expression=callee is not None,
                  callee_fully_known="?" not in fmt(callee))
            for r in range(a, stack):
                put(r, None)
            if c != 0 and op != 37:
                for r in range(a, a + c - 1):
                    put(r, ("result", pc, callee, r - a) if callee else None)
        elif op == 38:
            event("return", values=[fmt(get(r)) for r in range(a, a + b - 1)] if b else None)
        elif op == 39:
            event("numeric_for_loop", internal_index=fmt(get(a)), limit=fmt(get(a + 1)),
                  step=fmt(get(a + 2)), visible_register=a + 3,
                  continued_pc=pc + 1 + i["sBx"], exit_pc=pc + 1,
                  write_rule="R[A] and R[A+3] assigned only on admitted branch",
                  native_proof="deep_static/hotgirl_ordinary_39_40_evidence.json")
            # The two successors have different writes; edge transfer handles A+3.
            put(a, None)
        elif op == 40:
            event("numeric_for_prepare", initial_index=fmt(get(a)), limit=fmt(get(a + 1)),
                  step=fmt(get(a + 2)), target_pc=pc + 1 + i["sBx"],
                  write_rule="normalize R[A..A+2], then subtract step from R[A]",
                  native_proof="deep_static/hotgirl_ordinary_39_40_evidence.json")
            for r in range(a, a + 3):
                put(r, None)
        elif op == 41:
            callee = get(a)
            event("iterator_call", callee=fmt(callee), arguments=[fmt(get(a + 1)), fmt(get(a + 2))])
            for r in range(a + 3, stack):
                put(r, None)
        elif op == 42:
            put(a, None)
        elif op == 44:
            child = children[bx]
            put(a, ("closure", child["offset"]))
            captures = {idx: get(d["index"]) if d["instack"] else up.get(d["index"], ("up", d["index"]))
                        for idx, d in enumerate(child["upvalue_descriptors"])}
            event("closure", child_offset=child["offset"], child_index=bx,
                  captures={str(k): fmt(v) for k, v in captures.items()})
            if emit:
                child.setdefault("_capture_candidates", []).append(captures)
        elif op == 45:
            for r in range(a, stack if b == 0 else a + b - 1):
                put(r, None)
        elif op not in semantics:
            regs = [None] * stack
        return tuple(regs), events

    entry = tuple(("arg", r) if r < proto["parameters"] else None for r in range(stack))
    incoming = {0: entry} if n else {}
    pending = collections.deque([0] if n else [])
    updates = 0
    while pending:
        pc = pending.popleft()
        outgoing, _ = execute(pc, incoming[pc])
        for edge in edges[pc]:
            target = edge["to"]
            edge_outgoing = outgoing
            if ins[pc]["opcode"] == 39 and edge["writes_visible_index"]:
                values = list(outgoing)
                a = ins[pc]["A"]
                values[a + 3] = ("numeric_loop_index", proto["offset"], pc, a + 3)
                edge_outgoing = tuple(values)
            old = incoming.get(target)
            merged = edge_outgoing if old is None else tuple(meet_expr(x, y) for x, y in zip(old, edge_outgoing))
            if old != merged:
                incoming[target] = merged
                pending.append(target)
                updates += 1
                assert updates < 100000, "def-use convergence budget"
    events, cfg = [], []
    for pc in sorted(incoming):
        _, current = execute(pc, incoming[pc], True)
        events.extend(current)
        for edge in edges[pc]:
            cfg.append({"from_pc": pc, **edge, "instruction_file_offset": ins[pc]["file_offset"],
                        "word_u32": ins[pc]["word_u32"], "handler_elf_va": semantics[ins[pc]["opcode"]]["handler_elf_va"]})
    events_by_pc = {event["pc"]: event for event in events}
    event_edges = []
    for event in events:
        start = event["pc"]
        queue = collections.deque((edge["to"], [start, edge["to"]], edge["condition"])
                                  for edge in edges[start])
        visited = set()
        while queue:
            pc, path, condition = queue.popleft()
            if pc in visited:
                continue
            visited.add(pc)
            if pc in events_by_pc:
                event_edges.append({"from_pc": start, "to_pc": pc,
                                    "path_pcs": path, "first_branch_condition": condition})
                continue
            queue.extend((edge["to"], path + [edge["to"]], condition)
                         for edge in edges[pc])
    return {"reachable_instruction_count": len(incoming), "events": events, "cfg_edges": cfg,
            "event_edges": event_edges,
            "unresolved_control": unresolved_control,
            "unreachable_or_not_admitted_pcs": [i for i in range(n) if i not in incoming and i not in consumed],
            "consumed_following_jmp_pcs": sorted(consumed)}


def chunk_analysis(row, semantics):
    raw = (BASE / row["path"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == row["sha256"]
    parsed = Chunk(raw).parse()
    protos = sorted(parsed["prototypes"], key=lambda p: int(p["offset"], 16))
    by_offset = {p["offset"]: p for p in protos}
    child_map = collections.defaultdict(list)
    for p in protos:
        start, end = int(p["offset"], 16), int(p["end_exclusive"], 16)
        containers = [q for q in protos if int(q["offset"], 16) < start and int(q["end_exclusive"], 16) >= end]
        if containers:
            parent = max(containers, key=lambda q: int(q["offset"], 16))
            p["parent_offset"] = parent["offset"]
            child_map[parent["offset"]].append(p)
        constants, upvalues = full_constants(raw, p)
        p["constants"], p["upvalue_descriptors"] = constants, upvalues
        words = struct.unpack_from("<" + str(p["instruction_count"]) + "I", raw, int(p["instruction_offset"], 16))
        p["instructions"] = [{"pc": pc, "file_offset": int(p["instruction_offset"], 16) + pc * 4,
                              "word_u32": w, "opcode": w & 63, "A": (w >> 6) & 255,
                              "B": w >> 23, "C": (w >> 14) & 511,
                              "Bx": w >> 14, "sBx": (w >> 14) - 131071}
                             for pc, w in enumerate(words)]
    for p in protos:
        assert len(child_map[p["offset"]]) == p["child_count"]
        for i in p["instructions"]:
            if i["opcode"] == 44:
                assert i["Bx"] < len(child_map[p["offset"]])
            if i["opcode"] == 1:
                assert i["Bx"] < len(p["constants"])

    # Parent-first closure captures are accepted only when every observed capture agrees.
    for p in protos:
        candidates = p.pop("_capture_candidates", [])
        captures = {}
        if candidates:
            for index in range(p["upvalue_count"]):
                values = [c.get(index) for c in candidates]
                if all(v == values[0] for v in values):
                    captures[index] = values[0]
        p["analysis"] = analyze_proto(p, p["constants"], child_map[p["offset"]], semantics, captures)
    bindings = []
    for p in protos:
        for event in p["analysis"]["events"]:
            if event["kind"] == "field_write" and event["closure_child_offset"]:
                binding = {"method": event["key_literal"], "target_prototype_offset": event["closure_child_offset"],
                           "evidence": event, "host_elf_va": None}
                bindings.append(binding)
                by_offset[event["closure_child_offset"]].setdefault("bound_methods", []).append(event["key_literal"])
    for p in protos:
        p.pop("_capture_candidates", None)
    root = protos[0]
    literal_assignments = [event for event in root["analysis"]["events"]
                           if event["kind"] == "field_write" and not event["closure_child_offset"]]
    counts = collections.Counter(i["opcode"] for p in protos for i in p["instructions"])
    return {"module": TARGETS[row["name_hash_u64"]], "name_hash_u64": row["name_hash_u64"],
            "path": row["path"], "sha256": row["sha256"], "bytes": len(raw), "prototypes": protos,
            "root_literal_assignments": literal_assignments,
            "method_bindings": bindings, "opcode_counts": dict(counts),
            "unproven_opcodes": sorted(set(counts) - set(semantics))}


def render(result):
    lines = ["# Ordinary MPK Core FSM Evidence", "",
             "Phan tich tinh MPK thuong; khong thuc thi Lua/MPK/MVMP/native. "
             "Moi mnemonic duoc neo vao instruction x86 trong ELF da chon. "
             "Cac module MVMP khac khong duoc gan cac opcode nay.", "",
             f"ELF SHA-256: `{EXPECTED}`. Ordinary VM `0xd527bc`; dispatch `0x95df0` (46 entries).", "",
             "Cac phep so sanh giu ten helper; chua gan EQ/LT/LE. "
             "Canh goi la bieu thuc duoc bytecode goi, khong khang dinh dich runtime. "
             "Dataflow dung tai opcode chua chung minh; hop luu chi giu gia tri dong nhat.", ""]
    for module in result["modules"]:
        lines += [f"## {module['module']}", "",
                  f"`{module['sha256']}`; {len(module['prototypes'])} prototypes; "
                  f"{len(module['method_bindings'])} CLOSURE-to-table bindings.", "",
                  "| Method | Prototype | Binding PC | Instruction Offset |",
                  "| --- | --- | --- | --- |"]
        for b in module["method_bindings"]:
            e = b["evidence"]
            lines.append(f"| `{b['method']}` | `{b['target_prototype_offset']}` | {e['pc']} | `{e['instruction_file_offset']:#x}` |")
        lines += [""]
        if module["root_literal_assignments"]:
            lines += ["Root table assignments (direct SETTABLE evidence):", ""]
            for event in module["root_literal_assignments"]:
                lines.append(f"- PC {event['pc']} / `{event['instruction_file_offset']:#x}`: `{event['key']} = {event['value']}`.")
            lines += [""]
        for p in module["prototypes"]:
            names = p.get("bound_methods", [])
            if not names:
                continue
            events = p["analysis"]["events"]
            lines += [f"### {' / '.join(names)} ({p['offset']})", ""]
            calls = [e for e in events if e["kind"] in ("call", "iterator_call")]
            fields = [e for e in events if e["kind"] == "field_write"]
            predicates = [e for e in events if e["kind"] == "predicate"]
            lines += [f"CFG: {len(p['analysis']['cfg_edges'])} proven instruction edges; "
                      f"{len(p['analysis']['unresolved_control'])} unadmitted operations.", ""]
            for e in fields:
                lines.append(f"- PC {e['pc']} / `{e['instruction_file_offset']:#x}`: `{e['table']}[{e['key']}] = {e['value']}`.")
            for e in calls:
                args = "dynamic/unknown" if e.get("arguments") is None else ", ".join(e["arguments"])
                lines.append(f"- PC {e['pc']} / `{e['instruction_file_offset']:#x}`: call `{e['callee']}`; args `{args}`.")
            for e in predicates:
                lines.append(f"- PC {e['pc']}: predicate `{e['expression']}`; edges in JSON.")
            for e in events:
                if e["kind"] == "return":
                    values = "dynamic" if e["values"] is None else ", ".join(e["values"])
                    lines.append(f"- PC {e['pc']} / `{e['instruction_file_offset']:#x}`: return `{values}`.")
                elif e["kind"] == "numeric_for_prepare":
                    lines.append(f"- PC {e['pc']}: numeric loop prepare; initial `{e['initial_index']}`, "
                                 f"limit `{e['limit']}`, step `{e['step']}`; target PC {e['target_pc']}.")
                elif e["kind"] == "numeric_for_loop":
                    lines.append(f"- PC {e['pc']}: numeric bounds branch to PC {e['continued_pc']} / "
                                 f"{e['exit_pc']}; visible register R{e['visible_register']} written only on continuation.")
            lines += [""]
    lines += ["## Limits", "",
              "- Method name bindings are direct CLOSURE + table-write def-use evidence.",
              "- Closure capture descriptors are preserved; only agreeing capture expressions propagate.",
              "- String keys in fields do not prove runtime object identity or metatable behavior.",
              "- Unproven operations stop propagation. Numeric constants retain their exact tag/raw bytes.",
              "- No host image addresses are invented; every binding has host_elf_va null.", ""]
    return "\n".join(lines)


def numeric_for_evidence(semantics, modules):
    elf = ELF(BASE / "elf_copies/libhotgirl-x86.so")
    ranges = [
        (0xd528b2, 0xd52904, "integer index+step and step-sign/bound comparison"),
        (0xd53b03, 0xd53b3a, "floating index+step and ordered comparison"),
        (0xd54592, 0xd545cb, "floating admitted branch, PC and index stores"),
        (0xd54622, 0xd54679, "integer admitted branch, PC and index stores"),
        (0xd53348, 0xd533d8, "integer numeric-for preparation"),
        (0xd546d7, 0xd54875, "conversion/preparation fallback, subtract step and jump"),
        (0xd54bea, 0xd54c26, "conversion errors"),
        (0xd5154e, 0xd5160c, "typed conversion to floating value"),
        (0xd5160c, 0xd5174a, "typed conversion to signed integer with supplied rounding mode"),
    ]
    native_regions = []
    for start, end, role in ranges:
        raw = elf.read_file(start, end - start)
        instructions = list(md().disasm(raw, start))
        assert sum(i.size for i in instructions) == len(raw)
        native_regions.append({
            "elf_start": hex(start), "elf_end_exclusive": hex(end), "role": role,
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes_hex": raw.hex(),
            "x86": [{"elf_va": hex(i.address), "bytes_hex": i.bytes.hex(),
                     "mnemonic": i.mnemonic, "operands": i.op_str} for i in instructions],
        })
    occurrences = []
    for module in modules:
        for proto in module["prototypes"]:
            for instruction in proto["instructions"]:
                if instruction["opcode"] in (39, 40):
                    occurrences.append({
                        "resource": module["name_hash_u64"], "module": module["module"],
                        "prototype_offset": proto["offset"], "method_names": proto.get("bound_methods", []),
                        "instruction": instruction,
                        "events": [e for e in proto["analysis"]["events"]
                                   if e["pc"] == instruction["pc"]],
                        "cfg_edges": [e for e in proto["analysis"]["cfg_edges"]
                                      if e["from_pc"] == instruction["pc"]],
                    })
    assert len(occurrences) == 2
    assert {x["instruction"]["opcode"] for x in occurrences} == {39, 40}
    loop = next(x for x in occurrences if x["instruction"]["opcode"] == 39)
    prep = next(x for x in occurrences if x["instruction"]["opcode"] == 40)
    assert loop["prototype_offset"] == prep["prototype_offset"]
    assert prep["instruction"]["pc"] + 1 + prep["instruction"]["sBx"] == loop["instruction"]["pc"]
    result = {
        "schema": "hotgirl-ordinary-numfor-native-evidence-v1", "artifact_sha256": EXPECTED,
        "native_payload_execution": False, "Lua_execution": False, "VM_execution": False,
        "coordinate_system": "ELF VA, load bias 0", "got_elf_va": "0xea78f0",
        "ordinary_dispatch_elf_va": "0x95df0", "ordinary_dispatch_count": 46,
        "opcodes": {str(op): semantics[op] for op in (39, 40)},
        "register_layout": [
            {"relative_register": 0, "byte_offset_from_R_A": 0,
             "role": "internal index, tag at +0, signed-integer/floating payload at +4"},
            {"relative_register": 1, "byte_offset_from_R_A": 12, "role": "limit"},
            {"relative_register": 2, "byte_offset_from_R_A": 24, "role": "step"},
            {"relative_register": 3, "byte_offset_from_R_A": 36,
             "role": "visible index, written only on admitted loop continuation"},
        ],
        "normal_cfg": {
            "opcode_40": "pc -> pc+1+sBx after normalization and R[A]=initial-step",
            "opcode_39": ["pc -> pc+1+sBx when bounds admit, storing index+step in R[A] and R[A+3]",
                          "pc -> pc+1 when bounds reject, leaving those registers unchanged"],
        },
        "integer_loop": {
            "tag": 21, "payload_bits": 64,
            "addition": "two 32-bit add/adc, retaining modulo-2^64 machine result",
            "positive_step": "signed step >= 1; continue when signed next-index <= signed limit",
            "nonpositive_step": "signed step < 1; continue when signed next-index >= signed limit",
            "stores_only_on_continuation": ["0xd5465a", "0xd5465d", "0xd54667", "0xd5466a", "0xd5466d"],
        },
        "floating_loop": {
            "tag": 5, "payload_bits": 64,
            "addition": "addsd at 0xd53b19",
            "positive_step": "ucomisd(step,0) not-below-or-equal/unordered; reject when ucomisd(limit,next) is below/unordered",
            "nonpositive_or_unordered_step": "jbe at 0xd53b25; reject when ucomisd(next,limit) is below/unordered",
            "stores_only_on_continuation": ["0xd545b6", "0xd545ba", "0xd545bf"],
        },
        "preparation": {
            "integer_path": "R[A] and R[A+2] must both have tag21; R[A+1] passes converter d5160c. "
                            "Normal return writes limit and index-step with tag21.",
            "fallback": "d5154e normalizes limit, step and index to floating tag5; failed conversions reach "
                        "d43869 through d54bea/d54c03/d54c12. Successful path subtracts step at d54857.",
            "limit_conversion_details": "d5160c implementation is a typed conversion with mode supplied from step sign; "
                                        "out-of-range/clamping branches preserved as raw x86 and not numerically folded.",
        },
        "native_regions": native_regions, "core_occurrences": occurrences,
        "limits": ["Ordinary MPK VM only; no custom MVMP opcode correspondence asserted",
                   "Conversion calls and exceptional outcomes are not evaluated",
                   "CFG gives normal-return successors; conversion-error exits are documented separately",
                   "Numeric loop register values are symbolic; no target bytecode is executed"],
    }
    save(NUMFOR_OUTPUT, result)
    return result


def supplement_provenance():
    from analyze_hotgirl_mvmp import Parser, decode_string
    from analyze_hotgirl_structures_data import struct_blocks, layouts

    analysis_path = BASE / "deep_static/hotgirl_mvmp_analysis.json"
    analysis = json.loads(analysis_path.read_text(encoding="utf8"))
    blocks, _ = struct_blocks(analysis)
    layouts(blocks)
    structures = [b for b in blocks if b["resource"] == "0x519243b508261a55"]
    declarations = [d for b in structures for d in b["declarations"]]
    assert (len(structures), len(declarations), len({d["name"] for d in declarations})) == (10, 24, 23)
    selected = [b for b in blocks if b["resource"] in ("0x7a9610f716c41229", "0x77b5c363eec936ff")]
    assert len(selected) == 2
    out = []
    for block in selected:
        resource = next(r for r in analysis["resources"] if r["name_hash_u64"] == block["resource"])
        path = BASE / "resource_decoded" / (block["resource"][2:] + ".mvmp")
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == resource["decoded_sha256"]
        assert len(raw) == resource["decoded_bytes"]
        fresh = Parser(raw).parse()
        proto = next(p for p in fresh.nodes if p["path"] == block["prototype"])
        literal = next(s for s in fresh.strings if s["prototype"] == block["prototype"]
                       and s["string_index"] == block["string_index"])
        assert literal["offset"] == int(block["mvmp_offset"], 16)
        cipher = raw[literal["offset"]:literal["offset"] + literal["bytes"]]
        runtime_index = literal["index_after_serialized_reversal"]
        decoded = decode_string(cipher, proto["string_seed"], runtime_index)
        assert hashlib.sha256(cipher).hexdigest() == literal["cipher_sha256"]
        assert hashlib.sha256(decoded).hexdigest() == block["sha256"]
        assert decoded.decode("utf8") == block["text"]
        declaration = block["declarations"][0]
        expected_size = 0xb8e if declaration["name"] == "KItem" else 0x4e8
        assert declaration["bytes"] == expected_size
        byte_offset_in_string = len(block["text"][:declaration["literal_offset_in_string"]].encode("utf8"))
        out.append({
            "struct_name": declaration["name"], "resource": block["resource"],
            "resource_names": block["resource_names"], "decoded_stream_path": str(path.relative_to(BASE)),
            "decoded_stream_sha256": resource["decoded_sha256"], "decoded_stream_bytes": len(raw),
            "prototype_path": block["prototype"], "prototype_start": proto["start"],
            "prototype_end_exclusive": proto["end_exclusive"],
            "serialized_string_index": block["string_index"], "runtime_string_index": runtime_index,
            "serialized_cipher_offset": literal["offset"], "serialized_cipher_offset_hex": hex(literal["offset"]),
            "serialized_string_length_field_offset": literal["offset"] - 4,
            "cipher_bytes": len(cipher), "cipher_sha256": literal["cipher_sha256"],
            "decoded_literal_sha256": block["sha256"], "decoded_literal_bytes": len(decoded),
            "string_seed": proto["string_seed"], "flags": proto["flags"],
            "declaration_character_offset_in_decoded_string": declaration["literal_offset_in_string"],
            "declaration_byte_offset_in_decoded_string": byte_offset_in_string,
            "declaration_sha256": hashlib.sha256(declaration["literal"].encode("utf8")).hexdigest(),
            "literal": block["text"], "abi": {"pointer_bytes": 4, "pack": 1},
            "computed_size": expected_size, "computed_size_hex": hex(expected_size),
            "fields": declaration["fields"],
            "scope": "supplemental_cdef_literal_outside_Structures",
            "evidence_level": "decoded declaration literal; no runtime ffi.cdef invocation asserted",
        })
    result = {
        "schema": "hotgirl-structures-supplement-provenance-v1", "artifact_sha256": EXPECTED,
        "native_payload_execution": False, "Lua_execution": False, "VM_execution": False,
        "source_inventory_path": str(analysis_path.relative_to(BASE)),
        "source_inventory_sha256": digest(analysis_path),
        "structures_only": {"resource": "0x519243b508261a55", "name": "mpk/dev/Structures.mpk",
                            "literal_blocks": 10, "struct_declarations": 24, "unique_struct_names": 23,
                            "supplemental_names_excluded": ["KItem", "KObj"]},
        "supplements": out,
        "all_resources_combined": {"literal_blocks": 12, "struct_declarations": 26,
                                   "unique_struct_names": len({d["name"] for b in blocks for d in b["declarations"]})},
        "limits": ["Cipher offsets refer to the inert MVMP stream, not ELF memory or plaintext file offsets",
                   "Decoded declaration offsets are relative to the decoded string",
                   "Computed packed x86 layouts do not prove the runtime host build uses those layouts",
                   "Comments naming host versions or offsets are literal comments, not independent native verification"],
    }
    assert result["all_resources_combined"]["unique_struct_names"] == 25
    save(SUPPLEMENT_OUTPUT, result)
    text = ["# Structures Supplemental Provenance", "",
            "`Structures.mpk` alone contains 10 declaration literals, 24 struct declarations and "
            "23 unique names. The two declarations below come from other resources and do not "
            "change those three counts. Across the scanned resources: 12 literals, 26 declarations, "
            "25 unique names.", "",
            "| Struct | Source | Prototype | Serialized String | Cipher Offset | Packed x86 Size |",
            "| --- | --- | --- | --- | --- | --- |"]
    for row in out:
        text.append(f"| `{row['struct_name']}` | `{row['resource_names'][0]}` | `{row['prototype_path']}` "
                    f"(`{row['prototype_start']:#x}`) | {row['serialized_string_index']} "
                    f"(runtime {row['runtime_string_index']}) | `{row['serialized_cipher_offset']:#x}` "
                    f"| `{row['computed_size_hex']}` |")
    for row in out:
        text += ["", f"## {row['struct_name']}", "",
                 f"Resource `{row['resource']}`, stream `{row['decoded_stream_path']}`; "
                 f"SHA-256 `{row['decoded_stream_sha256']}`.",
                 f"Decoded literal: {row['decoded_literal_bytes']} bytes, SHA-256 `{row['decoded_literal_sha256']}`. "
                 f"Declaration begins at decoded-string byte offset `{row['declaration_byte_offset_in_decoded_string']:#x}`.",
                 "Cipher slice, decoded-string SHA-256 and packed field arithmetic are checked independently "
                 "by `scripts/analyze_hotgirl_mpk_core_fsm.py`.", "",
                 "| Field | Computed Offset | Bytes |",
                 "| --- | --- | --- |"]
        for field in row["fields"]:
            if not field["name"].startswith("_pad"):
                text.append(f"| `{field['name']}` | `{field['offset_hex']}` | {field['bytes']} |")
    text += ["", "These are decoded declaration literals. This supplement does not assert runtime "
             "`ffi.cdef` execution or verify that the missing `libMyGame.so` shares the declared layout. "
             "Serialized offsets point into encrypted strings in the MVMP streams.", ""]
    SUPPLEMENT_REPORT.write_text("\n".join(text), encoding="utf8")
    return result


def main():
    semantics, checked_anchors = native_evidence()
    source_path = BASE / "deep_static/hotgirl_mpk_chunks.json"
    source = json.loads(source_path.read_text(encoding="utf8"))
    modules = [chunk_analysis(row, semantics) for row in source["chunks"] if row["name_hash_u64"] in TARGETS]
    assert len(modules) == 4
    numeric_for = numeric_for_evidence(semantics, modules)
    supplement = supplement_provenance()
    result = {"artifact_sha256": EXPECTED, "native_payload_execution": False, "Lua_execution": False,
              "VM_execution": False, "coordinate_system": "ELF VA, load bias 0",
              "ordinary_vm_elf_va": "0xd527bc", "dispatch_table_elf_va": "0x95df0",
              "source_inventory": {"path": str(source_path.relative_to(BASE)), "sha256": digest(source_path)},
              "native_asm": {"path": str(ASM.relative_to(BASE)), "sha256": digest(ASM),
                             "anchor_bytes_verified_against_elf": checked_anchors},
              "native_semantics": semantics, "modules": modules,
              "numeric_for_evidence_path": str(NUMFOR_OUTPUT.relative_to(BASE)),
              "numeric_for_evidence_sha256": digest(NUMFOR_OUTPUT),
              "limitations": ["MPK ordinary VM only; no custom MVMP opcode correspondence asserted",
                              "Only identical incoming symbolic register expressions survive CFG joins",
                              "Unknown native operations terminate proven CFG/dataflow",
                              "Calls remain symbolic property calls; runtime targets and execution are unknown",
                              "Comparison helpers retain numeric identity without EQ/LT/LE guesses"]}
    save(OUTPUT, result)
    REPORT.write_text(render(result), encoding="utf8")
    print(json.dumps({"modules": len(modules), "prototypes": sum(len(m["prototypes"]) for m in modules),
                      "method_bindings": sum(len(m["method_bindings"]) for m in modules),
                      "calls": sum(e["kind"] in ("call", "iterator_call") for m in modules for p in m["prototypes"] for e in p["analysis"]["events"]),
                      "native_anchor_bytes_verified": checked_anchors,
                      "numeric_for_occurrences": len(numeric_for["core_occurrences"]),
                      "supplemental_structs": len(supplement["supplements"])}, indent=2))


if __name__ == "__main__":
    main()
