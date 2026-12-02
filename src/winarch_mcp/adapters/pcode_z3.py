"""Bounded high-P-code SSA slicing and bit-vector algebra, with explicit unknowns.

Method references: tools/_repos_ref/vmp-reverse-skill/references/llm-z3-pipeline.md
and scripts/pcode_lift.py. This independent implementation does not evaluate code
from a claim or import any upstream skill scripts.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..config import AppConfig, bundled_path
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, run_command, target_file
from .ghidra import PROTECTED_CORE_SHA256, java_environment


def lift_executed_blocks(trace: dict, config: AppConfig, root: Path) -> dict:
    """Lift only bytes snapshotted at reached block entries; never import the protected core."""
    rows = []
    launcher = config.tool_path("ghidra_headless")
    for index, block in enumerate(trace.get("executed_blocks", [])[:8]):
        if block.get("block_bytes_truncated") or not block.get("hex"):
            rows.append({"address": block.get("address"), "status": "skipped_truncated_bytes"})
            continue
        directory = root / f"block-{index:03d}"
        directory.mkdir()
        binary, report = directory / "executed.bin", directory / "raw-pcode.json"
        binary.write_bytes(bytes.fromhex(block["hex"]))
        (directory / "projects").mkdir()
        command = [str(launcher), str(directory / "projects"), "TraceBlock", "-import", str(binary),
                   "-loader", "BinaryLoader", "-loader-baseAddr", block["address"][2:],
                   "-processor", "x86:LE:32:default", "-noanalysis", "-deleteProject",
                   "-scriptPath", str(bundled_path("ghidra_scripts")),
                   "-postScript", "WinArchRawPcode.java", "va:" + block["address"],
                   "4096", "16384", str(report),
                   str(len(bytes.fromhex(block["hex"])))]
        result = run_command(command, timeout=min(90, config.headless_timeout), cwd=directory,
                             logs_dir=directory,
                             env=java_environment(config, launcher, directory / "ghidra-state"))
        row = {"address": block["address"], "rva": block["rva"], "bytes_sha256": file_sha256(binary),
               "report": str(report), "ok": result["ok"], "source": "Unicorn block-entry byte snapshot"}
        if result["ok"] and report.is_file():
            data = json.loads(report.read_text(encoding="utf8"))
            if data.get("ok") and data.get("instruction_count", 0) > 0:
                simplified = simplify_raw_pcode(data)
                WorkspaceManager(config).write_json(directory / "simplified.json", simplified)
                row.update(raw_operations=data.get("operation_count"),
                           instruction_count=data["instruction_count"],
                           pcode_truncated=data.get("pcode_truncated"),
                           complete_for_analyzed_body=data.get("complete_for_analyzed_body"),
                           simplified=str(directory / "simplified.json"),
                           status="raw_instruction_slices; VM handler identity unproven")
            else:
                row.update(ok=False, status="lift_unavailable",
                           error={"code": "raw_pcode_unavailable",
                                  "message": data.get("error", "No instructions were lifted.")})
        else:
            row.update(ok=False, status="lift_unavailable", error=result.get("error") or {
                           "code": "output_missing", "message": "Ghidra emitted no raw P-code report."},
                       stderr=result.get("stderr", "")[:2048])
        rows.append(row)
    return {"blocks": rows, "blocks_available": len(trace.get("executed_blocks", [])),
            "blocks_lifted": sum(bool(row.get("ok")) for row in rows),
            "block_limit": 8, "whole_function_equivalence": "not_established",
            "limitations": ["A reached native block is not automatically a VM handler.",
                            "CPU assumptions, unknown API calls and unvisited paths remain unresolved.",
                            "No rolling-key or stack-check removal is assumed equivalent."]}


class Unmodeled(ValueError):
    pass


def simplify_raw_pcode(data: dict) -> dict:
    """Pure intra-instruction slices only. Register aliases/CFG between instructions are unknown."""
    import z3
    simplified = []
    for ins in data.get("instructions", [])[:128]:
        nodes, operations, state = [], [], {}
        def identify(v, output=False):
            if v is None:
                return None
            key = (v["space"], v["offset"], v["size"])
            if not output and key in state:
                return state[key]
            identifier = f"n{len(nodes)}"
            nodes.append({**v, "id": identifier})
            if not v.get("constant"):
                state[key] = identifier
            return identifier
        for i, op in enumerate(ins.get("pcode", [])):
            inputs = [identify(v) for v in op["inputs"]]
            output = identify(op.get("output"), True)
            operations.append({"id": str(i), "opcode": op["opcode"], "block": 0,
                               "address": ins["address"], "inputs": inputs, "output": output})
        outputs = [o["output"] for o in operations if o["output"]]
        if not outputs:
            continue
        original_ops = list(operations)
        for key in outputs[-4:]:
            operations.append({"opcode": "RETURN", "block": 0, "address": ins["address"],
                               "output": None, "inputs": [key, key]})
        model = simplify_pcode({"nodes": nodes, "operations": operations,
                    "blocks": [{"id": 0, "incoming": [], "outgoing": []}], "entry_block": 0})
        simplified.append({"address": ins["address"], "assembly": ins["assembly"],
                           "expressions": model["expressions"], "effects": model["effects"]})
    return {"ok": True, "mode": "intra_instruction_raw_slices", "z3_version": z3.get_version_string(),
            "instructions_modeled": len(simplified), "instructions_available": len(data.get("instructions", [])),
            "slices": simplified, "whole_function_equivalence": "not_established",
            "limitations": ["No cross-instruction register-alias, memory, flag or CFG equivalence proof.",
                            "Raw P-code remains usable when the high decompiler fails."]}


def simplify_pcode(data: dict, claims: list[dict] | None = None, solver_ms: int = 1000) -> dict:
    """Model pure SSA dependencies only; calls/memory/loops remain unverified.

    Claims are JSON trees (var/const/op/args), never Python or arbitrary SMT.
    UNSAT proves only the selected exported IR expression under listed inputs.
    """
    import z3
    if not 1 <= solver_ms <= 10000:
        raise ValueError("solver_ms must be 1..10000")
    rows = data.get("operations", [])
    if len(rows) > 4096 or len(data.get("nodes", [])) > 32768:
        raise ValueError("P-code representation exceeds model budget")
    if data.get("truncated"):
        return {"ok": True, "z3_version": z3.get_version_string(), "expressions": [],
                "claims": [{"node": c.get("node"), "verdict": "UNVERIFIED",
                            "reason": "P-code export truncated"} for c in (claims or [])],
                "inputs": {}, "unknowns": {"export": "operation budget exceeded"},
                "effects": [], "export_truncated": True,
                "whole_function_equivalence": "not_established"}
    nodes = {n["id"]: n for n in data.get("nodes", [])}
    defs = {o["output"]: o for o in rows if o.get("output")}
    blocks = {b["id"]: b for b in data.get("blocks", [])}
    by_block = {b: [o for o in rows if o["block"] == b] for b in blocks}
    cache, reaches, variables = {}, {}, {}
    visiting, reaching = set(), set()
    unknowns = {}

    def width(n):
        w = int(n["size"]) * 8
        if not 1 <= w <= 128:
            raise Unmodeled("varnode width outside 1..128 bits")
        return w

    def resize(x, w, signed=False):
        if z3.is_bool(x):
            x = z3.If(x, z3.BitVecVal(1, w), z3.BitVecVal(0, w))
        if x.size() < w:
            return z3.SignExt(w - x.size(), x) if signed else z3.ZeroExt(w - x.size(), x)
        return z3.Extract(w - 1, 0, x) if x.size() > w else x

    def truth(x):
        return x if z3.is_bool(x) else x != 0

    def edge(pred, dest, depth):
        path = reach(pred, depth + 1)
        outgoing = blocks[pred]["outgoing"]
        if len(outgoing) == 1:
            return path
        ops = by_block[pred]
        if len(outgoing) != 2 or not ops or ops[-1]["opcode"] != "CBRANCH":
            raise Unmodeled("unmodeled CFG edge")
        cond = truth(value(ops[-1]["inputs"][1], depth + 1))
        return z3.And(path, cond if outgoing[1] == dest else z3.Not(cond))

    def reach(block, depth=0):
        if block in reaches:
            return reaches[block]
        if depth > 128 or block in reaching:
            raise Unmodeled("loop or CFG dependency depth limit")
        if block == data.get("entry_block"):
            if blocks[block]["incoming"]:
                raise Unmodeled("entry block has back edge")
            return z3.BoolVal(True)
        reaching.add(block)
        try:
            result = z3.Or(*[edge(p, block, depth) for p in blocks[block]["incoming"]])
            reaches[block] = result
            return result
        finally:
            reaching.remove(block)

    def value(key, depth=0):
        if key in cache:
            return cache[key]
        if depth > 128 or key in visiting:
            raise Unmodeled("cyclic SSA or dependency depth limit")
        n = nodes[key]
        w = width(n)
        if n.get("constant"):
            return z3.BitVecVal(int(n["offset"], 16), w)
        if key not in defs:
            # RAM/global values are not pure function inputs.
            if n["space"] not in {"register", "stack"}:
                raise Unmodeled("unmodeled external memory input")
            name = re.sub(r"[^A-Za-z0-9_]", "_", n.get("name") or key)
            name = f"{name}_{key}"
            result = z3.BitVec(name, w)
            variables[name] = {"node": key, "bits": w, "label": n.get("name"),
                               "space": n["space"], "offset": n["offset"]}
            cache[key] = result
            return result
        visiting.add(key)
        try:
            op = defs[key]
            code, keys = op["opcode"], op["inputs"]
            if code == "MULTIEQUAL":
                incoming = blocks[op["block"]]["incoming"]
                if len(incoming) != len(keys) or not incoming:
                    raise Unmodeled("invalid PHI predecessors")
                choices = [(edge(p, op["block"], depth + 1), value(k, depth + 1))
                           for p, k in zip(incoming, keys)]
                result = choices[-1][1]
                for guard, item in reversed(choices[:-1]):
                    result = z3.If(guard, item, result)
            else:
                supported = {
                    "COPY", "CAST", "INT_ZEXT", "INT_SEXT", "INT_ADD", "INT_SUB", "INT_MULT",
                    "INT_AND", "INT_OR", "INT_XOR", "INT_NEGATE", "INT_2COMP",
                    "INT_EQUAL", "INT_NOTEQUAL", "INT_LESS", "INT_LESSEQUAL",
                    "INT_SLESS", "INT_SLESSEQUAL", "INT_LEFT", "INT_RIGHT", "INT_SRIGHT",
                    "BOOL_NEGATE", "BOOL_AND", "BOOL_OR", "BOOL_XOR", "PIECE", "SUBPIECE",
                    "PTRADD", "PTRSUB",
                }
                if code not in supported:
                    raise Unmodeled(f"unsupported/effectful operation {code}")
                a = [value(k, depth + 1) for k in keys]
                x = a[0]
                y = a[1] if len(a) > 1 else None
                if code in {"COPY", "CAST", "INT_ZEXT", "INT_SEXT"}:
                    result = resize(x, w, code == "INT_SEXT")
                elif code == "SUBPIECE":
                    if not nodes[keys[1]].get("constant"):
                        raise Unmodeled("dynamic SUBPIECE")
                    lo = int(nodes[keys[1]]["offset"], 16) * 8
                    result = z3.Extract(lo + w - 1, lo, x)
                elif code == "PIECE":
                    result = z3.Concat(x, y)
                elif code in {"PTRADD", "PTRSUB"}:
                    result = x + resize(y, x.size()) * (resize(a[2], x.size()) if code == "PTRADD" else 1)
                elif code.startswith("BOOL_"):
                    result = {"BOOL_NEGATE": lambda: z3.Not(truth(x)),
                              "BOOL_AND": lambda: z3.And(truth(x), truth(y)),
                              "BOOL_OR": lambda: z3.Or(truth(x), truth(y)),
                              "BOOL_XOR": lambda: z3.Xor(truth(x), truth(y))}[code]()
                elif code in {"INT_NEGATE", "INT_2COMP"}:
                    result = ~x if code == "INT_NEGATE" else -x
                elif code in {"INT_LEFT", "INT_RIGHT", "INT_SRIGHT"}:
                    # P-code oversized shifts do not truncate the count to operand width.
                    count_width = max(x.size(), y.size())
                    xx, yy = resize(x, count_width, code == "INT_SRIGHT"), resize(y, count_width)
                    result = {"INT_LEFT": lambda: xx << yy, "INT_RIGHT": lambda: z3.LShR(xx, yy),
                              "INT_SRIGHT": lambda: xx >> yy}[code]()
                else:
                    if x.size() != y.size():
                        raise Unmodeled("invalid P-code operand widths")
                    result = {
                        "INT_ADD": lambda: x + y, "INT_SUB": lambda: x - y,
                        "INT_MULT": lambda: x * y, "INT_AND": lambda: x & y,
                        "INT_OR": lambda: x | y, "INT_XOR": lambda: x ^ y,
                        "INT_EQUAL": lambda: x == y, "INT_NOTEQUAL": lambda: x != y,
                        "INT_LESS": lambda: z3.ULT(x, y), "INT_LESSEQUAL": lambda: z3.ULE(x, y),
                        "INT_SLESS": lambda: x < y, "INT_SLESSEQUAL": lambda: x <= y,
                    }[code]()
            cache[key] = resize(result, w)
            return cache[key]
        finally:
            visiting.remove(key)

    def proof(original, candidate):
        solver = z3.Solver()
        solver.set(timeout=solver_ms)
        solver.add(original != candidate)
        answer = solver.check()
        return {"solver": str(answer),
                "verdict": "PROVEN" if answer == z3.unsat else "REFUTED" if answer == z3.sat else "UNVERIFIED",
                "counterexample": str(solver.model())[:8192] if answer == z3.sat else None,
                "reason": solver.reason_unknown() if answer == z3.unknown else None}

    expressions = []
    for op in rows:
        selected = op["inputs"][1:] if op["opcode"] == "RETURN" else (
            op["inputs"][1:2] if op["opcode"] == "CBRANCH" else [])
        for key in selected:
            try:
                expr = value(key)
                simple = z3.simplify(expr)
                guard = z3.simplify(reach(op["block"]))
                expressions.append({"node": key, "use": op["opcode"], "address": op["address"],
                    "expression": expr.sexpr()[:16384], "simplified": simple.sexpr()[:16384],
                    "reach_condition": guard.sexpr()[:16384], "representation_truncated":
                    max(len(expr.sexpr()), len(simple.sexpr()), len(guard.sexpr())) > 16384,
                    "equivalence": proof(expr, simple), "scope": "pure exported IR dependency slice"})
            except (Unmodeled, z3.Z3Exception, KeyError, ValueError) as exc:
                unknowns[key] = str(exc)
                expressions.append({"node": key, "use": op["opcode"], "address": op["address"],
                                    "equivalence": {"verdict": "UNVERIFIED"}, "reason": str(exc)})

    def claim_tree(tree, depth=0):
        if depth > 32:
            raise ValueError("claim depth exceeds 32")
        if "var" in tree:
            key = tree["var"]
            if key not in nodes or key in defs or nodes[key].get("constant"):
                raise ValueError("claim var must name an exported input node")
            return value(key)
        if "const" in tree:
            bits = int(tree["bits"])
            if not 1 <= bits <= 128:
                raise ValueError("claim width must be 1..128")
            return z3.BitVecVal(int(str(tree["const"]), 0), bits)
        args = [claim_tree(v, depth + 1) for v in tree.get("args", [])]
        kind = tree.get("op")
        if kind == "not" and len(args) == 1:
            return z3.Not(truth(args[0]))
        if len(args) != 2:
            raise ValueError("claim binary operation requires two arguments")
        x, y = args
        functions = {"eq": lambda: x == y, "ne": lambda: x != y,
                     "and": lambda: z3.And(truth(x), truth(y)),
                     "or": lambda: z3.Or(truth(x), truth(y)),
                     "xor": lambda: x ^ y, "add": lambda: x + y, "sub": lambda: x - y,
                     "mul": lambda: x * y, "band": lambda: x & y, "bor": lambda: x | y}
        if kind not in functions:
            raise ValueError("unsupported claim operation")
        return functions[kind]()

    checked = []
    for claim in (claims or []):
        try:
            original = value(claim["node"])
            candidate = resize(claim_tree(claim["expression"]), original.size())
            checked.append({"node": claim["node"], **proof(original, candidate)})
        except (Unmodeled, z3.Z3Exception, KeyError, ValueError, TypeError) as exc:
            checked.append({"node": claim.get("node"), "verdict": "UNVERIFIED", "reason": str(exc)})
    effects = sorted({o["opcode"] for o in rows if o["opcode"] in {
        "CALL", "CALLIND", "CALLOTHER", "LOAD", "STORE", "INDIRECT", "BRANCHIND"}})
    return {"ok": True, "z3_version": z3.get_version_string(), "expressions": expressions,
            "claims": checked, "inputs": variables, "unknowns": unknowns, "effects": effects,
            "export_truncated": data.get("truncated", False),
            "whole_function_equivalence": "not_established",
            "limitations": ["SMT results concern exported decompiler IR, not all machine behavior.",
                            "Unknown memory, calls, loops and truncated exports prevent whole-function claims.",
                            "No VM handlers or security checks are patched."]}


def pcode_z3_simplify(target: str, start_rva: str, config: AppConfig,
                      max_ops: int = 2048, timeout_seconds: int = 30,
                      claims: list[dict] | None = None) -> dict[str, Any]:
    try:
        rva = int(start_rva, 16)
        if not 0 <= rva <= 0xFFFFFFFF or not 1 <= max_ops <= 4096 or not 1 <= timeout_seconds <= 120:
            raise ValueError("RVA must fit uint32; max_ops 1..4096; timeout_seconds 1..120")
        if claims and (len(claims) > 32 or len(json.dumps(claims)) > 32768):
            raise ValueError("claims exceed input budget")
        path = target_file(target)
        digest = file_sha256(path)
        if digest == PROTECTED_CORE_SHA256:
            return failure("protected_target_excluded",
                           "Use bounded Capstone/Unicorn on the original core; Ghidra import is excluded.")
        import pefile
        with pefile.PE(str(path), fast_load=True) as pe:
            if pe.FILE_HEADER.Machine not in {0x14C, 0x8664}:
                raise ValueError("P-code adapter supports x86/x64 PE only")
        launcher = config.tool_path("ghidra_headless")
        if not launcher.is_file():
            return failure("tool_missing", "Ghidra Headless is missing", path=str(launcher))
        run = WorkspaceManager(config).new_run(path, "pcode-z3")
        projects = run / "projects"
        projects.mkdir()
        report = run / "pcode.json"
        command = [str(launcher), str(projects), "WinArchPcode", "-import", str(path),
                   "-noanalysis", "-deleteProject", "-scriptPath", str(bundled_path("ghidra_scripts")),
                   "-postScript", "WinArchPcodeExport.java", hex(rva), str(max_ops),
                   str(timeout_seconds), str(report)]
        result = run_command(command, timeout=min(config.headless_timeout, timeout_seconds + 120),
                             cwd=run, logs_dir=run,
                             env=java_environment(config, launcher, run / "ghidra-state"))
        result.update(target=str(path), sha256=digest, start_rva=hex(rva),
                      run_dir=str(run), pcode_report=str(report), no_auto_analysis=True)
        if result["ok"] and report.is_file():
            data = json.loads(report.read_text(encoding="utf8"))
            if data.get("ok"):
                result["analysis"] = (simplify_raw_pcode(json.loads(Path(data["raw_report"]).read_text(encoding="utf8")))
                                      if data.get("mode") == "raw_fallback" else simplify_pcode(data, claims))
                result["pcode"] = {k: v for k, v in data.items() if k not in {"nodes", "operations", "blocks"}}
            else:
                result.update(ok=False, error={"code": "pcode_export_failed", "message": data.get("error")})
        elif result["ok"]:
            result.update(ok=False, error={"code": "output_missing", "message": "Missing P-code report"})
        WorkspaceManager(config).write_json(run / "result.json", result)
        return result
    except (OSError, ValueError, ImportError) as exc:
        return failure("pcode_error", str(exc))
