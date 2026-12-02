"""Offline ELF32 host inventory and fail-closed matching of proven GameAPI tuples.

No library loading, target execution, emulation, patching or protocol access.
--self-test uses only in-memory synthetic ELF fixtures and never opens the host.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "workspace/Mobot-layer4-analysis"
HOST = ROOT / "targets/360Auto/Apk/KiemHiepTinh2Mobile-release_10384_1.0.432/lib/x86/libMyGame.so"
BINDINGS = BASE / "deep_static/hotgirl_gameapi_bindings_verified.json"
HOST_SHA = "5707deb382eb6979af03504d5238dc7deb866385b4ae38d7637bf1cc6b219b5c"
SOURCE_SHA = "f779fbb6694171ecfb805e3094352cffcc347127eaa6440ffbef79ce65239c35"
MASK32 = 0xffffffff


def sha(data):
    return hashlib.sha256(data).hexdigest()


def number(value):
    if isinstance(value, bool):
        raise ValueError("boolean is not an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|[0-9]+)", value):
        return int(value, 0) if "x" in value else int(value, 10)
    raise ValueError("expected explicit integer")


def add32(address, delta):
    result = address + delta
    if not 0 <= result <= MASK32:
        raise ValueError("address arithmetic overflow")
    return result


def bounded(raw, offset, count):
    if offset < 0 or count < 0 or offset + count > len(raw):
        raise ValueError("truncated or invalid file range")
    return raw[offset:offset + count]


def cstring(raw, offset):
    if not 0 <= offset < len(raw):
        raise ValueError("string offset out of bounds")
    end = raw.find(b"\0", offset)
    if end < 0:
        raise ValueError("unterminated string")
    return raw[offset:end].decode("utf8", errors="strict")


def leb(data, pos, signed=False):
    value = shift = 0
    for _ in range(5):
        byte = bounded(data, pos, 1)[0]
        pos += 1
        value |= (byte & 127) << shift
        shift += 7
        if not byte & 128:
            if signed and byte & 64:
                value -= 1 << shift
            return value, pos
    raise ValueError("unsupported long LEB128")


def cie_pointer_encoding(body):
    """Read declared DWARF CIE augmentation without resolving personality code."""
    if not body or body[0] != 1:
        raise ValueError("unsupported CIE version")
    stop = body.find(b"\0", 1)
    if stop < 0:
        raise ValueError("invalid CIE augmentation")
    augmentation, pos = body[1:stop].decode("ascii"), stop + 1
    _, pos = leb(body, pos)
    _, pos = leb(body, pos, signed=True)
    pos += 1
    if not augmentation.startswith("z"):
        raise ValueError("CIE without bounded augmentation")
    size, pos = leb(body, pos)
    end, encoding = pos + size, 0
    bounded(body, pos, size)
    for tag in augmentation[1:]:
        if tag in ("L", "R"):
            field = bounded(body, pos, 1)[0]
            pos += 1
            if tag == "R":
                encoding = field
        elif tag == "P":
            personality = bounded(body, pos, 1)[0]
            pos += 1
            width = {0: 4, 2: 2, 3: 4, 4: 8, 10: 2, 11: 4, 12: 8}.get(personality & 15)
            if width is None or personality == 255:
                raise ValueError("unsupported personality pointer encoding")
            pos += width
        elif tag != "S":
            raise ValueError("unsupported CIE augmentation tag")
        if pos > end:
            raise ValueError("CIE augmentation exceeds declared size")
    if pos != end:
        raise ValueError("CIE augmentation size mismatch")
    return encoding


class HostELF:
    def __init__(self, raw):
        self.raw = raw
        if bounded(raw, 0, 7) != b"\x7fELF\x01\x01\x01":
            raise ValueError("requires ELF32 little-endian version1")
        h = struct.unpack("<HHIIIIIHHHHHH", bounded(raw, 16, 36))
        typ, machine, version, self.entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shstr = h
        if (typ, machine, version, ehsize) != (3, 3, 1, 52):
            raise ValueError("requires ELF32 ET_DYN EM_386")
        if shsize != 40 or not 0 < shnum <= 65535 or not 0 < shstr < shnum:
            raise ValueError("unsupported section table")
        rows = [struct.unpack("<IIIIIIIIII", bounded(raw, shoff + i * shsize, shsize))
                for i in range(shnum)]
        names = bounded(raw, rows[shstr][4], rows[shstr][5])
        self.sections = []
        for i, row in enumerate(rows):
            no, st, fl, va, off, size, link, info, align, entsize = row
            file_bytes = 0 if st == 8 else size
            data = bounded(raw, off, file_bytes)
            if va + size > 0x100000000:
                raise ValueError("section VA overflow")
            self.sections.append(dict(index=i, name=cstring(names, no), type=st, flags=fl,
                                      addr=va, offset=off, size=size, file_bytes=file_bytes,
                                      link=link, info=info, align=align, entsize=entsize,
                                      sha256=sha(data) if file_bytes else None))
        self.ss = {s["name"]: s for s in self.sections}
        self.segments = []
        if phnum and phsize != 32:
            raise ValueError("unsupported program table")
        for i in range(phnum):
            pt, po, pv, pp, pf, pm, pflags, pa = struct.unpack(
                "<IIIIIIII", bounded(raw, phoff + i * phsize, phsize))
            bounded(raw, po, pf)
            if pf > pm or pv + pm > 0x100000000:
                raise ValueError("invalid program range")
            self.segments.append(dict(index=i, type=pt, offset=po, addr=pv,
                                      file_bytes=pf, memory_bytes=pm, flags=pflags, align=pa))
        self.relocation_ranges = []
        for s in self.sections:
            if s["type"] not in (9, 4):
                continue
            stride = 8 if s["type"] == 9 else 12
            if s["entsize"] != stride or s["size"] % stride:
                raise ValueError("malformed relocation table")
            for pos in range(s["offset"], s["offset"] + s["size"], stride):
                address = struct.unpack_from("<I", raw, pos)[0]
                self.relocation_ranges.append((address, address + 4))

    def blob(self, section):
        s = self.ss[section] if isinstance(section, str) else section
        return bounded(self.raw, s["offset"], s["file_bytes"])

    def section(self, va, size=1, executable=False):
        matches = [s for s in self.sections
                   if s["flags"] & 2 and s["file_bytes"] and
                   s["addr"] <= va and va + size <= s["addr"] + s["file_bytes"] and
                   (not executable or s["flags"] & 4)]
        if len(matches) != 1:
            raise ValueError("VA is not in one admitted file-backed section")
        return matches[0]

    def read(self, va, count, relocation_safe=False):
        s = self.section(va, count)
        if relocation_safe and any(a < va + count and va < b for a, b in self.relocation_ranges):
            raise ValueError("read overlaps a dynamic relocation; stored bytes are not runtime pointers")
        return bounded(self.raw, s["offset"] + va - s["addr"], count)

    def symbols(self):
        symbols = []
        for s in self.sections:
            if s["type"] != 11:
                continue
            if s["entsize"] != 16 or s["size"] % 16 or s["link"] >= len(self.sections):
                raise ValueError("invalid dynsym layout")
            names = self.blob(self.sections[s["link"]])
            for index, row in enumerate(struct.iter_unpack("<IIIBBH", self.blob(s))):
                no, value, size, info, other, shndx = row
                symbols.append(dict(table=s["name"], index=index, name=cstring(names, no),
                                    elf_va=hex(value), size=size, bind=info >> 4,
                                    type=info & 15, visibility=other & 3, section_index=shndx))
        return symbols

    def fde_index(self):
        s = self.ss.get(".eh_frame_hdr")
        if not s:
            return {"status": "absent", "entries": []}
        data = self.blob(s)
        if data[:4] != bytes.fromhex("011b033b"):
            return {"status": "unsupported_header_encoding", "header_hex": data[:12].hex(), "entries": []}
        count = struct.unpack("<I", bounded(data, 8, 4))[0]
        bounded(data, 12, count * 8)
        entries = []
        for i in range(count):
            delta, fdelta = struct.unpack_from("<ii", data, 12 + 8 * i)
            start, fde = add32(s["addr"], delta), add32(s["addr"], fdelta)
            self.section(start, executable=True)
            length, cie_back = struct.unpack("<II", self.read(fde, 8))
            if length < 12 or length == MASK32:
                raise ValueError("unsupported FDE record")
            body = self.read(fde + 8, length - 4)
            cie = fde + 4 - cie_back
            cie_length, cie_id = struct.unpack("<II", self.read(cie, 8))
            cie_body = self.read(cie + 8, cie_length - 4)
            fde_start = span = None
            try:
                encoding = cie_pointer_encoding(cie_body) if cie_id == 0 else None
            except ValueError:
                encoding = None
            if encoding == 0x1b:
                fde_start = add32(fde + 8, struct.unpack_from("<i", body)[0])
                span = struct.unpack_from("<I", body, 4)[0]
                if start == fde_start and span:
                    try:
                        self.section(start, span, executable=True)
                        end, status = add32(start, span), "range_decoded_from_fde"
                    except ValueError:
                        end, status = None, "range_unknown_invalid_executable_extent"
                elif start != fde_start:
                    end, status = None, "range_unknown_index_start_mismatch"
                else:
                    end, status = None, "range_unknown_zero_span"
            else:
                end, status = None, "range_unknown_unsupported_cie"
            entries.append(dict(index=i, start_elf_va=hex(start), end_exclusive_elf_va=hex(end) if end else None,
                                fde_elf_va=hex(fde), cie_elf_va=hex(cie), status=status,
                                cie_fde_pointer_encoding=hex(encoding) if encoding is not None else None,
                                decoded_fde_start_elf_va=hex(fde_start) if fde_start is not None else None,
                                decoded_fde_span=span))
        return dict(status="complete_index", encoding_hex=data[:4].hex(),
                    indexed_fde_count=count, entries=entries,
                    range_status_counts=dict(collections.Counter(r["status"] for r in entries)),
                    limitation="Declared unwind ranges are not proof of all functions or code reachability.")


def parse_pattern(text):
    tokens = text.split()
    if not 1 <= len(tokens) <= 4096 or any(not re.fullmatch(r"[0-9a-fA-F?]{2}", t) for t in tokens):
        raise ValueError("expected 1..4096 two-nibble byte tokens")
    values, masks = bytearray(), bytearray()
    for token in tokens:
        value = mask = 0
        for ch in token:
            value <<= 4
            mask <<= 4
            if ch != "?":
                value |= int(ch, 16)
                mask |= 15
        values.append(value)
        masks.append(mask)
    if not any(masks):
        raise ValueError("all-wildcard pattern is not admitted")
    return bytes(values), bytes(masks)


def scan_pattern(elf, text, max_hits=10000):
    values, masks = parse_pattern(text)
    fixed = [i for i, mask in enumerate(masks) if mask == 255]
    # Literal runs bound work to candidate locations without evaluating target code.
    runs = []
    for index in fixed:
        if runs and index == runs[-1][-1] + 1:
            runs[-1].append(index)
        else:
            runs.append([index])
    anchor = max(runs, key=len) if runs else []
    hits = []
    for s in elf.sections:
        if not (s["flags"] & 2 and s["flags"] & 4 and s["file_bytes"] >= len(values)):
            continue
        blob = elf.blob(s)
        if anchor:
            key, delta, cursor = values[anchor[0]:anchor[-1] + 1], anchor[0], 0
            positions = []
            while True:
                at = blob.find(key, cursor)
                if at < 0:
                    break
                positions.append(at - delta)
                cursor = at + 1
        else:
            positions = range(len(blob) - len(values) + 1)
        for offset in positions:
            if not 0 <= offset <= len(blob) - len(values):
                continue
            if all(blob[offset + i] & masks[i] == values[i] for i in range(len(values))):
                if len(hits) >= max_hits:
                    raise ValueError("match limit reached; uniqueness cannot be established")
                hits.append(dict(elf_va=hex(s["addr"] + offset), file_offset=s["offset"] + offset,
                                 section=s["name"], bytes_hex=blob[offset:offset + len(values)].hex()))
    return hits


def resolve_static(elf, match_va, contract):
    """Apply only explicitly described, evidence-backed address operations."""
    if contract.get("status") != "proven" or not contract.get("evidence_refs"):
        raise ValueError("resolver contract has no proven source evidence")
    steps = contract.get("steps")
    if not isinstance(steps, list) or len(steps) > 16:
        raise ValueError("resolver requires an explicit list of at most 16 operations")
    value, trace = match_va, []
    for step in steps:
        op, before = step.get("op"), value
        if op == "add":
            value = add32(value, number(step["value"]))
        elif op == "relative_branch":
            at = add32(value, number(step.get("instruction_offset", 0)))
            head = elf.read(at, 1)[0]
            if head in (0xe8, 0xe9):
                size, disp = 5, struct.unpack("<i", elf.read(at + 1, 4, True))[0]
            elif head == 0xeb or 0x70 <= head <= 0x7f:
                size, disp = 2, struct.unpack("<b", elf.read(at + 1, 1, True))[0]
            elif head == 0x0f and 0x80 <= elf.read(at + 1, 1)[0] <= 0x8f:
                size, disp = 6, struct.unpack("<i", elf.read(at + 2, 4, True))[0]
            else:
                raise ValueError("not an admitted direct relative branch encoding")
            value = add32(at + size, disp)
            elf.section(value, executable=True)
        elif op == "read_u32":
            at = add32(value, number(step.get("offset", 0)))
            if step.get("coordinate") != "elf_va_bias_zero":
                raise ValueError("stored u32 coordinate is not explicitly bias-zero ELF VA")
            value = struct.unpack("<I", elf.read(at, 4, True))[0]
            elf.section(value)
        else:
            raise ValueError("unsupported resolver operation")
        trace.append(dict(op=op, input_elf_va=hex(before), output_elf_va=hex(value)))
    if contract.get("result_kind") not in ("function", "data"):
        raise ValueError("resolver result_kind must be function or data")
    elf.section(value, executable=contract["result_kind"] == "function")
    return value, trace


def match_verified(elf, bindings):
    rows = bindings.get("verified_bindings")
    if not isinstance(rows, list) or bindings.get("verified_binding_count") != len(rows):
        raise ValueError("verified tuple count is inconsistent")
    output = []
    for index, row in enumerate(rows):
        item = dict(binding_index=index, name=row.get("name"), host_elf_va=None,
                    status="unresolved", matches=[], resolver_trace=[])
        try:
            proof = row.get("tuple_proof") or {}
            if proof.get("status") != "proven" or not proof.get("evidence_refs"):
                raise ValueError("tuple association requires proven source evidence")
            if not row.get("name") or not row.get("c_type") or not row.get("masked_x86_pattern"):
                raise ValueError("verified tuple is incomplete")
            hits = scan_pattern(elf, row["masked_x86_pattern"])
            item["matches"] = hits
            if len(hits) != 1:
                raise ValueError("pattern is absent or ambiguous")
            resolved, trace = resolve_static(elf, int(hits[0]["elf_va"], 16), row.get("resolver_contract") or {})
            item.update(status="static_pattern_and_resolver_verified",
                        host_elf_va=hex(resolved), resolver_trace=trace)
        except (ValueError, KeyError, TypeError) as error:
            item["blocker"] = str(error)
        output.append(item)
    return output


def synthetic_elf():
    raw = bytearray(0x600)
    raw[:16] = b"\x7fELF\x01\x01\x01" + bytes(9)
    struct.pack_into("<HHIIIIIHHHHHH", raw, 16, 3, 3, 1, 0, 0, 0x400, 0, 52, 0, 0, 40, 5, 1)
    names = b"\0.shstrtab\0.text\0.data\0.bss\0"
    raw[0x100:0x100 + len(names)] = names
    sections = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                (1, 3, 0, 0, 0x100, len(names), 0, 0, 1, 0),
                (11, 1, 6, 0x1000, 0x200, 0x100, 0, 0, 16, 0),
                (17, 1, 3, 0x2000, 0x300, 0x80, 0, 0, 4, 0),
                (23, 8, 3, 0x3000, 0x380, 0x80, 0, 0, 4, 0)]
    for i, section in enumerate(sections):
        struct.pack_into("<IIIIIIIIII", raw, 0x400 + 40 * i, *section)
    raw[0x200:0x300] = bytes([0x90]) * 0x100
    raw[0x210:0x215] = b"\xe8\x0b\0\0\0"
    raw[0x220:0x225] = b"\xe9\xfb\xff\xff\xff"
    raw[0x230:0x236] = b"\x0f\x85\xea\xff\xff\xff"
    raw[0x240:0x242] = b"\xeb\xde"
    raw[0x250:0x252] = b"\x75\xce"
    struct.pack_into("<I", raw, 0x300, 0x1020)
    struct.pack_into("<I", raw, 0x304, 0x2000)
    return bytes(raw)


def self_test():
    count = 0

    def check(condition):
        nonlocal count
        assert condition
        count += 1

    def reject(fn):
        try:
            fn()
        except (ValueError, KeyError, TypeError):
            check(True)
        else:
            raise AssertionError("expected fail-closed rejection")

    elf = HostELF(synthetic_elf())
    contract = lambda steps, kind="function": dict(status="proven", evidence_refs=["synthetic"],
                                                   steps=steps, result_kind=kind)
    check(elf.read(0x1010, 5) == b"\xe8\x0b\0\0\0")
    check(cie_pointer_encoding(bytes.fromhex("017a5200017c08011b0c040488010000")) == 0x1b)
    check(cie_pointer_encoding(bytes.fromhex("017a504c5200017c08079be591de001b1b0c040488010000")) == 0x1b)
    reject(lambda: cie_pointer_encoding(bytes.fromhex("017a5200017c08021b00")))
    reject(lambda: elf.read(0x3000, 4))
    reject(lambda: elf.read(0x10ff, 2))
    reject(lambda: HostELF(b"\x7fELF"))
    bad = bytearray(synthetic_elf())
    bad[18] = 40
    reject(lambda: HostELF(bytes(bad)))
    for pattern in ("??", "XX", "A", "AA|BB", "", "???"):
        reject(lambda p=pattern: parse_pattern(p))
    check(scan_pattern(elf, "E8 ?? ?? ?? ??")[0]["elf_va"] == "0x1010")
    check(scan_pattern(elf, "E? 0B 00 00 00")[0]["elf_va"] == "0x1010")
    check(scan_pattern(elf, "FF EE DD") == [])
    check(len(scan_pattern(elf, "90 90")) > 1)
    reject(lambda: scan_pattern(elf, "90", max_hits=2))
    for va in (0x1010, 0x1020, 0x1030, 0x1040, 0x1050):
        target, trace = resolve_static(elf, va, contract([{"op": "relative_branch"}]))
        check(target == 0x1020 and len(trace) == 1)
    check(resolve_static(elf, 0x1010, contract([{"op": "add", "value": 16}]))[0] == 0x1020)
    check(resolve_static(elf, 0x1030, contract([{"op": "add", "value": -16}]))[0] == 0x1020)
    check(resolve_static(elf, 0x2000, contract([{"op": "read_u32", "coordinate": "elf_va_bias_zero"}]))[0] == 0x1020)
    check(resolve_static(elf, 0x2004, contract([{"op": "read_u32", "coordinate": "elf_va_bias_zero"},
                                            {"op": "read_u32", "coordinate": "elf_va_bias_zero"}]))[0] == 0x1020)
    reject(lambda: resolve_static(elf, 0x2000, contract([{"op": "read_u32"}])))
    reject(lambda: resolve_static(elf, 0x1090, contract([{"op": "relative_branch"}])))
    reject(lambda: resolve_static(elf, 0x1010, contract([{"op": "execute"}])))
    reject(lambda: resolve_static(elf, 0x1010, {}))
    reject(lambda: add32(0, -1))
    reject(lambda: add32(MASK32, 1))
    reject(lambda: number(True))
    reject(lambda: resolve_static(elf, 0x2000, contract([], "function")))
    elf.relocation_ranges = [(0x2000, 0x2004)]
    reject(lambda: resolve_static(elf, 0x2000, contract([{"op": "read_u32", "coordinate": "elf_va_bias_zero"}])))
    elf.relocation_ranges = []
    row = dict(name="fixture", c_type="void(*)()", masked_x86_pattern="E8 ?? ?? ?? ??",
               tuple_proof=dict(status="proven", evidence_refs=["synthetic"]),
               resolver_contract=contract([{"op": "relative_branch"}]))
    check(match_verified(elf, dict(verified_binding_count=1, verified_bindings=[row]))[0]["host_elf_va"] == "0x1020")
    for patch in ({"tuple_proof": {}}, {"resolver_contract": {}}, {"masked_x86_pattern": "90 90"},
                  {"masked_x86_pattern": "AA BB CC"}, {"c_type": None}):
        result = match_verified(elf, dict(verified_binding_count=1, verified_bindings=[dict(row, **patch)]))[0]
        check(result["host_elf_va"] is None and result["status"] == "unresolved")
    check(match_verified(elf, dict(verified_binding_count=0, verified_bindings=[])) == [])
    reject(lambda: match_verified(elf, dict(verified_binding_count=1, verified_bindings=[])))
    print(json.dumps(dict(self_test="passed", checks=count, target_opened=False,
                          target_executed=False, output_files_written=False)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    import capstone as cs
    from capstone.x86 import X86_OP_MEM

    before_stat = HOST.stat()
    raw = HOST.read_bytes()
    if sha(raw) != HOST_SHA:
        raise ValueError("selected release_10384 host digest changed")
    elf = HostELF(raw)
    symbols, fdes = elf.symbols(), elf.fde_index()
    exports = [r for r in symbols if r["name"] and r["section_index"] != 0 and
               r["bind"] in (1, 2) and r["visibility"] in (0, 3)]
    anchor = 0xb68c80
    owners = [r for r in fdes["entries"]
              if r["end_exclusive_elf_va"] and int(r["start_elf_va"], 16) <= anchor <
              int(r["end_exclusive_elf_va"], 16)]
    owner = next((r for r in owners if int(r["start_elf_va"], 16) == anchor), None)
    end = int(owner["end_exclusive_elf_va"], 16) if owner else anchor + 512
    code = elf.read(anchor, end - anchor)
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    decoder.detail = True
    insns = list(decoder.disasm(code, anchor))
    witnesses = []
    stride_witnesses = []
    for insn in insns:
        for operand in insn.operands:
            if operand.type == X86_OP_MEM and operand.mem.disp in (0x33f8, 0x33fc, 0x3400, 0x3444):
                witnesses.append(dict(elf_va=hex(insn.address), bytes_hex=insn.bytes.hex(),
                                      mnemonic=insn.mnemonic, operands=insn.op_str,
                                      displacement=hex(operand.mem.disp),
                                      base_register=insn.reg_name(operand.mem.base)))
        if insn.mnemonic == "add" and insn.op_str == "eax, 0xc":
            stride_witnesses.append(dict(elf_va=hex(insn.address), bytes_hex=insn.bytes.hex(),
                                         mnemonic=insn.mnemonic, operands=insn.op_str,
                                         status="observed 12-byte pointer arithmetic; role inferred only in local dataflow"))
    anchor_symbols = [r for r in exports if int(r["elf_va"], 16) == anchor]
    binding_bytes = BINDINGS.read_bytes()
    bindings = json.loads(binding_bytes)
    if bindings["artifact_sha256"] != SOURCE_SHA:
        raise ValueError("GameAPI source artifact identity differs")
    matched = match_verified(elf, bindings)
    after_raw, after_stat = HOST.read_bytes(), HOST.stat()
    before = dict(sha256=sha(raw), bytes=len(raw), mtime_ns=before_stat.st_mtime_ns)
    after = dict(sha256=sha(after_raw), bytes=len(after_raw), mtime_ns=after_stat.st_mtime_ns)
    if before != after:
        raise ValueError("host changed during read-only inventory")
    provenance = dict(target_path=HOST.relative_to(ROOT).as_posix(), before=before, after=after,
                      unchanged=True, script_path=Path(__file__).relative_to(ROOT).as_posix(),
                      script_sha256=sha(Path(__file__).read_bytes()))
    inventory = dict(
        schema="hotgirl-host-binary-static-v1", provenance=provenance,
        coordinate_system="ELF VA, load bias zero; never a runtime address",
        execution_performed=False, writes_to_target=False,
        elf=dict(class_bits=32, endian="little", type="ET_DYN", machine="EM_386",
                 entry_elf_va=hex(elf.entry), sections=elf.sections, segments=elf.segments),
        dynamic_symbols=dict(count=len(symbols), defined_export_count=len(exports), exports=exports,
                             imported_count=sum(r["section_index"] == 0 and bool(r["name"]) for r in symbols)),
        unwind=fdes,
        structures_anchor=dict(
            claimed_elf_va=hex(anchor), source_comment="Structures literal: [10384] KUiMsgSel::Show @0xB68C80",
            exact_export_symbols=anchor_symbols, fde_owner=owner,
            bytes_sha256=sha(code), bytes_hex=code.hex(), decoded_bytes=sum(i.size for i in insns),
            instruction_count=len(insns), field_displacement_witnesses=witnesses,
            twelve_byte_increment_witnesses=stride_witnesses,
            decode_coverage="complete declared FDE byte range" if sum(i.size for i in insns) == len(code)
                            else "linear decode stopped before the end of selected byte range",
            instructions=[dict(elf_va=hex(i.address), bytes_hex=i.bytes.hex(),
                               mnemonic=i.mnemonic, operands=i.op_str) for i in insns],
            conclusion=("The unwind index declares a start at the comment's address; file-backed instructions "
                        "show the listed field displacements. No exact dynamic export name identifies KUiMsgSel::Show. "
                        "12-byte increments support a 12-byte element layout, but the complete "
                        "std::vector<std::string> type, named field ownership and old-version comparison remain "
                        "inferred or unknown. This is static evidence only.")),
        independent_tool_crosscheck=dict(
            operation="REA inspect_elf_notes", evidence_id="ev_f7b62642d14328c47aaa6bd65c7ae5ad2857d1bdea24aad7d28eeabb290c9aa7",
            target_sha256=HOST_SHA, bytes=21889792,
            build_id_hex="9a45ef463be385436b0008826ba0fc315f6f62b8",
            android_api=22, ndk_version="r27d", ndk_build_number="13750724"))
    patterns = dict(
        schema="hotgirl-host-pattern-matches-v1", provenance=provenance,
        bindings_source=dict(path=BINDINGS.relative_to(ROOT).as_posix(), sha256=sha(binding_bytes),
                             source_artifact_sha256=SOURCE_SHA),
        scan_scope="Only verified_bindings; executable, allocated, file-backed sections",
        verified_tuple_count=len(matched), resolved_count=sum(r["host_elf_va"] is not None for r in matched),
        results=matched, unverified_candidates_scanned=False,
        candidate_pool_diagnostic=dict(
            candidate_identifier_count=bindings.get("candidate_identifier_count"),
            independent_masked_pattern_count=bindings.get("independent_literal_counts", {}).get("masked_x86_pattern"),
            status="unverified; not associated with identifiers and not submitted for host resolution"),
        resolver_contract=dict(
            tuple_required=["name", "c_type", "masked_x86_pattern", "tuple_proof.status=proven",
                            "tuple_proof.evidence_refs", "resolver_contract"],
            resolver_required=["status=proven", "evidence_refs", "steps", "result_kind=function|data"],
            admitted_operations=["add signed integer with overflow rejection", "relative_branch E8/E9/EB/Jcc",
                                 "read_u32 file-backed bias-zero ELF VA, excluding relocation ranges"],
            uniqueness="Exactly one full masked match required before resolver evaluation",
            limitation="Explicit contract describes proven resolver semantics; no heuristic default or pool-order association"),
        blockers=(["No proven name/type/pattern/resolver tuples exist; host address assignment cannot proceed."]
                  if not matched else [r["blocker"] for r in matched if r.get("blocker")]),
        execution_performed=False, writes_to_target=False)
    outdir = BASE / "deep_static"
    for name, value in (("hotgirl_host_binary_static.json", inventory),
                        ("hotgirl_host_pattern_matches.json", patterns)):
        (outdir / name).write_text(json.dumps(value, indent=2, ensure_ascii=True), encoding="utf8")
    print(json.dumps(dict(host_sha256=HOST_SHA, bytes=len(raw), unchanged=True,
                          sections=len(elf.sections), dynamic_symbols=len(symbols), exports=len(exports),
                          fdes=len(fdes["entries"]), anchor_exports=anchor_symbols,
                          anchor_instructions=len(insns), field_witnesses=len(witnesses),
                          verified_tuples=len(matched), resolved=patterns["resolved_count"]), indent=2))


if __name__ == "__main__":
    main()
