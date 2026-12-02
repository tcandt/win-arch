"""Parse patched Lua-5.3-shaped MPK chunks as data, never evaluating bytecode."""
import collections
import hashlib
import json
import struct
import sys

sys.dont_write_bytecode = True
from resolve_hotgirl_pic import BASE, save


class Chunk:
    def __init__(self, raw):
        self.raw, self.p = raw, 0
        self.constants, self.protos, self.tags = [], [], collections.Counter()

    def take(self, n):
        if n < 0 or self.p+n > len(self.raw):
            raise ValueError(f"read outside chunk at {self.p:#x}+{n}")
        b = self.raw[self.p:self.p+n]
        self.p += n
        return b

    def integer(self, n=4):
        return int.from_bytes(self.take(n), "little")

    def count(self):
        n = self.integer()
        if n > 1000000:
            raise ValueError("unbounded count")
        return n

    def string(self):
        n = self.integer(1)
        if n == 0:
            return None
        if n == 255:
            n = self.integer(4)
        return self.take(n-1)

    def proto(self, depth=0):
        if depth > 80:
            raise ValueError("prototype depth budget")
        start = self.p
        source = self.string()
        first, last = self.integer(), self.integer()
        params, vararg, stack = self.take(3)
        ncode = self.count()
        code_offset = self.p
        self.take(4*ncode)
        nconst = self.count()
        for index in range(nconst):
            pos = self.p
            tag = self.integer(1)
            self.tags[tag] += 1
            if tag in (8, 24):
                b = self.string()
                text = b.decode("utf8", "replace") if b is not None else ""
                self.constants.append({"offset": hex(pos), "prototype_offset": hex(start),
                                       "constant_index": index, "tag": tag, "bytes": len(b or b""),
                                       "text": text})
            elif tag in (5, 21):
                self.take(8)
            elif tag == 2:
                self.take(1)
            elif tag != 0:
                raise ValueError(f"unsupported constant tag {tag:#x} at {pos:#x}")
        up = self.count()
        self.take(up*2)
        children = self.count()
        for _ in range(children):
            self.proto(depth+1)
        lines = self.count()
        self.take(lines*4)
        locals_count = self.count()
        for _ in range(locals_count):
            self.string()
            self.take(8)
        upnames = self.count()
        for _ in range(upnames):
            self.string()
        self.protos.append({"offset": hex(start), "end_exclusive": hex(self.p),
                            "depth": depth, "source": None if source is None else source.decode("utf8", "replace"),
                            "first_line": first, "last_line": last, "parameters": params,
                            "vararg": vararg, "max_stack": stack, "instruction_count": ncode,
                            "instruction_offset": hex(code_offset), "constant_count": nconst,
                            "upvalue_count": up, "child_count": children})

    def parse(self):
        header = self.take(33)
        if header[:17] != bytes.fromhex("104d504b130019930d0a1a0a0404040808"):
            raise ValueError("unsupported MPK header")
        if header[17:25] != struct.pack("<q", 0x5678) or header[25:] != struct.pack("<d", 370.5):
            raise ValueError("MPK numeric probe mismatch")
        upvalues = self.integer(1)
        self.proto()
        if self.p != len(self.raw):
            raise ValueError(f"unconsumed chunk bytes {len(self.raw)-self.p}")
        return {"header_hex": header.hex(), "main_closure_upvalues": upvalues,
                "all_bytes_consumed": True, "prototypes": self.protos,
                "string_constants": self.constants, "constant_tag_counts": dict(self.tags)}


def main():
    archive = json.loads((BASE/"deep_static/hotgirl_embedded_archive.json").read_text(encoding="utf8"))
    rows = []
    for r in archive["records"]:
        path = BASE/r["path"]
        raw = path.read_bytes()
        if not raw.startswith(b"\x10MPK"):
            continue
        try:
            data = Chunk(raw).parse()
            rows.append({"name_hash_u64": r["name_hash_u64"], "path": r["path"],
                         "sha256": hashlib.sha256(raw).hexdigest(), "status": "parsed", **data})
        except ValueError as exc:
            rows.append({"name_hash_u64": r["name_hash_u64"], "path": r["path"], "status": "unresolved",
                         "reason": str(exc)})
    result = {"artifact_sha256": archive["artifact_sha256"], "native_payload_execution": False,
              "method": "bounded structural parser for patched Lua-5.3-shaped MPK chunks",
              "chunk_count": len(rows), "parsed_count": sum(r["status"] == "parsed" for r in rows), "chunks": rows,
              "limitations": ["Opcode semantics not asserted from structural parsing alone",
                              "Changed magic/version/type tags are preserved; files are not relabeled standard .luac"]}
    save(BASE/"deep_static/hotgirl_mpk_chunks.json", result)
    print(json.dumps({"chunk_count": len(rows), "parsed_count": result["parsed_count"],
                      "unresolved": [r for r in rows if r["status"] != "parsed"]}, indent=2))


if __name__ == "__main__":
    main()
