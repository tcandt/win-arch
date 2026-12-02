"""Read-only x86 MFC resources/CRuntimeClass inspection; never loads target code."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

import pefile


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, size):
        if size < 0 or self.at+size > len(self.data):
            raise ValueError("Truncated resource template")
        value = self.data[self.at:self.at+size]
        self.at += size
        return value

    def unpack(self, fmt):
        return struct.unpack("<"+fmt, self.take(struct.calcsize("<"+fmt)))

    def align(self, size=4):
        self.take((-self.at) % size)

    def text(self):
        start = self.at
        while self.unpack("H")[0]:
            if self.at-start > 32768:
                raise ValueError("Resource string exceeds limit")
        return self.data[start:self.at-2].decode("utf-16-le", "strict")

    def field(self):
        first = self.unpack("H")[0]
        if first == 0xffff:
            return {"ordinal": self.unpack("H")[0]}
        if first == 0:
            return ""
        self.at -= 2
        return self.text()


def dialog(data):
    r = Reader(data)
    extended = data[:4] == b"\x01\x00\xff\xff"
    if extended:
        _, _, help_id, exstyle, style, count, *box = r.unpack("HHIIIHhhhh")
    else:
        style, exstyle, count, *box = r.unpack("IIHhhhh")
        help_id = None
    if count > 4096:
        raise ValueError("Control count exceeds limit")
    result = dict(extended=extended, help_id=help_id, style=hex(style),
                  extended_style=hex(exstyle), rect=box, menu=r.field(),
                  window_class=r.field(), title=r.field(), controls=[])
    if style & 0x40:
        size = r.unpack("H")[0]
        other = r.unpack("HBB") if extended else ()
        result["font"] = dict(point_size=size, extended_fields=other, face=r.text())
    atoms = {128: "Button", 129: "Edit", 130: "Static",
             131: "ListBox", 132: "ScrollBar", 133: "ComboBox"}
    for _ in range(count):
        r.align()
        if extended:
            help_id, exstyle, style, *rest = r.unpack("IIIhhhhI")
            box, identity = rest[:4], rest[4]
        else:
            style, exstyle, *rest = r.unpack("IIhhhhH")
            box, identity, help_id = rest[:4], rest[4], None
        kind, title = r.field(), r.field()
        if isinstance(kind, dict):
            kind = atoms.get(kind["ordinal"], kind)
        extra = r.unpack("H")[0]
        if not extended and extra == 1:
            raise ValueError("Invalid standard creation-data length")
        r.take(extra if extended else max(0, extra-2))
        result["controls"].append(dict(id=identity, window_class=kind, label=title,
                                       style=hex(style), rect=box, help_id=help_id))
    return result


def menu(data):
    r = Reader(data)
    version, offset = r.unpack("HH")
    if version not in (0, 1):
        raise ValueError("Unsupported menu-template version")
    r.take(offset)
    count = 0

    def items(depth=0):
        nonlocal count
        if depth > 32:
            raise ValueError("Menu nesting exceeds limit")
        rows = []
        while True:
            count += 1
            if count > 10000:
                raise ValueError("Menu item count exceeds limit")
            if version:
                r.align()
                kind, state, identity, flags = r.unpack("IIIH")
                popup = bool(flags & 1)
            else:
                flags = r.unpack("H")[0]
                popup = bool(flags & 0x10)
                identity = None if popup else r.unpack("H")[0]
                kind, state = None, None
            row = dict(id=identity, label=r.text(), flags=hex(flags),
                       type=kind, state=state)
            if popup:
                if version:
                    r.align()
                    row["help_id"] = r.unpack("I")[0]
                row["children"] = items(depth+1)
            rows.append(row)
            if flags & 0x80:
                return rows
    return dict(version=version, items=items())


def resources(pe):
    result = dict(entries=[], dialogs=[], menus=[], string_tables=[], errors=[])
    total = 0
    for kind in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", []):
        for name in getattr(kind, "directory", ()).entries:
            for lang in name.directory.entries:
                d = lang.data.struct
                total += d.Size
                if d.Size > 8*1024*1024 or total > 32*1024*1024:
                    raise ValueError("Resource bytes exceed limit")
                blob = pe.get_data(d.OffsetToData, d.Size)
                if len(blob) != d.Size:
                    raise ValueError("Resource payload lies outside file")
                row = dict(type_id=kind.id, type_name=str(kind.name) if kind.name else None,
                           id=name.id, name=str(name.name) if name.name else None,
                           language=lang.id, rva=hex(d.OffsetToData), bytes=d.Size,
                           sha256=hashlib.sha256(blob).hexdigest())
                result["entries"].append(row)
                try:
                    if kind.id == 5:
                        result["dialogs"].append({**row, **dialog(blob)})
                    elif kind.id == 4:
                        result["menus"].append({**row, **menu(blob)})
                    elif kind.id == 6:
                        r, entries = Reader(blob), []
                        if name.id is None:
                            raise ValueError("String table has no numeric block ID")
                        for index in range(16):
                            size = r.unpack("H")[0]
                            value = r.take(size*2).decode("utf-16-le", "strict")
                            entries.append(dict(id=(name.id-1)*16+index, text=value))
                        result["string_tables"].append({**row, "strings": entries})
                except (ValueError, struct.error, UnicodeError) as exc:
                    result["errors"].append({**row, "error": str(exc)})
    return result


class Image:
    def __init__(self, pe):
        self.pe, self.base = pe, pe.OPTIONAL_HEADER.ImageBase
        self.sections = [(s.Name.rstrip(b"\0").decode("ascii", "replace"),
                          self.base+s.VirtualAddress,
                          s.get_data()[:s.Misc_VirtualSize or s.SizeOfRawData])
                         for s in pe.sections]
        self.data = [s for s in self.sections if s[0] in (".rdata", ".data")]
        self.text = next(s for s in self.sections if s[0] == ".text")

    def read(self, va, size):
        for _, start, blob in self.sections:
            if start <= va and va+size <= start+len(blob):
                return blob[va-start:va-start+size]
        return b""

    def code(self, va):
        return self.text[1] <= va < self.text[1]+len(self.text[2])

    def data_pointer(self, va):
        return any(start <= va < start+len(blob) for _, start, blob in self.data)

    def ascii(self, va):
        blob = self.read(va, 1)
        if not blob or not self.data_pointer(va):
            return None
        for _, start, data in self.data:
            if start <= va < start+len(data):
                value, null, _ = data[va-start:va-start+201].partition(b"\0")
                if null and re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_:<> ,*$]{1,198}", value):
                    return value.decode("ascii")

    def base_accessor(self, va, depth=0):
        if depth > 4 or not self.code(va):
            return None
        b = self.read(va, 16)
        if len(b) < 8:
            return None
        if b[0] == 0xe9:
            return self.base_accessor(va+5+struct.unpack_from("<i", b, 1)[0], depth+1)
        if b[0] == 0xb8 and b[5] == 0xc3:
            return struct.unpack_from("<I", b, 1)[0]
        if b[:2] == b"\x8d\x05" and b[6] == 0xc3:
            return struct.unpack_from("<I", b, 2)[0]
        return None


def runtime_classes(image):
    candidates = {}
    for section, start, blob in image.data:
        for offset in range(0, len(blob)-27, 4):
            name_va, size, schema, create, base, next_, init = struct.unpack_from("<7I", blob, offset)
            if not 4 <= size <= 0x100000 or (schema != 0xffff and schema & 0x7fff0000):
                continue
            if create and not image.code(create):
                continue
            if base and not (image.data_pointer(base) or image.code(base)):
                continue
            if next_ and not image.data_pointer(next_):
                continue
            if init and not image.data_pointer(init):
                continue
            name = image.ascii(name_va)
            if not name:
                continue
            resolved = image.base_accessor(base) if image.code(base) else base
            candidates[start+offset] = dict(
                va=hex(start+offset), section=section, name=name, name_va=hex(name_va),
                object_size=size, schema=hex(schema), create_object_va=hex(create) if create else None,
                base_field=hex(base), base_runtime_va=hex(resolved) if resolved else None,
                base_kind="static_accessor_candidate" if image.code(base) else "direct_pointer",
                next_class=hex(next_), class_init=hex(init))
    accepted, unresolved = [], []
    for address, row in candidates.items():
        chain, seen, cursor = [], set(), address
        while cursor in candidates and cursor not in seen and len(chain) < 64:
            seen.add(cursor)
            item = candidates[cursor]
            chain.append(dict(name=item["name"], va=item["va"]))
            if item["name"] == "CObject" and item["base_field"] == "0x0":
                break
            cursor = int(item["base_runtime_va"], 0) if item["base_runtime_va"] else 0
        valid = bool(chain and chain[-1]["name"] == "CObject" and
                     candidates[int(chain[-1]["va"], 0)]["base_field"] == "0x0")
        row.update(base_chain=chain, validated_to_cobject=valid,
                   authority="static_structure_and_pointer_chain")
        (accepted if valid else unresolved).append(row)
    return dict(classes=accepted, unresolved_candidates=unresolved,
                candidate_count=len(candidates), validated_count=len(accepted))


def window_tables(image, runtime, rtti_path):
    """Join adjacent vftable/message templates to known MFC parent tables."""
    rtti = json.loads(rtti_path.read_text(encoding="utf8"))
    tables = {c["name"]: c["vftables"][0] for c in rtti["classes"] if c["vftables"]}
    runtime_names = {c["name"] for c in rtti["classes"]}
    messages = {0xf: "WM_PAINT", 0x14: "WM_ERASEBKGND", 0x19: "WM_CTLCOLOR",
                0xa: "WM_ENABLE", 0xc: "WM_SETTEXT", 0xd: "WM_GETTEXT",
                0xe: "WM_GETTEXTLENGTH", 0x18: "WM_SHOWWINDOW",
                0xf0: "BM_GETCHECK", 0xf1: "BM_SETCHECK", 0x102: "WM_CHAR",
                0x83: "WM_NCCALCSIZE", 0x84: "WM_NCHITTEST",
                0xa1: "WM_NCLBUTTONDOWN", 0xa2: "WM_NCLBUTTONUP",
                0x85: "WM_NCPAINT", 0x100: "WM_KEYDOWN", 0x110: "WM_INITDIALOG",
                0x111: "WM_COMMAND", 0x113: "WM_TIMER", 0x200: "WM_MOUSEMOVE",
                0x201: "WM_LBUTTONDOWN", 0x202: "WM_LBUTTONUP", 0x203: "WM_LBUTTONDBLCLK",
                0x2a1: "WM_MOUSEHOVER", 0x2a3: "WM_MOUSELEAVE", 0x5: "WM_SIZE",
                0x20: "WM_SETCURSOR", 0x7: "WM_SETFOCUS", 0x8: "WM_KILLFOCUS"}
    def entries(address):
        rows = []
        for n in range(128):
            raw = image.read(address+n*24, 24)
            if len(raw) != 24:
                return None
            message, code, identity, last, signature, function = struct.unpack("<6I", raw)
            if raw == b"\0"*24:
                return rows
            if not (0 < message <= 0xffff and identity <= last <= 0xffff and
                    0 < signature <= 0x1000 and image.code(function)):
                return None
            rows.append(dict(entry_va=hex(address+n*24), message=hex(message),
                             message_name=messages.get(message, "unresolved_message_name"),
                             notification_code=code, id=identity, last_id=last,
                             signature=signature, handler_va=hex(function)))
        return None
    for cls in runtime["classes"]:
        cls["in_cpp_rtti"] = cls["name"] in runtime_names
        if cls["in_cpp_rtti"] or len(cls["base_chain"]) < 2:
            continue
        parent = cls["base_chain"][1]["name"]
        if parent not in tables:
            continue
        parent_methods = tables[parent]["methods"]
        for delta in (28, 32):
            address, methods = int(cls["va"], 0)+delta, []
            for n in range(512):
                raw = image.read(address+n*4, 4)
                if len(raw) != 4:
                    break
                function = struct.unpack("<I", raw)[0]
                if not image.code(function):
                    break
                methods.append(dict(index=n, va=hex(function),
                                    parent_va=parent_methods[n]["va"] if n < len(parent_methods) else None,
                                    differs_from_parent=n >= len(parent_methods) or
                                        hex(function) != parent_methods[n]["va"]))
            shared = sum(not m["differs_from_parent"] for m in methods)
            if len(methods) < 20 or shared < min(len(methods), len(parent_methods))*0.6:
                continue
            table = dict(va=hex(address), methods=methods, parent_name=parent,
                         shared_slots=shared, differing_slots=len(methods)-shared,
                         authority="adjacency_and_parent_slot_similarity_candidate")
            cls["vftable_candidate"] = table
            tables[cls["name"]] = table
            # Slot 10 is accepted only if its bytes return an exact map address.
            # Physical adjacency alone can associate the next class's handlers.
            map_va = image.base_accessor(int(methods[10]["va"], 0))
            if map_va and image.data_pointer(map_va):
                raw = image.read(map_va, 8)
                base_map, entry_pointer = struct.unpack("<2I", raw) if len(raw) == 8 else (0, 0)
                rows = entries(entry_pointer)
                if rows is not None and image.code(base_map):
                    cls["message_map_candidate"] = dict(
                        va=hex(map_va), entries_va=hex(entry_pointer), base_map_accessor=hex(base_map),
                        getter_va=methods[10]["va"], entries=rows,
                        authority="vtable_slot_getter_returns_map_and_validated_entry_array")
            break


def self_test():
    wide = lambda s: (s+"\0").encode("utf-16-le")
    head = struct.pack("<IIHhhhh", 0, 0, 1, 0, 0, 100, 50)+b"\0\0\0\0"+wide("Fixture")
    head += b"\0"*((-len(head)) % 4)
    control = struct.pack("<IIhhhhH", 0x50010000, 0, 1, 1, 40, 12, 101)
    d = dialog(head+control+b"\xff\xff\x80\x00"+wide("Run")+b"\0\0")
    assert d["controls"][0]["id"] == 101 and d["controls"][0]["label"] == "Run"
    ex = struct.pack("<HHIIIHhhhh", 1, 0xffff, 0, 0, 0, 0, 0, 0, 30, 20)
    assert dialog(ex+b"\0\0\0\0"+wide("Extended"))["title"] == "Extended"
    m = struct.pack("<HHHH", 0, 0, 0x80, 100)+wide("Open")
    assert menu(m)["items"][0]["id"] == 100
    m = struct.pack("<HHIIIIH", 1, 4, 0, 0, 0, 200, 0x80)+wide("Close")
    assert menu(m)["items"][0]["id"] == 200
    # Owned fixture: direct and accessor base chains, plus a coincidental
    # structure-shaped record that must stay unresolved.
    data = bytearray(512)
    data[256:264] = b"CObject\0"
    data[272:280] = b"CDialog\0"
    data[288:297] = b"COwnedUI\0"
    data[304:313] = b"CNotReal\0"
    for at, name, size, base in (
        (0, 0x2100, 4, 0), (32, 0x2110, 128, 0x2000),
        (64, 0x2120, 160, 0x1000), (96, 0x2130, 64, 0)):
        struct.pack_into("<7I", data, at, name, size, 0xffff, 0, base, 0, 0)
    image = Image.__new__(Image)
    image.base = 0
    image.text = (".text", 0x1000, b"\xb8\x20\x20\x00\x00\xc3"+b"\0"*26)
    image.data = [(".rdata", 0x2000, bytes(data))]
    image.sections = [image.text, *image.data]
    found = runtime_classes(image)
    assert found["validated_count"] == 3
    owned = next(c for c in found["classes"] if c["name"] == "COwnedUI")
    assert [c["name"] for c in owned["base_chain"]] == ["COwnedUI", "CDialog", "CObject"]
    assert any(c["name"] == "CNotReal" for c in found["unresolved_candidates"])
    try:
        dialog(head[:12])
    except ValueError:
        return
    raise AssertionError("Truncated template was accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--rtti", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        print("Owned resource parser and runtime-chain fixtures: passed")
        return
    if args.target is None or args.output is None:
        parser.error("target and --output are required")
    raw = args.target.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) > 128*1024*1024:
        raise ValueError("PE exceeds limit")
    pe = pefile.PE(data=raw)
    if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
        raise ValueError("Only x86 PE32 is supported")
    result = dict(target=str(args.target.resolve()), sha256=digest,
                  image_base=hex(pe.OPTIONAL_HEADER.ImageBase),
                  resources=resources(pe), runtime=runtime_classes(Image(pe)),
                  target_executed=False, complete_feature_discovery=False,
                  limitations=["Only declared resources in this PE are enumerated.",
                               "No dialog/control at runtime is inferred from absent resource templates.",
                               "CRuntimeClass candidates require a validated static chain to CObject.",
                               "Complex/virtualized base accessors remain unresolved.",
                               "MFC metadata does not prove product-specific ownership."])
    if args.rtti:
        window_tables(Image(pe), result["runtime"], args.rtti)
    pe.close()
    assert hashlib.sha256(args.target.read_bytes()).hexdigest() == digest
    with args.output.open("x", encoding="utf8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
    print(json.dumps(dict(resource_entries=len(result["resources"]["entries"]),
                          dialogs=len(result["resources"]["dialogs"]),
                          menus=len(result["resources"]["menus"]),
                          string_tables=len(result["resources"]["string_tables"]),
                          runtime_validated=result["runtime"]["validated_count"],
                          runtime_unresolved=len(result["runtime"]["unresolved_candidates"]))))


if __name__ == "__main__":
    main()
