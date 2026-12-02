"""Read-only MSVC PE32 RTTI topology and operand-validated string candidates."""
from __future__ import annotations

import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import re
import struct
from collections import Counter, defaultdict

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

LIBRARIES = {
    "MSVC/STL": r"\bstd::|\btype_info\b|bad_alloc|bad_cast|bad_typeid|exception",
    "Boost": r"\bboost::", "OpenCV": r"\bcv::|opencv",
    "Qt": r"\bQt::|\bQ(?:Object|Widget|Window|Application|Dialog)\b",
    "DuiLib": r"\bDuiLib::", "ImGui": r"\bImGui",
    "Lua": r"\blua(?:_|::|\b)", "CEF": r"\bCef|\bcef_", "OpenSSL": r"openssl|libssl",
    "curl": r"\bcurl", "SQLite": r"\bsqlite",
    "MSVC ATL": r"\bATL::",
    "MSVC Concurrency": r"\bConcurrency::",
    "GDI+": r"\bGdiplus::",
    "QR Codegen": r"\bqrcodegen::",
    "Windows COM": r"^(?:IUnknown|IDispatch|IAccessible|IOle\w*|IStream|ISequentialStream|"
                   r"IDataObject|IDrop\w*|IFileDialog\w*|IMessageFilter|IEnum\w*|IStorage)$",
    "MSVC MFC": r"^_?AFX_|^CAfx|^CMFC|StrTraitMFC|^C(?:TypedPtr|Array<|List<|Map<|Ole|"
                r"TasksPane)|^C(?:Object|Wnd|CmdTarget|CmdUI|WinApp|WinThread|DC|ClientDC|WindowDC|"
                r"PaintDC|GdiObject|Menu|Static|Button|ListBox|ComboBox|Edit|ScrollBar|Pen|Brush|"
                r"Bitmap|File|Rgn|Dialog|DialogEx|DialogImpl|Font|PtrList|PtrArray|ObList|ObArray|"
                r"StringArray|StringList|ByteArray|UIntArray|MapPtrToPtr|MapStringToPtr|MapWordToOb|"
                r"NoTrackObject|SyncObject|Mutex|ThreadData|HandleMap|PropertySheet|PropertyPage|"
                r"View|ScrollView|Palette|CommonDialog|MemDC|CriticalSection|MemFile|StdioFile|"
                r"InternetSession|InternetFile|InternetConnection|HttpFile|HttpConnection|TaskDialog|"
                r"FileDialog|ColorDialog|PrintDialog|FrameWnd|FrameWndEx|MDIFrameWnd|MDIFrameWndEx|"
                r"MDIChildWnd|MDIChildWndEx|MiniFrameWnd|ControlBar|DockBar|DockSite|DockState|"
                r"Pane|BasePane|BaseTabbedPane|TabbedPane|DockablePane|CheckListBox|ArchiveStream|"
                r"DataRecoveryHandler|RecentPaneContainerInfo|RecentDockSiteInfo|DataSourceControl|"
                r"SharedFile|PreviewView|PreviewViewEx|DocItem|EnumUnknown|EnumArray|EnumFormatEtc|AutoHideDockSite|"
                r"ControlSiteFactoryMgr|OccManager|SessionMapPtrToPtr|ScreenWnd|TestCmdUI)(?:$|::)",
    "OpenSSL text": r"openssl|ossl[_-]|x509|certificate|master secret|library context|"
                    r"ext binder|SSL[/\\]|autodetected salt|critical CRL",
    "zlib text": r"\bzlib\b|\binflate(?:Init_|End|Reset|Back|\b)|\bdeflate(?:Init_|End|Reset|\b)|"
                 r"invalid window size|invalid distance|invalid literal/length",
    "MFC text": r"\bMFCButton_|\bAFX_|\bCMFC",
}
BUSINESS = re.compile(r"auto|game|window|script|capture|hook|task|login|account|inject|process|"
                      r"(?:^|[/\\_.\s])ext(?:ension)?(?:$|[/\\_.\s])", re.I)


def entropy(blob):
    if not blob:
        return 0.0
    return -sum((n/len(blob))*math.log2(n/len(blob)) for n in Counter(blob).values())


def classify(name):
    libraries = [key for key, pattern in LIBRARIES.items() if re.search(pattern, name, re.I)]
    return ("third_party" if libraries else "business_candidate" if BUSINESS.search(name)
            else "unclassified"), libraries


def demangle(name):
    if os.name == "nt":
        try:
            fn = ctypes.WinDLL("dbghelp").UnDecorateSymbolName
            fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
            fn.restype = ctypes.c_uint32
            buffer = ctypes.create_string_buffer(16384)
            decorated = "??_R0"+name[1:]+"@8"
            if fn(decorated.encode("ascii"), buffer, len(buffer), 0):
                text = buffer.value.decode("utf8", "replace")
                if "`RTTI Type Descriptor'" in text:
                    return re.sub(r"^(class|struct|enum) ", "", text.split(" `RTTI")[0]), "dbghelp"
        except (OSError, AttributeError):
            pass
    match = re.fullmatch(r"\.\?A(?:V|U|W4)([A-Za-z_][A-Za-z_0-9@]*)@@", name)
    if match:
        return "::".join(reversed(match[1].split("@"))), "simple_namespace_fallback"
    return name, "unresolved"


def string_categories(value):
    lower = value.lower()
    result = []
    if re.search(r"[\w.-]+\.(dll|drv|exe|ini|json|xml|lua|js|py|cfg|dat)\b", lower):
        result.append("file_module")
    if re.search(r"https?://|wss?://|/api/|/v\d+/", lower):
        result.append("network_endpoint")
    if re.search(r"[a-z]:\\|\\\\|(?:\.\.?[/\\])", value, re.I):
        result.append("path")
    if BUSINESS.search(value):
        result.append("architecture_keyword")
    if re.search(r"(?:class|wndclass|hwnd|dialog|button|menu|caption|窗口|登录|账号|脚本)", value, re.I):
        result.append("ui_class_or_label_candidate")
    if re.search(r"(?:lua_|lua::|javascript|python|script|execute|eval|registerfunction)", lower):
        result.append("scripting_candidate")
    return result


def safe_string(value):
    if re.search(r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|authorization)\s*[:=]\s*\S{6,}"
                 r"|-----BEGIN .*PRIVATE KEY-----|\b(?:sk-|AKIA)[A-Za-z0-9_-]{16,}", value, re.I):
        return "[redacted credential-like string]", True
    return value, False


class Image:
    def __init__(self, path):
        self.path = Path(path).resolve()
        if not 64 <= self.path.stat().st_size <= 128*1024*1024:
            raise ValueError("PE input exceeds scanner bounds.")
        self.raw = self.path.read_bytes()
        self.sha256 = hashlib.sha256(self.raw).hexdigest()
        self.pe = pefile.PE(data=self.raw, fast_load=True)
        if self.pe.FILE_HEADER.Machine != 0x14c or self.pe.OPTIONAL_HEADER.Magic != 0x10b:
            raise ValueError("This scanner requires x86 PE32.")
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.sections = []
        for section in self.pe.sections:
            start = self.base+section.VirtualAddress
            size = section.Misc_VirtualSize or section.SizeOfRawData
            if (section.PointerToRawData+min(size, section.SizeOfRawData) > len(self.raw)
                    or section.VirtualAddress+size > self.pe.OPTIONAL_HEADER.SizeOfImage):
                raise ValueError("Section exceeds PE image/file bounds.")
            blob = section.get_data()[:size]
            self.sections.append({"name": section.Name.rstrip(b"\0").decode("ascii", "replace"),
                                  "va": start, "rva": section.VirtualAddress, "size": size,
                                  "data": blob, "entropy": entropy(blob),
                                  "executable": bool(section.Characteristics & 0x20000000)})
        self.text = next((s for s in self.sections if s["name"] == ".text"), None)
        if not self.text or self.text["entropy"] > 7.2:
            raise ValueError("No eligible .text section below the 7.2 entropy threshold.")
        self.data = [s for s in self.sections if s["name"] in (".rdata", ".data")
                     and s["entropy"] <= 7.2]

    def contains(self, section, address, size=1):
        return section["va"] <= address and address+size <= section["va"]+len(section["data"])

    def read(self, va, size):
        section = next((s for s in self.sections if self.contains(s, va, size)), None)
        if section is None:
            raise ValueError("Scanner VA outside backed section bytes.")
        offset = va-section["va"]
        return section["data"][offset:offset+size]

    def is_data(self, va, size=1):
        return any(self.contains(s, va, size) for s in self.data)

    def word(self, va):
        return struct.unpack("<I", self.read(va, 4))[0]


def scan_rtti(image):
    types, pointers = {}, defaultdict(list)
    for section in image.data:
        blob, start = section["data"], section["va"]
        for match in re.finditer(rb"\.\?A(?:V|U|W4)[ -~]{1,500}?@@\x00", blob):
            at = match.start()
            va = start+at-8
            if at < 8 or va % 4 or not image.is_data(va, 9):
                continue
            name = match.group()[:-1].decode("ascii")
            decoded, method = demangle(name)
            group, libraries = classify(decoded)
            types[va] = {"type_descriptor_va": hex(va), "mangled_name": name,
                         "name": decoded, "demangle_method": method, "classification": group,
                         "library_indicators": libraries, "locators": [], "vftables": []}
        for offset in range(0, len(blob)-3, 4):
            value = struct.unpack_from("<I", blob, offset)[0]
            pointers[value].append(start+offset)
    for td, row in types.items():
        for td_field in pointers.get(td, []):
            col = td_field-12
            try:
                if not image.is_data(col, 20):
                    continue
                signature, displacement, ctor, referenced_td, chd = struct.unpack("<IIIII", image.read(col, 20))
                if signature or displacement > 0x100000 or ctor > 0x100000 or referenced_td != td:
                    continue
                if not image.is_data(chd, 16):
                    continue
                ch_signature, attrs, count, array = struct.unpack("<IIII", image.read(chd, 16))
                if ch_signature or not 1 <= count <= 4096 or not image.is_data(array, count*4):
                    continue
                first_bcd = image.word(array)
                if not image.is_data(first_bcd, 24) or image.word(first_bcd) != td:
                    continue
                bases, missing = [], []
                for index in range(count):
                    bcd = image.word(array+4*index)
                    if not image.is_data(bcd, 24):
                        missing.append(hex(bcd))
                        continue
                    parent_td = image.word(bcd)
                    _p_td, num_contained, mdisp, pdisp, vdisp, bcd_attrs = struct.unpack("<IIiiiI", image.read(bcd, 24))
                    bases.append({"type_descriptor_va": hex(parent_td),
                                  "bcd_va": hex(bcd),
                                  "name": types.get(parent_td, {}).get("name"),
                                  "contained_bases": num_contained,
                                  "mdisp": mdisp,
                                  "pdisp": pdisp,
                                  "vdisp": vdisp,
                                  "is_virtual_base": pdisp >= 0,
                                  "attributes": hex(bcd_attrs)})
                locator = {"va": hex(col), "object_offset": displacement, "constructor_offset": ctor,
                           "hierarchy_va": hex(chd), "hierarchy_attributes": attrs,
                           "base_descriptors": bases, "unresolved_base_descriptors": missing}
                row["locators"].append(locator)
                for meta in pointers.get(col, []):
                    if not any(s["name"] == ".rdata" and image.contains(s, meta, 8) for s in image.data):
                        continue
                    methods, cursor = [], meta+4
                    while len(methods) < 4096 and image.is_data(cursor, 4):
                        target = image.word(cursor)
                        if not image.contains(image.text, target):
                            break
                        methods.append({"index": len(methods), "va": hex(target),
                                        "rva": hex(target-image.base)})
                        cursor += 4
                    if methods:
                        row["vftables"].append({"va": hex(meta+4), "meta_ptr_va": hex(meta),
                                                "locator_va": hex(col), "methods": methods,
                                                "method_list_truncated": len(methods) == 4096,
                                                "authority": "validated_rtti_pointer_topology"})
            except (ValueError, struct.error):
                continue
    return list(types.values())


def scan_strings(image):
    catalog = []
    for section in image.data:
        if section["name"] != ".rdata":
            continue
        blob = section["data"]
        found = []
        for match in re.finditer(rb"[\x20-\x7e]{5,4096}", blob):
            found.append((match.start(), "ascii", match.group().decode("ascii")))
        for parity in (0, 1):
            data = blob[parity:len(blob)-((len(blob)-parity) % 2)]
            # Python indexes Unicode code points, whereas a supplementary
            # character consumes two UTF-16 code units in the PE. Keep an
            # explicit byte-offset map, including unpaired surrogates.
            decoded = data.decode("utf-16-le", "surrogatepass")
            byte_offsets = [0]
            for character in decoded:
                byte_offsets.append(byte_offsets[-1] + (4 if ord(character) > 0xffff else 2))
            for match in re.finditer(r"[\x20-\x7e\u00a0-\ud7ff\ue000-\ufffd]{5,4096}(?=\x00)", decoded):
                found.append((parity+byte_offsets[match.start()], "utf-16-le", match.group()))
        for offset, encoding, value in sorted(found):
            encoded = value.encode("utf-16-le" if encoding == "utf-16-le" else "ascii")
            if blob[offset:offset+len(encoded)] != encoded:
                raise ValueError("String byte-offset validation failed.")
            categories = string_categories(value)
            stored, sensitive = safe_string(value)
            catalog.append({"id": len(catalog), "va": hex(section["va"]+offset),
                            "rva": hex(section["rva"]+offset), "encoding": encoding,
                            "value": stored, "characters": len(value), "categories": categories,
                            "redacted": sensitive, "sha256": hashlib.sha256(value.encode("utf8")).hexdigest(),
                            "direct_references": []})
            if len(catalog) > 200000:
                raise ValueError("String catalog exceeds the explicit 200000-row budget.")
    return catalog


def reference_strings(image, catalog):
    wanted = {int(s["va"], 0): s for s in catalog if s["categories"] and not s["redacted"]}
    blob, start = image.text["data"], image.text["va"]
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    prologues = [m.start() for m in re.finditer(rb"\x55\x8b\xec|\x55\x89\xe5", blob)]
    import bisect
    for offset in range(len(blob)-3):
        value = struct.unpack_from("<I", blob, offset)[0]
        string = wanted.get(value)
        if string is None:
            continue
        decoded_sites = {}
        for back in range(1, 12):
            at = offset-back
            if at < 0:
                continue
            instructions = decoder.disasm(blob[at:at+15], start+at, count=1)
            insn = next(instructions, None)
            if not insn or insn.mnemonic not in ("push", "mov", "lea"):
                continue
            immediate = insn.imm_size == 4 and at+insn.imm_offset == offset and any(
                op.type == X86_OP_IMM and (op.imm & 0xffffffff) == value for op in insn.operands)
            absolute_mem = insn.disp_size == 4 and at+insn.disp_offset == offset and any(
                op.type == X86_OP_MEM and not op.mem.base and not op.mem.index
                and (op.mem.disp & 0xffffffff) == value for op in insn.operands)
            if immediate or absolute_mem:
                decoded_sites[at] = (insn.mnemonic, insn.op_str, insn.bytes.hex(),
                                     "immediate" if immediate else "absolute_memory")
        for at, (mnemonic, operands, encoded, kind) in decoded_sites.items():
            prior = bisect.bisect_right(prologues, at)-1
            entry = prologues[prior] if prior >= 0 and at-prologues[prior] <= 0x2000 else None
            # Validate that decoding from the candidate prologue actually reaches this site.
            reachable = False
            if entry is not None:
                cursor = entry
                for insn in decoder.disasm(blob[entry:at+15], start+entry):
                    cursor = insn.address-start
                    if cursor == at:
                        reachable = True
                        break
                    if insn.mnemonic in ("ret", "retf", "int3", "ud2") or cursor > at:
                        break
            string["direct_references"].append({
                "instruction_va": hex(start+at), "mnemonic": mnemonic, "operands": operands,
                "bytes": encoded, "operand_kind": kind,
                "boundary_authority": "candidate_decode_from_matching_operand",
                "function_entry_candidate": hex(start+entry) if reachable else None,
                "function_boundary_authority": "prologue_to_site_linear_decode" if reachable else "unresolved"})


def scan(path, output_dir, max_seeds=100):
    if not 1 <= max_seeds <= 1000:
        raise ValueError("max_seeds must be 1..1000.")
    image = Image(path)
    classes = scan_rtti(image)
    strings = scan_strings(image)
    reference_strings(image, strings)
    candidates = {}
    def offer(address, name, class_name, subsystem, score, evidence):
        key = int(address, 0)
        if not image.contains(image.text, key):
            return
        row = candidates.setdefault(key, {"address": hex(key), "address_kind": "va",
                    "name": name, "class_name": class_name, "subsystem": subsystem,
                    "score": score, "evidence": []})
        row["score"] = max(score, row["score"])
        row["evidence"].append(evidence)
    for cls in classes:
        if cls["classification"] != "business_candidate":
            continue
        for table in cls["vftables"]:
            for method in table["methods"]:
                offer(method["va"], cls["name"]+"__vfunc_"+str(method["index"]), cls["name"],
                      "cpp_virtual_methods", 100 if cls["classification"] == "business_candidate" else 35,
                      {"kind": "rtti_virtual_method", "type_descriptor": cls["type_descriptor_va"],
                       "vftable": table["va"], "index": method["index"],
                       "classification": cls["classification"]})
    for string in strings:
        if string["redacted"] or not string["categories"] or string["value"].startswith(".?A"):
            continue
        category, _ = classify(string["value"])
        if category == "third_party":
            continue
        for reference in string["direct_references"]:
            entry = reference["function_entry_candidate"]
            if entry:
                priority = 95 if "360autoext" in string["value"].lower() else 65
                offer(entry, "string_ref_"+string["rva"][2:], None,
                      string["categories"][0], priority,
                      {"kind": "string_xref_function_candidate", "string_id": string["id"],
                       "string_va": string["va"], "reference": reference})
    ordered = sorted(candidates.values(), key=lambda row: (-row["score"], int(row["address"], 0)))
    common = {"target": str(image.path), "sha256": image.sha256, "image_base": hex(image.base),
              "complete_discovery": False, "analysis_authority": "static_candidates_not_runtime_execution",
              "sections": [{k: v for k, v in s.items() if k != "data"} for s in image.sections],
              "excluded_sections": [s["name"] for s in image.sections
                                    if s["name"] not in (".text", ".rdata", ".data") or s["entropy"] > 7.2]}
    rtti = {**common, "type_count": len(classes), "vftable_count": sum(len(c["vftables"]) for c in classes),
            "classes": classes}
    catalog = {**common, "string_count": len(strings), "strings": strings,
               "xref_count": sum(len(s["direct_references"]) for s in strings)}
    seeds = {**common, "candidate_count": len(ordered), "selected_count": min(max_seeds, len(ordered)),
             "max_seeds": max_seeds, "seeds": ordered[:max_seeds],
             "limitations": ["RTTI topology does not enumerate non-polymorphic or RTTI-disabled classes.",
                            "String operands and prologue-derived function boundaries remain static candidates.",
                            "Only selected section bytes are scanned; no VM sections are disassembled.",
                            "Library/name indicators do not prove complete dependency versions or behavior."]}
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    outputs = (("rtti_classes.json", rtti), ("strings_catalog.json", catalog), ("business_seeds.json", seeds))
    for filename, _ in outputs:
        if (output_dir/filename).exists():
            raise ValueError(f"Output already exists; choose a fresh directory: {output_dir/filename}")
    for filename, value in outputs:
        destination = output_dir/filename
        with destination.open("x", encoding="utf8") as stream:
            json.dump(value, stream, indent=2, ensure_ascii=False)
    return {"ok": True, **{k: v for k, v in common.items() if k not in ("sections",)},
            "type_count": len(classes), "vftable_count": rtti["vftable_count"],
            "string_count": len(strings), "xref_count": catalog["xref_count"],
            "candidate_count": len(ordered), "selected_count": seeds["selected_count"],
            "output_dir": str(output_dir.resolve())}
