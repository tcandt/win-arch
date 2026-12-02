"""Read APK/DEX bytes only; produce a complete Mobot Dalvik evidence inventory."""
import argparse
import hashlib
import json
import re
import struct
import sys
import zipfile
import zlib
from pathlib import Path

sys.dont_write_bytecode = True
from inspect_android_agent import parse_axml, read_uleb


def mutf8(data, off):
    declared, p = read_uleb(data, off)
    units = []
    start = p
    while data[p]:
        a = data[p]
        if a < 0x80:
            units.append(a)
            p += 1
        elif a & 0xE0 == 0xC0:
            units.append(((a & 0x1F) << 6) | (data[p + 1] & 0x3F))
            p += 2
        elif a & 0xF0 == 0xE0:
            units.append(((a & 15) << 12) | ((data[p + 1] & 63) << 6) | (data[p + 2] & 63))
            p += 3
        else:
            raise ValueError("Non-MUTF8 lead byte at %x" % p)
    if len(units) != declared:
        raise ValueError("MUTF8 UTF-16 size mismatch at %x" % off)
    text = struct.pack("<" + "H" * len(units), *units).decode("utf-16le", "surrogatepass")
    return text, {"offset": off, "utf16_units": declared, "raw_hex": data[start:p].hex()}


OPS = {}


def op(code, name, fmt):
    OPS[code] = (name, fmt)


for n, name, fmt in [
    (0, "nop", "10x"), (1, "move", "12x"), (2, "move/from16", "22x"),
    (3, "move/16", "32x"), (4, "move-wide", "12x"), (5, "move-wide/from16", "22x"),
    (6, "move-wide/16", "32x"), (7, "move-object", "12x"), (8, "move-object/from16", "22x"),
    (9, "move-object/16", "32x"), (10, "move-result", "11x"),
    (11, "move-result-wide", "11x"), (12, "move-result-object", "11x"),
    (13, "move-exception", "11x"), (14, "return-void", "10x"), (15, "return", "11x"),
    (16, "return-wide", "11x"), (17, "return-object", "11x"),
    (18, "const/4", "11n"), (19, "const/16", "21s"), (20, "const", "31i"),
    (21, "const/high16", "21h"), (22, "const-wide/16", "21s"),
    (23, "const-wide/32", "31i"), (24, "const-wide", "51l"), (25, "const-wide/high16", "21h"),
    (26, "const-string", "21c"), (27, "const-string/jumbo", "31c"), (28, "const-class", "21c"),
    (29, "monitor-enter", "11x"), (30, "monitor-exit", "11x"), (31, "check-cast", "21c"),
    (32, "instance-of", "22c"), (33, "array-length", "12x"), (34, "new-instance", "21c"),
    (35, "new-array", "22c"), (36, "filled-new-array", "35c"),
    (37, "filled-new-array/range", "3rc"), (38, "fill-array-data", "31t"),
    (39, "throw", "11x"), (40, "goto", "10t"), (41, "goto/16", "20t"),
    (42, "goto/32", "30t"), (43, "packed-switch", "31t"), (44, "sparse-switch", "31t"),
]:
    op(n, name, fmt)
for i, name in enumerate(["cmpl-float", "cmpg-float", "cmpl-double", "cmpg-double", "cmp-long"]):
    op(0x2D + i, name, "23x")
for i, name in enumerate(["eq", "ne", "lt", "ge", "gt", "le"]):
    op(0x32 + i, "if-" + name, "22t")
    op(0x38 + i, "if-" + name + "z", "21t")
for base, prefix, fmt, names in [
    (0x44, "a", "23x", ["get", "get-wide", "get-object", "get-boolean", "get-byte", "get-char", "get-short",
                       "put", "put-wide", "put-object", "put-boolean", "put-byte", "put-char", "put-short"]),
    (0x52, "i", "22c", ["get", "get-wide", "get-object", "get-boolean", "get-byte", "get-char", "get-short",
                       "put", "put-wide", "put-object", "put-boolean", "put-byte", "put-char", "put-short"]),
    (0x60, "s", "21c", ["get", "get-wide", "get-object", "get-boolean", "get-byte", "get-char", "get-short",
                       "put", "put-wide", "put-object", "put-boolean", "put-byte", "put-char", "put-short"]),
]:
    for i, name in enumerate(names):
        op(base + i, prefix + name, fmt)
for i, name in enumerate(["virtual", "super", "direct", "static", "interface"]):
    op(0x6E + i, "invoke-" + name, "35c")
    op(0x74 + i, "invoke-" + name + "/range", "3rc")
unary = ["neg-int", "not-int", "neg-long", "not-long", "neg-float", "neg-double",
         "int-to-long", "int-to-float", "int-to-double", "long-to-int", "long-to-float",
         "long-to-double", "float-to-int", "float-to-long", "float-to-double",
         "double-to-int", "double-to-long", "double-to-float", "int-to-byte", "int-to-char", "int-to-short"]
for i, name in enumerate(unary):
    op(0x7B + i, name, "12x")
arith = []
for typ in ["int", "long", "float", "double"]:
    names = ["add", "sub", "mul", "div", "rem"]
    if typ in ("int", "long"):
        names += ["and", "or", "xor", "shl", "shr", "ushr"]
    arith += [n + "-" + typ for n in names]
for i, name in enumerate(arith):
    op(0x90 + i, name, "23x")
    op(0xB0 + i, name + "/2addr", "12x")
for i, name in enumerate(["add", "rsub", "mul", "div", "rem", "and", "or", "xor"]):
    op(0xD0 + i, name + "-int/lit16", "22s")
for i, name in enumerate(["add", "rsub", "mul", "div", "rem", "and", "or", "xor", "shl", "shr", "ushr"]):
    op(0xD8 + i, name + "-int/lit8", "22b")
for code, name, fmt in [(0xFA, "invoke-polymorphic", "45cc"),
                        (0xFB, "invoke-polymorphic/range", "4rcc"),
                        (0xFC, "invoke-custom", "35c"), (0xFD, "invoke-custom/range", "3rc"),
                        (0xFE, "const-method-handle", "21c"), (0xFF, "const-method-type", "21c")]:
    op(code, name, fmt)
WIDTH = {"10x": 1, "12x": 1, "11x": 1, "11n": 1, "10t": 1,
         "22x": 2, "21s": 2, "21h": 2, "21c": 2, "22c": 2,
         "20t": 2, "23x": 2, "22t": 2, "21t": 2, "22s": 2, "22b": 2,
         "32x": 3, "31i": 3, "31c": 3, "35c": 3, "3rc": 3, "31t": 3, "30t": 3,
         "45cc": 4, "4rcc": 4, "51l": 5}


def signed(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def display(value):
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


def disassemble(data, code_off, refs):
    registers, ins, outs, tries, debug, count = struct.unpack_from("<4H2I", data, code_off)
    start = code_off + 16
    assert start + count * 2 <= len(data)
    units = struct.unpack_from("<" + "H" * count, data, start)
    rows = []
    pc = 0
    while pc < count:
        word = units[pc]
        opcode, hi = word & 255, word >> 8
        if opcode == 0 and hi:
            size = units[pc + 1]
            if hi == 1:
                width = 4 + size * 2
                name = "packed-switch-payload"
            elif hi == 2:
                width = 2 + size * 4
                name = "sparse-switch-payload"
            elif hi == 3:
                elements = units[pc + 2] | (units[pc + 3] << 16)
                width = 4 + (size * elements + 1) // 2
                name = "fill-array-data-payload"
            else:
                raise ValueError("Unknown payload %x at %x" % (word, start + pc * 2))
            rows.append({"pc": pc, "offset": start + pc * 2, "opcode": name, "width": width})
            pc += width
            continue
        if opcode not in OPS:
            raise ValueError("Unknown opcode %x at %x" % (opcode, start + pc * 2))
        name, fmt = OPS[opcode]
        width = WIDTH[fmt]
        assert pc + width <= count
        w = units[pc:pc + width]
        row = {"pc": pc, "offset": start + pc * 2, "opcode": name,
               "format": fmt, "width": width, "bytes": data[start + pc * 2:start + (pc + width) * 2].hex()}
        regs = []
        if fmt in ("11x", "21s", "21h", "21c", "31i", "31c", "51l", "21t", "31t"):
            regs = [hi]
        elif fmt in ("12x", "11n", "22c", "22t", "22s"):
            regs = [hi & 15] if fmt == "11n" else [hi & 15, hi >> 4]
        elif fmt == "22x":
            regs = [hi, w[1]]
        elif fmt == "32x":
            regs = [w[1], w[2]]
        elif fmt == "23x":
            regs = [hi, w[1] & 255, w[1] >> 8]
        elif fmt == "22b":
            regs = [hi, w[1] & 255]
        elif fmt in ("35c", "45cc"):
            n, g = hi >> 4, hi & 15
            regs = [w[2] & 15, (w[2] >> 4) & 15, (w[2] >> 8) & 15, w[2] >> 12, g][:n]
        elif fmt in ("3rc", "4rcc"):
            regs = list(range(w[2], w[2] + hi))
        if regs:
            row["registers"] = regs
        if fmt == "11n":
            row["literal"] = signed(hi >> 4, 4)
        elif fmt in ("21s", "22s"):
            row["literal"] = signed(w[1], 16)
        elif fmt == "21h":
            row["literal"] = signed(w[1], 16) << (48 if opcode == 25 else 16)
        elif fmt == "22b":
            row["literal"] = signed(w[1] >> 8, 8)
        elif fmt == "31i":
            row["literal"] = signed(w[1] | w[2] << 16, 32)
        elif fmt == "51l":
            row["literal"] = signed(sum(v << (16 * i) for i, v in enumerate(w[1:])), 64)
        if fmt in ("10t", "20t", "30t", "21t", "22t", "31t"):
            delta = signed(hi, 8) if fmt == "10t" else signed(w[1], 16) if fmt in ("20t", "21t", "22t") else signed(w[1] | w[2] << 16, 32)
            row["target_pc"] = pc + delta
        if fmt in ("21c", "22c", "31c", "35c", "3rc", "45cc", "4rcc"):
            idx = w[1] | ((w[2] << 16) if fmt == "31c" else 0)
            kind = ("strings" if opcode in (26, 27) else
                    "types" if opcode in (28, 31, 32, 34, 35, 36, 37) else
                    "fields" if 0x52 <= opcode <= 0x6D else
                    "methods" if 0x6E <= opcode <= 0x78 or opcode in (0xFA, 0xFB) else None)
            row["reference_index"] = idx
            if kind:
                row["reference_kind"] = kind
                row["reference"] = refs[kind][idx]
        rows.append(row)
        pc += width
    assert pc == count
    boundaries = {row["pc"] for row in rows}
    for row in rows:
        if "target_pc" in row:
            assert row["target_pc"] in boundaries
    return {"registers": registers, "ins": ins, "outs": outs, "tries": tries,
            "debug_info_offset": debug, "insns_size": count, "insns_offset": start,
            "decoded_code_units": pc, "instructions": rows}


def inspect(data):
    assert data[:4] == b"dex\n" and len(data) >= 112
    h = struct.unpack_from("<20I", data, 32)
    filesize, headersize, endian, linksize, linkoff, mapoff, ns, so, nt, to, np, po, nf, fo, nm, mo, nc, co, ds, do = h
    assert filesize == len(data) and headersize == 112 and endian == 0x12345678
    strings, string_evidence = [], []
    for i in range(ns):
        offset = struct.unpack_from("<I", data, so + i * 4)[0]
        text, evidence = mutf8(data, offset)
        strings.append(text)
        string_evidence.append({"index": i, "text": text, **evidence})
    types = [strings[struct.unpack_from("<I", data, to + i * 4)[0]] for i in range(nt)]
    protos = []
    for i in range(np):
        shorty, ret, paramsoff = struct.unpack_from("<3I", data, po + i * 12)
        params = []
        if paramsoff:
            n = struct.unpack_from("<I", data, paramsoff)[0]
            params = [types[x] for x in struct.unpack_from("<" + "H" * n, data, paramsoff + 4)]
        protos.append("(" + "".join(params) + ")" + types[ret])
    fields = []
    for i in range(nf):
        cls, typ, name = struct.unpack_from("<HHI", data, fo + i * 8)
        fields.append({"index": i, "class": types[cls], "name": strings[name], "type": types[typ]})
    methods = []
    for i in range(nm):
        cls, proto, name = struct.unpack_from("<HHI", data, mo + i * 8)
        methods.append({"index": i, "class": types[cls], "name": strings[name], "proto": protos[proto]})
    refs = {"strings": strings, "types": types, "fields": fields, "methods": methods}
    classes, calls, consts = [], [], []
    for i in range(nc):
        ci, flags, superclass, interfaces, source, annotations, classdata, staticvalues = struct.unpack_from("<8I", data, co + i * 32)
        cls = {"index": i, "descriptor": types[ci], "access_flags": flags,
               "superclass": types[superclass] if superclass != 0xFFFFFFFF else None,
               "source_file": strings[source] if source != 0xFFFFFFFF else None,
               "class_data_offset": classdata, "static_values_offset": staticvalues,
               "fields": [], "methods": []}
        if classdata:
            p = classdata
            counts = []
            for _ in range(4):
                c, p = read_uleb(data, p)
                counts.append(c)
            for kind, count in zip(("static", "instance"), counts[:2]):
                idx = 0
                for _ in range(count):
                    diff, p = read_uleb(data, p)
                    access, p = read_uleb(data, p)
                    idx += diff
                    cls["fields"].append({**fields[idx], "kind": kind, "access_flags": access})
            for kind, count in zip(("direct", "virtual"), counts[2:]):
                idx = 0
                for _ in range(count):
                    diff, p = read_uleb(data, p)
                    access, p = read_uleb(data, p)
                    code, p = read_uleb(data, p)
                    idx += diff
                    method = {**methods[idx], "kind": kind, "access_flags": access,
                              "native": bool(access & 0x100), "code_offset": code}
                    # Decode every method to validate boundaries; retain full bodies
                    # for the agent/hook packages and compact references for others.
                    if code:
                        body = disassemble(data, code, refs)
                        method["code_units"] = body["insns_size"]
                        method["registers"] = body["registers"]
                        if cls["descriptor"].startswith(("Lcom/mobot/", "Lcom/lody/whale/", "Lde/robv/android/xposed/")):
                            method["code"] = body
                        for insn in body["instructions"]:
                            ref = insn.get("reference")
                            if insn.get("reference_kind") == "methods":
                                calls.append({"caller": methods[idx], "pc": insn["pc"], "offset": insn["offset"], "opcode": insn["opcode"], "callee": ref})
                            elif insn.get("reference_kind") == "strings":
                                consts.append({"method": methods[idx], "pc": insn["pc"], "offset": insn["offset"], "text": ref})
                    cls["methods"].append(method)
        classes.append(cls)
    prefixes = ("Ljava/", "Ljavax/", "Landroid/", "Landroidx/", "Ldalvik/", "Lsun/")
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
            "header_counts": {"strings": ns, "types": nt, "protos": np, "fields": nf, "methods": nm, "class_defs": nc},
            "integrity": {"sha1_signature_matches": hashlib.sha1(data[32:]).digest() == data[12:32],
                          "adler32_matches": zlib.adler32(data[12:]) == struct.unpack_from("<I", data, 8)[0],
                          "all_method_bodies_decoded_without_unknown_opcode": True,
                          "all_branch_targets_on_instruction_or_payload_boundary": True,
                          "all_mutf8_lengths_match": True},
            "strings": string_evidence, "types": types, "fields": fields, "methods": methods,
            "classes": classes,
            "nonstandard_classes": [c for c in classes if not c["descriptor"].startswith(prefixes)],
            "calls": calls, "string_uses": consts}


def method_label(method):
    return display(method["class"] + "->" + method["name"] + method["proto"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apk", default="workspace/Mobot-layer4-analysis/elf_copies/login.apk")
    parser.add_argument("--out", default="workspace/Mobot-layer4-analysis")
    args = parser.parse_args()
    apk = Path(args.apk)
    raw = apk.read_bytes()
    out = Path(args.out)
    reportdir = out / "reports"
    reportdir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(apk) as z:
        manifest = parse_axml(z.read("AndroidManifest.xml"))
        dexes = [{"name": n, **inspect(z.read(n))} for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)]
    result = {"apk": {"path": str(apk.resolve()), "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)},
              "scope": "static byte parsing, no target execution", "manifest": manifest, "dex": dexes}
    (out / "dex_analysis.json").write_text(json.dumps(result, indent=2, ensure_ascii=True), encoding="utf-8")
    lines = ["# Login APK / DEX: bang chung Java", "", "Phan tich tinh, khong thuc thi APK/ELF.", "",
             f"APK SHA-256: `{result['apk']['sha256']}`", "", "## Manifest", "",
             "```json", json.dumps(manifest, ensure_ascii=True, indent=2), "```", ""]
    lines += [
        "## Kết luận dựa trên bytecode", "",
        "Package là `com.mobot.robot.ttl`, versionCode 1/versionName 1.0, minSdkVersion 19, targetSdkVersion 29. "
        "Manifest chỉ có manifest/uses-sdk/application; không khai báo uses-permission, activity, service, receiver, provider hoặc launcher intent. "
        "Vì vậy APK này không cung cấp entry point launcher trong manifest đã đọc. `PreloadJava.init(String,String)` là entry point lập trình có thể được lớp ngoài gọi; "
        "DEX riêng không chứng minh thành phần nào gọi nó.", "",
        "`PreloadJava` có 25 method, hai static field: `º:Handler` và `é:boolean`; sáu method mang cờ native: "
        "`GetAutoCheck`, `GetLoginMethod`, `GetLoginPassword`, `GetLoginUsername`, `Log`, `UpdateMainLoop`. "
        "Đây là khai báo JNI của agent. Không được đồng nhất chúng với method game bị hook. "
        "Nguồn và nơi lưu giá trị username/password không nằm trong phần thân Java của các khai báo native.", "",
        "Không có invoke tới `System.load`, `System.loadLibrary`, `Runtime.load` hoặc `Runtime.loadLibrary` trong toàn bộ code DEX đã giải mã. "
        "Không có literal `libhotgirl-x86.so` hoặc `libghostengine.so` trong string pool này. Do đó DEX không chứng minh cạnh Java -> nạp hai ELF; "
        "cần đối chiếu native loader và bảng RegisterNatives.", "",
        "Cấu trúc Whale/Xposed có thật nhưng call sites hook chỉ nằm trong phần thư viện. `XposedBridge.hookMethod` gọi "
        "`WhaleRuntime.hookMethodNative` tại DEX+`0x28a18`; `WhaleRuntime.handleHookedMethod` chuyển sang "
        "`XposedBridge.handleHookedMethod` tại `0x26ff4`; bridge gọi before/after callback và đường gọi original native. "
        "Không có call trực tiếp từ package `com.mobot` đến hookAllMethods/findAndHookMethod/hookMethodNative trong DEX này. "
        "Không tìm thấy class định nghĩa `de.robv.android.xposed`: bản đóng gói ở namespace `com.lody.whale.xposed`. "
        "Sự hiện diện API hook chưa chứng minh game method cụ thể đã được hook, cũng chưa chứng minh native ART implementation hoạt động.", "",
        "## Luồng khởi tạo và đăng nhập", "",
        "`init(String,String)`, code_item DEX+`0x2b9c4`, dài 294 code unit, kiểm tra cờ initialized rồi thao tác class-loader parent. "
        "Các reference `pathList`, `DexPathList`, `makeDexElements`/`makePathElements`, `dexElements` và `DexPathList$Element` "
        "cho thấy nó bổ sung DEX element từ tham số đường dẫn vào PathClassLoader qua reflection. Các biến thể chữ ký được thử cho các phiên bản Android. "
        "Đây là sửa cấu trúc class-loader trong process đã có Java context; không phải bằng chứng một launcher Android thông thường. "
        "Cờ initialized được đặt tại `0x2bc1a`, kể cả đường catch đi tới đó, nên cờ này không tự chứng minh thao tác class-loader thành công.", "",
        "`StartLogin`, DEX+`0x2b954`, tạo Handler trên main Looper, xoá callback cũ và post runnable. Runnable gọi vòng lặp "
        "`é()V`, code_item `0x2bca0`, dài 328 code unit. Vòng lặp kiểm tra có Activity và `GetAutoCheck`, đọc hai giá trị từ "
        "JNI getter rồi kiểm tra trạng thái SDK và dialog. Literal SDK quan sát được là `com.lib.tplsdk.utils.GameSDK`: "
        "`activity`, `mDialogLogin`, `isUserLoggedIn`, `showLogin`, `getUserName`; fallback Activity là "
        "`org.cocos2dx.cpp.AppActivity.getInstance`. Đây là bằng chứng tương tác SDK/Cocos qua reflection, không phải bằng chứng Unity/IL2CPP.", "",
        "Nhánh dialog duyệt cây View, phân loại EditText/Button, kiểm tra form và tìm nút đăng nhập theo text. "
        "Helper chọn nút có các literal nhập/nhap/login/log in/sign in, loại các lựa chọn mạng xã hội, đăng ký, khách và quên mật khẩu. "
        "Có nhánh cập nhật nội dung form, post thao tác nút, và fallback reflection tìm method nhận hai String trả void trên dialog. "
        "Đây là mô tả hành vi tĩnh của form SDK; không trích xuất giá trị tài khoản hoặc thực hiện đăng nhập.", "",
        "`GetLoggedInUserName`, code_item `0x2b8cc`, phản chiếu SDK `getUserName`, trả chuỗi rỗng khi null. "
        "`IsLoginDialogShown`, code_item `0x2b6d0`, kiểm tra dialog, window và isShowing. "
        "`GetLoginMethod` và `UpdateMainLoop` được khai báo native nhưng không có call từ code Java trong DEX đã đọc.", "",
        "Cuối vòng lặp, literal 1000 được truyền vào `Handler.postDelayed` tại DEX+`0x2bf38`. "
        "`StopLoginLoop` chỉ xoá callback hiện tại và không xoá Handler. Nhánh đã login gọi StopLoginLoop tại `0x2bd10` "
        "rồi đi tới common tail `0x2bf28`, nơi Handler khác null lại postDelayed. Vì vậy tên StopLoginLoop không đủ để khẳng định "
        "nhánh này chấm dứt lịch lặp lâu dài; bytecode hiện tại vẫn có đường đặt lịch lại. Không có kiểm chứng runtime.", "",
        "## Giới hạn", "",
        "Dalvik disassembly là mã byte quan sát, không phải source Java gốc. Các tên bị làm rối được giữ chính xác qua MUTF-8 "
        "và overload được phân biệt bằng proto. Kiểm tra boundary/length/SHA chỉ xác nhận parser nhất quán với tệp, không chứng minh "
        "đường code được thực thi. JSON giữ mọi class/method/field/string ID; phần thân instruction giữ đầy đủ cho Mobot/Whale/Xposed, "
        "các thư viện AndroidX khác giữ inventory và mọi call/string-use. Runtime ART/native và game state machine cần bằng chứng ELF riêng.", "",
    ]
    for dex in dexes:
        lines += ["## DEX inventory", "", f"DEX SHA-256: `{dex['sha256']}`", "",
                  "```json", json.dumps(dex["header_counts"], indent=2), "```", "",
                  "Tat ca method co code da duoc giai ma instruction theo dung do dai; UTF-16 length cua moi chuoi MUTF-8 da kiem tra.", "",
                  "## com.mobot: method va native declaration", ""]
        for cls in dex["classes"]:
            if cls["descriptor"].startswith("Lcom/mobot/"):
                lines.append("### " + cls["descriptor"])
                lines.append("")
                for m in cls["methods"]:
                    lines.append(f"- `{method_label(m)}`; flags `0x{m['access_flags']:x}`; code `0x{m['code_offset']:x}`; {m.get('code_units',0)} code units.")
                lines += ["", "Literal references:", ""]
                for use in dex["string_uses"]:
                    if use["method"]["class"] == cls["descriptor"]:
                        lines.append(f"- `DEX+0x{use['offset']:x}` {method_label(use['method'])}: `{display(use['text'])}`")
                lines += ["", "Invoke references:", ""]
                for call in dex["calls"]:
                    if call["caller"]["class"] == cls["descriptor"]:
                        lines.append(f"- `DEX+0x{call['offset']:x}` {method_label(call['caller'])} -> `{method_label(call['callee'])}`.")
                lines.append("")
        lines += ["## Hook / library loading call sites", ""]
        for call in dex["calls"]:
            callee = call["callee"]
            if any(k in callee["name"] for k in ("hook", "Hook", "loadLibrary")) or (callee["class"] in ("Ljava/lang/System;", "Ljava/lang/Runtime;") and callee["name"] == "load"):
                lines.append(f"- `DEX+0x{call['offset']:x}` `{method_label(call['caller'])}` -> `{method_label(callee)}`.")
        lines.append("")
    (reportdir / "DEX_JAVA.md").write_text("\n".join(lines), encoding="utf-8", errors="backslashreplace")
    print(json.dumps({"output": str(out / "dex_analysis.json"), "dex_counts": [d["header_counts"] for d in dexes]}, indent=2))


if __name__ == "__main__":
    main()
