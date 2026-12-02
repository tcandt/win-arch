"""Pure-byte inventory of extracted ELF/ZIP/text, without loading any module."""

from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import zipfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"workspace/AutoKHT-analysis"


def cstring(data,offset):
    if not 0<=offset<len(data): return None
    end=data.find(b"\0",offset)
    if end<0: return None
    return data[offset:end].decode("utf-8","replace")


def elf(data):
    if data[5]!=1 or data[4] not in (1,2): raise ValueError("unsupported ELF profile")
    bits=32 if data[4]==1 else 64
    if bits==32:
        hdr=struct.unpack_from("<HHIIIIIHHHHHH",data,16)
        fmt="<IIIIIIIIII"
    else:
        hdr=struct.unpack_from("<HHIQQQIHHHHHH",data,16)
        fmt="<IIQQQQIIQQ"
    typ,machine,version,entry,phoff,shoff,flags,ehsize,phentsize,phnum,shentsize,shnum,shstrndx=hdr
    if shnum>10000 or shentsize<struct.calcsize(fmt): raise ValueError("section budget")
    sections=[]
    for i in range(shnum):
        s=struct.unpack_from(fmt,data,shoff+i*shentsize)
        name,kind,sflags,addr,offset,size,link,info,align,entsize=s
        if kind!=8 and (offset>len(data) or size>len(data)-offset):
            raise ValueError("ELF section out of range")
        sections.append(dict(index=i,name_offset=name,type=kind,flags=hex(sflags),va=hex(addr),
                             offset=offset,size=size,link=link,entry_size=entsize))
    if not 0<=shstrndx<len(sections): raise ValueError("ELF shstr")
    names=sections[shstrndx]
    strings=data[names["offset"]:names["offset"]+names["size"]]
    for s in sections:
        s["name"]=cstring(strings,s.pop("name_offset"))
    symbols=[]
    needed=[]
    soname=None
    for s in sections:
        if s["type"] in (2,11):
            table=sections[s["link"]]
            st=data[table["offset"]:table["offset"]+table["size"]]
            size=16 if bits==32 else 24
            stride=s["entry_size"] or size
            if stride<size: raise ValueError("symbol stride")
            for p in range(s["offset"],s["offset"]+s["size"],stride):
                if bits==32:
                    no,val,sz,info,other,ndx=struct.unpack_from("<IIIBBH",data,p)
                else:
                    no,info,other,ndx,val,sz=struct.unpack_from("<IBBHQQ",data,p)
                name=cstring(st,no)
                if name:
                    symbols.append({"name":name,"defined":ndx!=0,"value":hex(val),"size":sz,
                                    "binding":info>>4,"symbol_type":info&15,"table":s["name"]})
        elif s["type"]==6:
            table=sections[s["link"]]
            st=data[table["offset"]:table["offset"]+table["size"]]
            stride=8 if bits==32 else 16
            for p in range(s["offset"],s["offset"]+s["size"],stride):
                tag,value=struct.unpack_from("<II" if bits==32 else "<QQ",data,p)
                if tag==0: break
                if tag==1: needed.append(cstring(st,value))
                if tag==14: soname=cstring(st,value)
    ascii_strings=[(m.start(),m.group().decode("ascii")) for m in re.finditer(rb"[\x20-\x7e]{5,}",data)]
    terms={
        "process_memory":r"\b(?:ptrace|process_vm_readv|process_vm_writev|pread64?|ReadProcessMemory|WriteProcessMemory)\b|/proc/[^ ]*(?:maps|mem)",
        "dynamic_loader":r"^(?:dlopen|dlsym|dlclose|android_dlopen_ext)$",
        "OpenCV":r"opencv|cv::|matchTemplate|_ZN2cv",
        "OCR_AI":r"tesseract|leptonica|paddleocr|ncnn|onnxruntime|tensorflow|_ZN4ncnn",
        "script":r"LuaJIT|luaL_|lua_pcall|lua_gettop|duk_eval|quickjs",
        "game":r"libMyGame|libhotgirl|Fight|Monster|Player|Quest|Login|Skill|GetRole|GetItem",
        "image":r"stbi_|png_read|jpeg_read|screencap|ImageMatch|FindPic",
    }
    indicators={}
    allnames=[(s["name"],"symbol",s["value"]) for s in symbols]
    allnames += [(text,"literal",hex(offset)) for offset,text in ascii_strings]
    for category,pattern in terms.items():
        rows=[{"text":text[:240],"kind":kind,"location":loc} for text,kind,loc in allnames
              if re.search(pattern,text,re.I)]
        indicators[category]={"count":len(rows),"examples":rows[:35]}
    filenames=sorted(set(t for _,t in ascii_strings
                         if re.fullmatch(r"[A-Za-z0-9_./+-]+\.(?:so|apk|dex|json|sh|dat|xml|png|jpg|bin)",t)))
    return {"bits":bits,"machine":hex(machine),"type":typ,"entry":hex(entry),"soname":soname,
            "needed":needed,"sections":sections,"symbols":symbols,"indicators":indicators,
            "file_name_candidates":filenames,"ascii_string_count":len(ascii_strings),
            "limits":["Symbol/literal presence is a static capability indication; runtime reachability is unproven.",
                      "ELF container parsed without executing it or using its dynamic loader."]}


def main():
    manifest=json.loads((OUT/"mpk_extraction_manifest.json").read_text())
    rows=[]
    for e in manifest["entries"]:
        path=OUT/"mpk_extracted"/e["output_file"]
        data=path.read_bytes()
        if hashlib.sha256(data).hexdigest()!=e["output_sha256"]: raise ValueError("output changed")
        row={"index":e["index"],"sha256":e["output_sha256"],"format":e["identification"]["format"]}
        if data.startswith(b"\x7fELF"):
            row["elf"]=elf(data)
        elif data.startswith(b"PK\x03\x04"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                members=[{"name":i.filename,"compressed_bytes":i.compress_size,"bytes":i.file_size,
                          "crc32":hex(i.CRC),"compression":i.compress_type} for i in z.infolist()]
                if sum(i["bytes"] for i in members)>64*1024*1024: raise ValueError("ZIP expansion budget")
                bad=z.testzip()
                row["zip"]={"members":members,"all_crc_verified":bad is None,
                            "android_apk_structure": "AndroidManifest.xml" in z.namelist()
                            and any(re.fullmatch(r"classes\d*\.dex",n) for n in z.namelist())}
                dex=[]
                for name in z.namelist():
                    if re.fullmatch(r"classes\d*\.dex",name):
                        payload=z.read(name)
                        if payload[:4]!=b"dex\n": continue
                        count,off=struct.unpack_from("<II",payload,56)
                        if count>1000000: raise ValueError("DEX string budget")
                        values=[]
                        for p in range(off,off+count*4,4):
                            start=struct.unpack_from("<I",payload,p)[0]
                            for _ in range(5):
                                v=payload[start];start+=1
                                if v<128: break
                            text=cstring(payload,start)
                            if text: values.append(text)
                        selected=[t for t in values if re.search(r"^(?:L(?:com|net|org)/)|libhotgirl|libMyGame|native|su$|screencap|proxy|redsocks",t,re.I)]
                        dex.append({"name":name,"magic":payload[:8].hex(),"strings":count,
                                    "class_or_feature_candidates":selected[:160]})
                row["zip"]["dex"]=dex
        elif e["identification"]["format"]=="JSON":
            value=json.loads(data.decode("utf-8"))
            row["json"]={"type":type(value).__name__,"count":len(value),
                         "description":"static resource list","examples":value[:3] if isinstance(value,list) else None}
        elif e["index"]==14:
            row["script"]={"text":data.decode("utf-8"),"executed":False}
        rows.append(row)
    (OUT/"extracted_static_inventory.json").write_text(json.dumps({"entries":rows},indent=2,ensure_ascii=True),encoding="utf-8")
    print(json.dumps([{"i":r["index"],"format":r["format"],
                      **({"bits":r["elf"]["bits"],"soname":r["elf"]["soname"],"needed":r["elf"]["needed"],
                          "indicators":{k:v["count"] for k,v in r["elf"]["indicators"].items()}} if "elf" in r else {}),
                      **({"apk":r["zip"]["android_apk_structure"],"members":len(r["zip"]["members"])} if "zip" in r else {})} for r in rows],indent=2))


if __name__=="__main__":
    main()
