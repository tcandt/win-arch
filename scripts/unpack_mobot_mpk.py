"""Offline MPK v2 XOR-16/zlib unpacker, bound to recovered initializer evidence.

Never executes extracted content. Four known JSON entries must validate before
any extraction. Every entry must pass zlib EOF/Adler32 and exact output length.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"workspace/AutoKHT-analysis"
TARGET=ROOT/"targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65/Mobot.mpk"
NAMES={9:"blacklist_monster.json",10:"hctn_monster.json",11:"item_sell.json",12:"tp_store.json"}
SIZES={9:521,10:175,11:192,12:181}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse(data):
    if data[:4]!=b"MPK\0": raise ValueError("MPK magic")
    version,header_size,stride,count,table,payload=struct.unpack_from("<6I",data,4)
    if (version,header_size,stride,count,table,payload)!=(2,12,40,16,28,668):
        raise ValueError("unreviewed package profile")
    entries=[]
    expected_offset=payload
    for i in range(count):
        record=data[table+i*stride:table+(i+1)*stride]
        flags,usize,csize,offset=struct.unpack_from("<4I",record,24)
        absolute=payload+offset
        if flags!=0x180: raise ValueError("unreviewed flags")
        if absolute!=expected_offset or absolute+csize>len(data) or usize>64*1024*1024:
            raise ValueError("entry range/size")
        entries.append({"index":i,"name_hash":f"0x{struct.unpack_from('<Q',record)[0]:016x}",
                        "key_hex":record[8:24].hex(),"flags":hex(flags),
                        "expected_output_size":usize,"stored_size":csize,"offset":absolute})
        expected_offset=absolute+csize
    if expected_offset!=len(data): raise ValueError("trailing bytes")
    return entries


def recover(data,row):
    key=bytes.fromhex(row["key_hex"])
    stored=data[row["offset"]:row["offset"]+row["stored_size"]]
    # Translation per interleaved key lane is exactly bytewise XOR, in C speed.
    decrypted=bytearray(len(stored))
    for lane,value in enumerate(key):
        table=bytes(i^value for i in range(256))
        decrypted[lane::16]=stored[lane::16].translate(table)
    obj=zlib.decompressobj()
    output=obj.decompress(decrypted,row["expected_output_size"]+1)
    if not obj.eof or obj.unused_data or obj.unconsumed_tail:
        raise ValueError("zlib not exactly one bounded complete stream")
    if len(output)!=row["expected_output_size"]:
        raise ValueError("output length mismatch")
    # Independent convenience API verifies the same complete Adler32 stream.
    if zlib.decompress(decrypted)!=output: raise ValueError("zlib API disagreement")
    adler=int.from_bytes(decrypted[-4:],"big")
    if zlib.adler32(output)&0xFFFFFFFF!=adler: raise ValueError("Adler32 mismatch")
    return output,{"decrypted_prefix_hex":decrypted[:16].hex(),"adler32":hex(adler),
                   "adler_verified":True,"zlib_eof":True,"exact_output_length":True,
                   "decrypted_sha256":sha(decrypted),"output_sha256":sha(output)}


def classify(data):
    result={"first_64_hex":data[:64].hex()}
    signatures=[(b"\x7fELF","ELF"),(b"MPK\0","MPK"),(b"SQLite format 3\0","SQLite"),
                (b"\x89PNG\r\n\x1a\n","PNG"),(b"BM","BMP"),(b"\xff\xd8\xff","JPEG"),
                (b"\x1bLua","Lua bytecode"),(b"\x1bLJ","LuaJIT bytecode"),(b"PK\x03\x04","ZIP")]
    if data[:2]==b"MZ":
        import pefile
        try:
            pe=pefile.PE(data=data,fast_load=True)
            result.update(format="PE",machine=hex(pe.FILE_HEADER.Machine),
                          is_dll=pe.is_dll(),image_base=hex(pe.OPTIONAL_HEADER.ImageBase),
                          sections=[s.Name.rstrip(b"\0").decode("ascii","replace") for s in pe.sections])
            return result
        except pefile.PEFormatError:
            pass
    for magic,name in signatures:
        if data.startswith(magic):
            result["format"]=name
            return result
    for encoding in ("utf-8-sig","utf-16"):
        try:
            text=data.decode(encoding)
        except (UnicodeError,LookupError):
            continue
        try:
            parsed=json.loads(text)
            result.update(format="JSON",encoding=encoding,root_type=type(parsed).__name__,
                          root_count=len(parsed) if isinstance(parsed,(dict,list)) else None)
            if isinstance(parsed,dict):
                result["root_keys"]=[str(k) for k in parsed.keys()][:30]
            return result
        except (ValueError,RecursionError):
            pass
        if text.lstrip().startswith(("<","<?xml")):
            result.update(format="XML/text candidate",encoding=encoding)
            return result
        if text and sum(c.isprintable() or c in "\r\n\t" for c in text)/len(text)>0.98:
            result.update(format="text",encoding=encoding,line_count=len(text.splitlines()))
            return result
    result["format"]="unknown binary"
    return result


def self_test(data,entries,constants):
    overlay=constants["overlay"]
    values=[overlay[hex(a)]["value"] for a in range(0x14f94b8,0x14f94be)]
    if values!=[0xd9]*6: raise ValueError("unexpected initializer byte constants")
    # Exhaustively verify the unsimplified C byte transform for all byte values.
    b8,b9,ba,bb,bc,bd=values
    for b in range(256):
        mixed=b^ba^bb
        actual=(((mixed|b9)+(bd&mixed)-bc)&255)^b9^ba
        assert actual==b
    tests=[]
    for i,size in SIZES.items():
        if entries[i]["expected_output_size"]!=size: raise ValueError("JSON size field")
        payload,proof=recover(data,entries[i])
        parsed=json.loads(payload.decode("utf-8"))
        tests.append({"index":i,"name":NAMES[i],"bytes":len(payload),"expected":size,
                      "json_utf8_verified":True,"json_type":type(parsed).__name__,**proof})
    return tests


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target",type=Path,default=TARGET)
    parser.add_argument("--constants",type=Path,default=OUT/"bss_recovery/constants.json")
    parser.add_argument("--output-dir",type=Path,default=OUT/"mpk_extracted")
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    data=args.target.read_bytes()
    constants=json.loads(args.constants.read_text(encoding="utf-8"))
    known=json.loads((OUT/"inventory.json").read_text(encoding="utf-8"))
    assert sha(data)==next(x["sha256"] for x in known["entries"] if x["path"]=="Mobot.mpk")
    assert constants["target_sha256"]==next(x["sha256"] for x in known["entries"] if x["path"]=="AutoKHT.exe")
    entries=parse(data)
    tests=self_test(data,entries,constants)
    proof={"package_sha256":sha(data),"constants_sha256":sha(args.constants.read_bytes()),
           "self_tests":tests,"all_four_json_passed":True,"formula":"stored[i] XOR record.key16[i & 15], then zlib",
           "native_execution":False}
    if args.self_test:
        (OUT/"mpk_self_test.json").write_text(json.dumps(proof,indent=2),encoding="utf-8")
        print(json.dumps({"json_tests":len(tests),"all_passed":True},indent=2))
        return
    dest=args.output_dir.resolve()
    targetdir=args.target.resolve().parent
    if dest==targetdir or targetdir in dest.parents: raise ValueError("output inside target")
    dest.mkdir(parents=True,exist_ok=True)
    results=[]
    for row in entries:
        payload,checks=recover(data,row)
        info=classify(payload)
        # Always use an inert extension for unknown, PE, ELF, and bytecode outputs.
        name=NAMES.get(row["index"],f"entry_{row['index']:02d}_{row['name_hash'][2:]}.bin")
        path=dest/name
        if path.exists():
            if path.read_bytes()!=payload:
                raise ValueError(f"refuse replacing a different output: {path.name}")
        else:
            path.write_bytes(payload)
        results.append({**row,"known_name":NAMES.get(row["index"]),"output_file":name,
                        "output_bytes":len(payload),**checks,"identification":info})
    proof["entries"]=results
    proof["all_16_sizes_verified"]=all(x["exact_output_length"] for x in results)
    proof["original_package_unchanged"]=sha(args.target.read_bytes())==sha(data)
    (OUT/"mpk_extraction_manifest.json").write_text(json.dumps(proof,indent=2),encoding="utf-8")
    print(json.dumps({"entries":len(results),"all_sizes_verified":True,
                      "formats":[{"i":r["index"],"format":r["identification"]["format"],"bytes":r["output_bytes"]} for r in results]},indent=2))


if __name__=="__main__":
    main()
