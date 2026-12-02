"""Read-only ELF metadata and strict workspace gates for the two-phase audit."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
from audit_workspace_drift import snapshot, delta, digest, WORK, TARGET, EXPECTED
from elf_structural_common import ROOT, DEEP, ELF

NEW_NAMES = ("deep_static/workspace_drift_audit.json",
             "deep_static/indirect_monolith_refs.json",
             "deep_static/monolith_ends_and_callee.json",
             "deep_static/monolith_drift_validation.json",
             "LAYER4_MONOLITH_AND_DRIFT_AUDIT.md")


def utc():
    return datetime.now(timezone.utc).isoformat()


def gate_check():
    gate_file = DEEP/"workspace_drift_audit.json"
    gate = json.loads(gate_file.read_text(encoding="utf-8"))
    if not gate["gate"]["passed"]:
        raise RuntimeError("Gate 0 failed: further analysis prohibited")
    current = snapshot({WORK/name for name in NEW_NAMES})
    changes = delta(gate["snapshots"]["T0"]["manifest"], current["manifest"])
    if changes or current["errors"]:
        raise RuntimeError(json.dumps(dict(workspace_integrity_gate_failed=True,
                                          changes=changes, errors=current["errors"])))
    if digest(TARGET) != EXPECTED:
        raise RuntimeError("ELF hash mismatch")
    return current


def publish_new(name, result, script, inputs):
    path = DEEP/name
    if path.exists():
        raise FileExistsError("Refusing overwrite "+str(path))
    result["post_analysis_integrity"] = {
        k: v for k,v in gate_check().items() if k not in ("file_metadata",)}
    dependencies = list(dict.fromkeys([TARGET, Path(script).resolve(),
        Path(__file__).resolve(), ROOT/"scripts/audit_workspace_drift.py",
        ROOT/"scripts/elf_structural_common.py", ROOT/"scripts/resolve_elf_pic_bss.py",
        DEEP/"workspace_drift_audit.json", *inputs]))
    result["provenance"] = dict(
        schema_version=1, generated_at_utc=utc(), self_test_passed=True,
        script=dict(path=str(Path(script).resolve()), sha256=digest(script)),
        inputs=[dict(path=str(p), sha256=digest(p)) for p in dependencies],
        coordinate_system="ELF_VA zero-based; exclusive ends; GOT_VA=0xea78f0")
    with path.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=True)
        stream.write("\n")


def program_headers(raw):
    if raw[:7] != b"\x7fELF\x01\x01\x01":
        raise ValueError("Requires ELF32 little endian")
    offset = struct.unpack_from("<I", raw, 28)[0]
    stride, count = struct.unpack_from("<HH", raw, 42)
    if stride != 32 or offset+count*stride > len(raw):
        raise ValueError("Invalid program header table")
    return [dict(zip(("p_type","p_offset","p_vaddr","p_paddr","p_filesz",
                      "p_memsz","p_flags","p_align"),
                     struct.unpack_from("<8I", raw, offset+i*stride))) for i in range(count)]


def symbols(elf):
    result = []
    for table in elf.sections:
        if table["type"] not in (2,11):
            continue
        if table["entsize"] != 16 or table["size"] % 16:
            raise ValueError("Malformed symbol table")
        strings = elf.blob(elf.sections[table["link"]])
        for index,(off,value,size,info,other,shndx) in enumerate(
                struct.iter_unpack("<IIIBBH", elf.blob(table))):
            end = strings.find(b"\0", off)
            if end < off:
                raise ValueError("Invalid symbol string index")
            result.append(dict(table=table["name"], table_index=table["index"],
                               index=index, name=strings[off:end].decode("utf-8","replace"),
                               value=value,size=size,binding=info>>4,type=info&15,
                               visibility=other&3,shndx=shndx))
    return result


def self_test():
    raw = bytearray(96)
    raw[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<I", raw,28,64)
    struct.pack_into("<HH",raw,42,32,1)
    struct.pack_into("<8I",raw,64,1,0x100,0x200,0,32,64,6,4096)
    row = program_headers(raw)[0]
    assert row["p_type"] == 1 and row["p_filesz"] == 32 and row["p_memsz"] == 64
    return dict(passed=True, cases=["ELF32_PT_LOAD_parser"])


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true",required=True)
    p.parse_args()
    print(json.dumps(self_test()))
