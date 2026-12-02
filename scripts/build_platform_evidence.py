"""Read saved PE/C/snapshot evidence; never load a native target."""
from __future__ import annotations

import hashlib
import json
import re
import struct
import uuid
from pathlib import Path

from recover_core_strings import DEFAULT_TARGET, ROOT, PEImage, disassembler

OUT = ROOT / "workspace/360Auto-full-src"
FOLDERS = ("core_subsystems_decompiled", "core_subsystems_followup_decompiled",
           "core_subsystems_services_decompiled")
SLICES = {
    "title_selection": (0x736866D9, 0x73686794),
    "manifest_parse": (0x7368E18F, 0x7368E2D0),
    "account_settings": (0x7368E5A7, 0x7368E820),
    "child_launch": (0x73690273, 0x736903C3),
    "child_extension_path": (0x736903E9, 0x73690438),
    "local_extension_load": (0x7377C13F, 0x7377C18B),
    "shortcut_com": (0x7364C52D, 0x7364C5D7),
}


def main():
    image = PEImage(DEFAULT_TARGET)
    catalog = json.loads((OUT / "recovered_core_strings.json").read_text(encoding="utf-8"))
    assert hashlib.sha256(image.bytes).hexdigest() == catalog["sha256"]
    literals = {int(r["decoder_va"], 16): r.get("decoded_string") for r in catalog["records"]}
    snapshot_path = ROOT / "sandbox/shared_out/dumps/pid-7888-final/360Auto_ram_dump.json"
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    exports = {}
    for module in snapshot["runtime_modules"]:
        for entry in module.get("exports", []):
            if entry.get("address") and not entry.get("forwarder"):
                exports.setdefault(int(entry["address"], 16), []).extend(
                    module["name"] + "!" + name for name in entry.get("names", []))
    # Historical pointer equality is a candidate API identity, not a live call trace.
    slots = {}
    for va in range(0x73F5E000, 0x73F5F000, 4):
        value = struct.unpack("<I", image.read(va, 4))[0]
        if value in exports:
            slots[va] = {"slot_va": hex(va), "stored_value": hex(value),
                         "export_names": sorted(set(exports[value])),
                         "authority": "saved PE pointer equals historical export address"}
    sources = []
    for folder in FOLDERS:
        for source in sorted((OUT / folder).rglob("*.c")):
            text = source.read_text(encoding="utf-8")
            refs = []
            for number, line in enumerate(text.splitlines(), 1):
                for match in re.finditer(r"FUN_([0-9a-f]{8})", line):
                    va = int(match[1], 16)
                    if va in literals:
                        refs.append({"line": number, "decoder_va": hex(va),
                                     "decoded_string": literals[va]})
            sources.append({"source": str(source.relative_to(OUT)),
                            "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                            "literal_references": refs})
    slices = []
    for label, (start, end) in SLICES.items():
        lines = ["; Independent byte disassembly from explicit reviewed start.",
                 "; No CFG reachability claim. VM return continuations may misalign decoding."]
        for ins in disassembler().disasm(image.read(start, end - start), start):
            line = f"{ins.address:08x}  {ins.bytes.hex()}  {ins.mnemonic} {ins.op_str}"
            if ins.mnemonic == "call":
                target = int(ins.op_str, 16) if ins.op_str.startswith("0x") else None
                if target in literals:
                    line += " ; literal=" + json.dumps(literals[target], ensure_ascii=True)
            for va, row in slots.items():
                if f"0x{va:x}" in ins.op_str:
                    line += " ; historical-export=" + ",".join(row["export_names"])
            lines.append(line)
        path = OUT / (label + ".reviewed.asm")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        slices.append({"label": label, "start_va": hex(start), "end_va": hex(end),
                       "path": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    asm_sources = []
    for folder in FOLDERS:
        for source in sorted((OUT / folder).glob("*.asm")):
            lines = source.read_text(encoding="utf-8").splitlines()
            annotated = []
            for line in lines:
                match = re.search(r"\bCALL 0x([0-9a-fA-F]{8})", line)
                if match and int(match[1], 16) in literals:
                    line += " ; recovered-literal=" + json.dumps(
                        literals[int(match[1], 16)], ensure_ascii=True)
                annotated.append(line)
            destination = OUT / "core_strings_annotated" / source.relative_to(OUT)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text("\n".join(annotated) + "\n", encoding="utf-8")
            asm_sources.append({"source": str(source.relative_to(OUT)),
                                "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                                "annotated": str(destination.relative_to(OUT))})
    protected_slots = []
    for va in (0x73F5EC34, 0x73F5ED78, 0x73F5E9E0, 0x73F5EA28, 0x73F5F084):
        protected_slots.append({"va": hex(va), "bytes": image.read(va, 8).hex(),
                                "value": hex(struct.unpack("<I", image.read(va, 4))[0]),
                                "api_identity_verified": va in slots})
    guid_constants = [
        {"va": hex(va), "bytes": image.read(va, 16).hex(),
         "guid_little_endian": str(uuid.UUID(bytes_le=image.read(va, 16)))}
        for va in (0x73E9DD90, 0x73EA7414, 0x73EA7444)
    ]
    evidence = {
        "target_sha256": catalog["sha256"],
        "snapshot_metadata_sha256": hashlib.sha256(snapshot_path.read_bytes()).hexdigest(),
        "snapshot_time": snapshot.get("captured_at"), "new_runtime_capture": False,
        "pointer_candidates": list(slots.values()), "sources": sources, "slices": slices,
        "protected_slots": protected_slots, "guid_constants": guid_constants,
        "annotated_assembly": asm_sources,
        "limitations": ["Pointer names depend on the saved snapshot and are not current API observations.",
                        "C and independent byte disassembly retain obfuscation/CFG gaps.",
                        "No native target execution, remote requests, or original source edits."],
    }
    (OUT / "platform_static_evidence.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"original_c_files": len(sources), "pointer_candidates": len(slots),
                      "literal_references": sum(len(r["literal_references"]) for r in sources)}))


if __name__ == "__main__":
    main()
