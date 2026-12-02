"""Collect static evidence only. No loader, emulator, target execution or network."""
import bisect
import io
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from inventory_layer4_mpk import ROOT, OUT, EV, L3, load, sha

DEST = EV / "final_static"
TAGS = "CONN AUTH OKAY FAIL LOGI ACTI UTIL RESP STTS BEAT CHEK LICE TIKE LANG REQU TREQ TRES AGOL DUMP".split()
KEYS = """id check config TrainPos teamTab sellTab switchTab followTab RegFactionTab
mList qList mapPos mapAroundPos nSitTime nTimeLimit iRestart radius iRadius bSMLK
bSMLT nType nRevive nPoint nSwitch nPos iNumItem iDelayTime bBuyWater
bRandomChangePosBuild list lstMonster lstTrade szEmulator nSliver nSliverCount
bThienMonTran bStop nRadius nStep nPlayer lstSkill lstCode optimize ultraMode
interuptMode interuptTime FPSLimit FPSValue goalTab playerTab attribute
lstLevelReward lstLevelReward10 listBuyItem PluginTab TPStoreTab SellItemTab
listFriend train_getpos tree_getpos tree_getAroundpos tree_setpos
tree_setAroundpos hatgiong_getpos collect_getpos bag_getlist get_list_friend
get_skill get_faction_skill NextSwitchAcc ResetSwitchAcc switchAcc restart
disconect disconect_one quit updatewinpos blacklist_monster.json hctn_monster.json
item_sell.json tp_store.json status name hp mp mapId x y level taskQueue
InsertTaskQueue UpdateTaskQueue HandleMessage SendBroadcastJson SendGameStatus
SendActivityLog""".split()


def save(name, value):
    path = DEST / name
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(value, ensure_ascii=True, indent=2)
    if (path.exists() and path.read_text(encoding="utf-8") != text
            and name not in ("decompile_manifest.json", "frame_arithmetic_constants.json", "asm_manifest.json")):
        raise ValueError(f"Preserve previous evidence: {path}")
    if not path.exists() or name in ("decompile_manifest.json", "frame_arithmetic_constants.json", "asm_manifest.json"):
        path.write_text(text, encoding="utf-8")


def export_bodies():
    inventory = load(EV / "mpk_inventory.json")["entries"]
    selections = {
        0: [0x5148a0, 0x5148d4, 0x516078, 0x5277ca, 0x5279a6, 0x527b24,
            0x5295fa, 0x52a71c, 0x5a9bda, 0x5aaaea, 0x5aacd4, 0x5ac2e0,
            0x5ac2f4, 0x5ac308, 0x5ac5f6, 0x5ac800, 0x5ac836, 0x5acc08, 0x5accd4],
        4: [0x57c10], 5: [0x5fe20],
    }
    output = []
    for index, addresses in selections.items():
        source = ROOT / inventory[index]["path"]
        elf = ELFFile(io.BytesIO(source.read_bytes()))
        md = Cs(CS_ARCH_X86, CS_MODE_32 if elf.elfclass == 32 else CS_MODE_64)
        md.detail = True
        ranges = sorted((e["initial_location"], e["initial_location"] + e["address_range"])
                        for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e, FDE))
        starts = [a for a, b in ranges]
        for head in addresses:
            i = bisect.bisect_right(starts, head) - 1
            if i < 0 or ranges[i][0] != head:
                output.append({"entry": index, "requested": hex(head), "status": "NO_EXACT_FDE"})
                continue
            a, b = ranges[i]
            sec = next(s for s in elf.iter_sections() if s["sh_type"] != "SHT_NOBITS"
                       and s["sh_addr"] <= a < b <= s["sh_addr"] + s["sh_size"])
            blob = sec.data()[a-sec["sh_addr"]:b-sec["sh_addr"]]
            rows = []
            tags = []
            calls = []
            for ins in md.disasm(blob, a):
                row = {"elf_va": hex(ins.address), "bytes": ins.bytes.hex(),
                       "asm": ins.mnemonic + " " + ins.op_str}
                rows.append(row)
                if ins.mnemonic in ("cmp", "mov", "push"):
                    for op in ins.operands:
                        if op.type != X86_OP_IMM:
                            continue
                        val = op.imm & 0xffffffff
                        tag = val.to_bytes(4, "little").decode("ascii", "replace")
                        if tag in TAGS:
                            tags.append(dict(tag=tag, **row))
                if ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM:
                    calls.append(dict(target_elf_va=hex(ins.operands[0].imm & 0xffffffffffffffff), **row))
            evidence = {"entry": index, "source": str(source.relative_to(ROOT)),
                        "sha256": sha(source), "ELF_range": [hex(a), hex(b)],
                        "Ghidra_address_note": "hotgirl runs use ELF VA + 0x10000",
                        "rows": rows, "tag_immediates": tags, "direct_calls": calls,
                        "decoded_bytes": sum(len(bytes.fromhex(r["bytes"])) for r in rows),
                        "expected_bytes": b-a,
                        "qualification": "Exact FDE linear disassembly; not proof of all computed CFG paths."}
            name = f"asm/entry_{index:02d}_{a:08x}.json"
            save(name, evidence)
            asm = "\n".join(f'{r["elf_va"]}: {r["bytes"]:32} {r["asm"]}' for r in rows) + "\n"
            dest = DEST / name.replace(".json", ".asm")
            if not dest.exists():
                dest.write_text(asm, encoding="ascii")
            output.append({"entry": index, "ELF_range": evidence["ELF_range"], "path": name,
                           "complete_linear_decode": evidence["decoded_bytes"] == b-a,
                           "tag_immediates": tags})
    save("asm_manifest.json", output)


def annotations():
    folder = OUT / "layer4_decompiled/listener_handshake"
    index_path = next(folder.glob("*/source/index.json"))
    index = load(index_path)
    catalog = load(OUT / "deep_static/hotgirl_strings_catalog.json")["strings"]
    records = []
    for r in index["functions"]:
        source = index_path.parent / r["file"]
        text = source.read_text(encoding="utf-8")
        va = int(r["address"], 16) - 0x10000
        comments = []
        used = []
        for s in catalog:
            if int(s["caller"], 16) != va:
                continue
            auth_material = va in (0x5aaaea, 0x5aacd4) and s.get("text") not in ("%x%s", "%s%x%s")
            if s.get("redacted") or not s.get("text") or auth_material:
                comments.append(f' * FNV decoder {s["decoder"]}: [REDACTED OR NON-TEXT]')
                continue
            label = json.dumps(s["text"], ensure_ascii=True).replace("*/", "* /")
            comments.append(f' * FNV decoder {s["decoder"]}, call {s["call_site"]}: {label}')
            used.append({"decoder_elf_va": s["decoder"], "callsite": s["call_site"],
                         "text": s["text"], "checksum": s["fnv1a"]})
        header = ("/* Static string annotations, not original source.\n"
                  f" * ELF VA {hex(va)}; Ghidra VA 0x{r['address']}.\n"
                  " * Constant membership does not prove task handler semantics.\n"
                  + "\n".join(comments) + "\n */\n")
        dest = OUT / "layer4_annotated/listener_handshake" / source.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        content = header + text
        # This pass owns only this new annotation directory; originals stay untouched.
        dest.write_text(content, encoding="utf-8")
        records.append({"elf_va": hex(va), "Ghidra_va": "0x"+r["address"],
                        "source": str(source.relative_to(OUT)), "source_sha256": sha(source),
                        "annotated": str(dest.relative_to(OUT)), "annotated_sha256": sha(dest),
                        "strings": used, "warning_lines": [
                            {"line": n, "text": line.strip()} for n, line in enumerate(text.splitlines(), 1)
                            if any(w in line for w in ("WARNING", "unaff_", "extraout_"))]})
    save("decompile_manifest.json", {"index": str(index_path.relative_to(OUT)),
         "index_sha256": sha(index_path), "emitted": index["emitted"], "failed": index["failed"],
         "outer_adapter_timeout": True, "post_export_analysis_completed": False, "functions": records,
         "duplicate_previous_selection": ["0x573f5e (already in decompiled_tasks; new export retained, not counted as unique new function)"]})


def resource_contracts():
    mappings = {x["name_hash_u64"]: x for x in load(OUT / "deep_static/hotgirl_resource_name_map.json")["mappings"]}
    hits = {key: [] for key in KEYS}
    mvmp = load(OUT / "deep_static/hotgirl_mvmp_analysis.json")
    for resource in mvmp["resources"]:
        mapping = mappings.get(resource["name_hash_u64"], {})
        for s in resource["strings"]:
            text = s.get("text")
            if text not in hits:
                continue
            hits[text].append({"kind": "MVMP_STRING_CONSTANT", "resource_names": resource["resource_names"],
                              "record_elf_va": mapping.get("record_elf_va"), "prototype": s["prototype"],
                              "offset": hex(s["offset"]), "string_index": s["string_index"],
                              "decoded_sha256": resource["decoded_sha256"],
                              "status": "UNVERIFIED_OBFUSCATED"})
    chunks = load(OUT / "deep_static/hotgirl_mpk_chunks.json")["chunks"]
    for resource in chunks:
        mapping = mappings.get(resource["name_hash_u64"], {})
        for s in resource["string_constants"]:
            text = s.get("text")
            if text in hits:
                hits[text].append({"kind": "PATCHED_MPK_CONSTANT",
                                  "resource_names": mapping.get("resource_names", []),
                                  "record_elf_va": mapping.get("record_elf_va"),
                                  "prototype_offset": s["prototype_offset"], "offset": s["offset"],
                                  "constant_index": s["constant_index"],
                                  "status": "UNVERIFIED_OBFUSCATED"})
    save("resource_contracts.json", {
        "by_key": hits, "keyword_count": len(hits),
        "observed_keywords": sum(bool(rows) for rows in hits.values()),
        "qualification": "Exact constant matches only. No opcode use, JSON path, element type, unit or emission predicate inferred.",
        "absent_keywords_not_absence_proof": [k for k, rows in hits.items() if not rows]})


def field_constants():
    elf = ELFFile(io.BytesIO((OUT / "elf_copies/libhotgirl-x86.so").read_bytes()))
    overlay = load(OUT / "deep_static/hotgirl_bss_overlay.json")["overlay"]
    reloc = {int(r["slot_va"], 16): r for r in load(EV / "elf/entry_00.json")["relocations"]}
    def read(va, n):
        sec = next(s for s in elf.iter_sections()
                   if s["sh_addr"] <= va < va+n <= s["sh_addr"]+s["sh_size"])
        if sec["sh_type"] == "SHT_NOBITS":
            return bytes(overlay[hex(va+i)] for i in range(n))
        raw = sec.data()[va-sec["sh_addr"]:va-sec["sh_addr"]+n]
        return bytes(overlay.get(hex(va+i), v) for i, v in enumerate(raw))
    rows = []
    for disp in range(-0x15b4, -0x159c, 4):
        slot = 0xea78f0 + disp
        raw = read(slot, 4)
        pointer = int.from_bytes(raw, "little")
        r = reloc.get(slot)
        if r and r["type"] != 8:
            raise ValueError("Not a relative relocation")
        try:
            value = int.from_bytes(read(pointer, 4), "little")
        except (StopIteration, KeyError):
            value = None
        rows.append({"GOT_slot_elf_va": hex(slot), "GOT_displacement": hex(disp),
                     "pointer_at_bias_zero": hex(pointer), "uint32_value": value,
                     "relocation": r, "overlay_sha256": sha(OUT / "deep_static/hotgirl_bss_overlay.json")})
    save("frame_arithmetic_constants.json", {
        "rows": rows, "qualification": "Reads existing initializer overlay and relative relocations only; no instruction execution. Runtime writers/rebasing not established."})


def pc_comparison():
    import pefile
    path = ROOT / "targets/360Auto/Apk/360Auto_2.1.0.5/Apps/65/AutoKHT.exe"
    pe = pefile.PE(str(path), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    rows = []
    for va, count in ((0xb0fb78, 40), (0x65ae20, 160), (0x65afc0, 160)):
        blob = pe.get_data(va-base, count)
        rows.append({"start_VA": hex(va), "RVA": hex(va-base),
                     "qualification": "bounded linear window, not complete CFG",
                     "instructions": [{"VA": hex(i.address), "RVA": hex(i.address-base),
                         "bytes": i.bytes.hex(), "asm": i.mnemonic+" "+i.op_str}
                         for i in md.disasm(blob, va)]})
    save("pc_frame_comparison.json", {"source": str(path.relative_to(ROOT)),
         "sha256": sha(path), "ImageBase": hex(base), "windows": rows})


def main():
    export_bodies()
    annotations()
    resource_contracts()
    field_constants()
    pc_comparison()
    print(json.dumps({"static_outputs": len(list(DEST.rglob("*"))),
                      "protected_writes": 0, "target_execution": False, "network": False}))


if __name__ == "__main__":
    main()
