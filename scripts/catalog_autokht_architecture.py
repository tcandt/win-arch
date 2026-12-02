"""Offline catalog of all verified text records, preserving decoder/callsite evidence."""
import hashlib
import json
from pathlib import Path
import re
from annotate_layer3 import SENSITIVE_DECODERS, display_text

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/AutoKHT-analysis"
PATTERNS = {
    "emulator": r"ldplayer|ldconsole|dnconsole|nox|memu|memuc|bluestacks|mumu|virtualbox|vbox|emulator|giả lập|gia lap|window_align|spacing_time|delay_open_game|HKEY_|SOFTWARE\\",
    "adb": r"(?:^|[\\ /\"])(?:adb|HD-Adb|nox_adb)(?:\.exe)?\b|^host:|^shell:|^sync:|^SEND$|^RECV$|forward:|tcp:|localabstract:|/data/local/tmp/|\bchmod\b|(?:/su |^su )|pm install|am start|screencap|\binput (?:tap|swipe)\b|uiautomator|ro\.build|persist\.sys",
    "deployment": r"Mobot\.mpk|patchelf|ghostengine|libhotgirl|login\.apk|proxy_sh|redsocks|unzip|zipalign|apktool|LD_PRELOAD|inject|dlopen|/proxy/|\.so\b|proxy|socks5|iptables",
    "ipc": r"MobotRemote|socket|localabstract:|forward:|\brpc\b|\bipc\b|pipe|127\.0\.0\.1|localhost|gameInfo|playerInfo|playerState|loginTab|PluginTab|playerTab|\"(?:cmd|command|method|event|params|result)\"|heartbeat|notify|connect|disconnect|disconect|^(?:quit|updatewinpos|switchAcc|NextSwitchAcc|ResetSwitchAcc|restart|train_getpos|bag_getlist|get_list_friend|tree_getpos|tree_getAroundpos|tree_setAroundpos|tree_setpos|collect_getpos|get_skill|hatgiong_getpos|get_faction_skill)$",
    "tasks": r"loginTab|PluginTab|playerTab|gameInfo|blacklist_monster|hctn_monster|item_sell|tp_store|quest|monster|skill|npc|\bplayer|combat|fight|pickup|login|team|map(?:Id|Name|Pos|Around|Tree)|nhiệm vụ|phó bản|quái|vật phẩm|bán đồ|mua đồ|tổ đội|kỹ năng|bản đồ|tọa độ|nhặt|đánh|đăng nhập|tu luyện|săn|vận tiêu|bang hội|Kiếm Hiệp|sư môn|thủ khố|gửi|rút|Train|SuMon|ThuongHoi|VanTieu|HoangKim|TauTieu|BachHo|TruongBach|HCTN|SellItem|任务|技能|地图|怪物|组队|登录|switchAcc|^(?:quit|updatewinpos|restart|disconect|disconect_one|bag_getlist|get_list_friend|tree_getpos|tree_getAroundpos|tree_setAroundpos|tree_setpos|collect_getpos|hatgiong_getpos|lstFriend|lstSkill|posX|posY|iTypeCharacter|bCreatCharacter|serverName|currentIdx)$",
}
CONTEXT = {
    "emulator": {0x4021b0,0x4bc230,0x4a75d0,0x9e34e6,0xa222d4,0xa22ebc,
                 0xb40d2c,0xabad10,0xbc07c0,0x671700,0x672280,0x6833e0,0xb42122,
                 0x8c2e80,0x8cc6b0,0x8cd4d0},
    "adb": {0x5b3fc0,0x5b5e20,0x5b46b0,0x5b61f0,0xb9c154,0xbb8a7a,0xc7658e},
    "deployment": {0xbe75d0,0x6856d0,0xbe9fa0,0x4aabb0},
    "ipc": {0x4ef050,0x4ef590,0x4ef8a0,0x4ef9f0,0x4f0480,0x4f0ca0,0x4f0f40,
            0x4f1420,0x4f1850,0x4f19e0,0x4f2ac0,0x65a860},
    "tasks": {0x42b2e0,0x41dc80,0x4aadb0,0x4aade0,0x4aae10,0xcc1fd0,0x4ef590,
              0x4ef9f0,0x4f0480,0x4f1420,0x4f1850,0x4f19e0,0x4f2ac0,0x5f9450,
              0x5f9cd0,0x5fa900,0x456300,0x499c90,0x4d4d20,0x4e31a0,0x4e3630},
}


def main():
    source = OUT / "recovered_strings_with_bss.json"
    raw = source.read_bytes()
    cat = json.loads(raw)
    groups = {key: [] for key in PATTERNS}
    contexts = {}
    evidence = OUT / "layer3_source_evidence.json"
    if evidence.exists():
        for source_row in json.loads(evidence.read_text())["sources"]:
            va = int(Path(source_row["source"]).name.split("_")[0], 16)
            for ref in source_row["strings"]:
                for group, functions in CONTEXT.items():
                    if va in functions:
                        contexts.setdefault(int(ref["decoder_va"],16), {}).setdefault(group, []).append(
                            f"reviewed_C_context:{va:#x}:{ref['original_line']}")
    records = []
    unmatched = []
    for row in cat["records"]:
        text = row.get("decoded_string")
        if not row.get("checksum_verified") or not isinstance(text, str):
            continue
        reasons = {}
        for group, pattern in PATTERNS.items():
            hits = sorted(set(m.group() for m in re.finditer(pattern, text, re.I)))
            if hits:
                reasons[group] = hits
        if 0xc2d000 <= int(row["decoder_va"], 16) < 0xc48000:
            reasons.setdefault("deployment", []).append("requested_decoder_range")
        for group, why in contexts.get(int(row["decoder_va"],16), {}).items():
            reasons.setdefault(group, []).extend(why)
        item = {**row, "decoded_string":display_text(int(row["decoder_va"],16), text),
                "redacted":int(row["decoder_va"],16) in SENSITIVE_DECODERS,
                "groups": sorted(reasons), "classification_evidence": reasons,
                "classification_authority": "literal/range or reviewed function context; not runtime proof"}
        records.append(item)
        for group in reasons:
            groups[group].append(item)
        if not reasons:
            unmatched.append(item)
    assert len(records) == 2843
    names_raw = (OUT / "mpk_entry_names.json").read_bytes()
    result = {
        "target_sha256": cat["sha256"], "catalog_sha256": hashlib.sha256(raw).hexdigest(),
        "mpk_names_sha256": hashlib.sha256(names_raw).hexdigest(),
        "statistics": {"all_text_records": len(records),
                       "group_counts_nonexclusive": {g: len(v) for g, v in groups.items()},
                       "assigned_unique": len(records)-len(unmatched),
                       "unassigned": len(unmatched)},
        "rules": PATTERNS, "reviewed_context_functions":{g:[hex(v) for v in sorted(a)] for g,a in CONTEXT.items()},
        "groups": groups, "unassigned_records": unmatched,
        "all_records": records,
        "limits": ["Groups overlap. Unmatched text stays unassigned instead of forcing a business label.",
                   "Decoder coordinates and literal matching do not establish product ownership or runtime use."]}
    (OUT / "layer3_string_catalog.json").write_text(json.dumps(result, ensure_ascii=True, indent=2), encoding="utf-8")
    for group, values in groups.items():
        print("\nGROUP", group, len(values))
        for row in values:
            # Bounded relevant literals, not configuration file values.
            if len(row["decoded_string"]) <= 350:
                print(json.dumps({"decoder": row["decoder_va"], "text": row["decoded_string"],
                                  "sites": [c["call_site_va"] for c in row["callers_in_text"]]},
                                 ensure_ascii=True))
    print(json.dumps(result["statistics"]))


if __name__ == "__main__":
    main()
