"""Build reproducible, static evidence and annotated copies for the core report."""

from __future__ import annotations

import hashlib
import json
import re
import struct
from pathlib import Path

from recover_core_strings import (
    DEFAULT_TARGET, PRODUCT_LO, PRODUCT_HI, ROOT, DecoderInterpreter, PEImage, decode_text,
    discover_decoders, source_files,
)

OUT = ROOT / "workspace/360Auto-full-src"
EXPECTED_DLL = "7d9d985229974ac0cf8f882a9f606a8f905613fb3dd9687abc28ab274c67393c"
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def save(name: str, value: object) -> None:
    (OUT / name).write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")


def xor_bytes(left: bytes, right: bytes) -> bytes:
    assert len(left) == len(right)
    return bytes(a ^ b for a, b in zip(left, right))


def scalar_key(index: int, salt: int) -> int:
    """Literal 32-bit C operations from 736d3070/3550/70b0/7570."""
    product = index * 0x6E2C9075
    low_product = product & MASK32
    low = (low_product + (salt & MASK32)) & MASK32
    high = (index * (-0x75C4E2B1) + (product >> 32) + (salt >> 32)
            + int(low < low_product)) & MASK32
    mixed_low = ((high << 15 | low >> 17) ^ (low << 29 | high >> 3) ^ low) & MASK32
    mixed_high = ((low << 15 | high >> 17) ^ (high << 29 | low >> 3) ^ high) & MASK32
    product = mixed_low * 0x1B7D84E3
    high = (mixed_high * 0x1B7D84E3 + mixed_low * (-0xD3C59A7) + (product >> 32)) & MASK32
    low = (product & MASK32) ^ high
    product = low * 0x6E35F2D9
    tail_high = (high * (-0xD27) + (product >> 32) + low * 0x7C91) & 0xFFFF
    return (((tail_high << 1) | ((product >> 31) & 1)) ^ product) & 0xFFFF


def vector_key(image: PEImage, index: int) -> int:
    """64-bit lane expressions from the SIMD loop in 736d4c00."""
    dword = lambda va: struct.unpack("<I", image.read(va, 4))[0]
    qword = lambda va: struct.unpack("<Q", image.read(va, 8))[0]
    value = (index * (dword(0x73EA5FA0) | dword(0x73EA5FB0) << 32)
             + qword(0x73EA6050)) & MASK64
    value = (((value << 47 | value >> 17) & MASK64)
             ^ ((value << 29 | value >> 35) & MASK64) ^ value)
    value = value * (dword(0x73EA5FE0) | dword(0x73EA5FD0) << 32) & MASK64
    value ^= value >> 32
    value = value * (dword(0x73EA5FF0) | dword(0x73EA6000) << 32) & MASK64
    return ((value >> 31) ^ value) & 0xFFFF


def recover_tls(image: PEImage) -> list[dict]:
    """Reviewed UI literals only; this is not an automatic whole-TLS scan."""
    rows = []

    def add(va, data, expected_sum, evidence, method):
        text, encoding = decode_text(data)
        assert data[-2:] == b"\0\0", (hex(va), data.hex())
        assert encoding == "UTF-16LE" and text is not None, hex(va)
        actual_sum = sum(data[:-2:2])
        assert actual_sum == expected_sum, (hex(va), text, actual_sum, expected_sum)
        rows.append({
            "decoder_va": hex(va), "family": "reviewed TLS UI literal",
            "decoded_string": text, "encoding": encoding,
            "decoded_hex": data.hex(), "decoded_sha256": digest(data),
            "low_byte_sum": actual_sum, "expected_low_byte_sum": expected_sum,
            "low_byte_sum_verified": True, "checksum_verified": None,
            "method": method, "byte_evidence": evidence,
        })

    # Cipher/mask constants and immediate tails are transcribed from MCP C.
    for va, cipher, mask, tail, tail_mask, expected in (
        (0x736D6D30, 0x73EA60B0, 0x73EA60C0, 0xFB3A0E5A, 0xFB3A0E34, 0x410),
        (0x736D7350, 0x73EA6130, 0x73EA6140, 0x32C67D29, 0x32C67D47, 0x387),
        (0x736D23B0, 0x73EA5DD0, 0x73EA5DE0, 0xEFE55AC9, 0xEFE55A90, 0x2A5),
        (0x736D3680, 0x73EA5EF0, 0x73EA5F00, 0x180EFE90, 0x180EFED5, 0x2AE),
    ):
        data = xor_bytes(image.read(cipher, 16), image.read(mask, 16))
        data += struct.pack("<I", tail ^ tail_mask)
        add(va, data, expected, {"cipher_va": hex(cipher), "mask_va": hex(mask),
                                "tail": hex(tail), "tail_mask": hex(tail_mask)}, "XOR block and immediate tail")
    add(0x736D3960, xor_bytes(image.read(0x73EA5F30, 16), image.read(0x73EA5F40, 16)),
        0x219, {"cipher_va": "0x73ea5f30", "mask_va": "0x73ea5f40"}, "XOR 16 bytes")
    data = xor_bytes(image.read(0x73EA5F10, 8), image.read(0x73EA5F20, 8))
    data += struct.pack("<HHH", 0x2AF7 ^ 0x2AB2, 0xCE0F ^ 0xCE41, 0xB4CA ^ 0xB4CA)
    add(0x736D37F0, data, 0x1C9, {"cipher_va": "0x73ea5f10", "mask_va": "0x73ea5f20",
                                "tail_cipher": [0x2AF7, 0xCE0F, 0xB4CA],
                                "tail_mask": [0x2AB2, 0xCE41, 0xB4CA]}, "XOR 8 bytes and immediate tail")
    data = image.read(0x73EA5E70, 16) + struct.pack("<IH", 0x456813AE, 0xE991)
    mask = image.read(0x73EA5E80, 4) + image.read(0x73EA5E90, 16) + struct.pack("<H", 0xE991)
    add(0x736D31B0, xor_bytes(data, mask), 0x2F9,
        {"cipher_va": "0x73ea5e70", "mask_ranges": [["0x73ea5e80", 4], ["0x73ea5e90", 16]],
         "tail_cipher": [0x456813AE, 0xE991]}, "XOR overlapping layout from 736d3250")
    add(0x736D71E0, xor_bytes(image.read(0x73EA59C0, 32), image.read(0x73EA6110, 32)),
        0x673, {"cipher_va": "0x73ea59c0", "mask_va": "0x73ea6110"}, "XOR 32 bytes via 736dd620 / 736d7290")
    # 736d7760 uses eight-byte masks spaced sixteen bytes apart.
    mask = b"".join(image.read(0x73EA6150 + i * 16, 8) for i in range(5)) + struct.pack("<H", 0x996C)
    expected = struct.unpack("<I", image.read(0x73EA5A30, 4))[0]
    add(0x736D76B0, xor_bytes(image.read(0x73EA5A04, 42), mask), expected,
        {"cipher_va": "0x73ea5a04", "mask_blocks": [hex(0x73EA6150 + i * 16) for i in range(5)],
         "tail_mask": "0x996c"}, "XOR 42 bytes via 736ddb60 / 736d7760")
    for va, cipher, count, salt, expected in (
        (0x736D2FC0, 0x73EA5638, 15, 0x293205FCCF611D0B, 0x434),
        (0x736D34B0, 0x73EA5ED0, 13, 0x691D78D6F5E27500, 0x38E),
        (0x736D7010, 0x73EA60F0, 12, 0x6407BE0293E0B619, 0x515),
        (0x736D74C0, 0x73EA59E4, 14, 0xF9EB4E9E077CC4A9, None),
    ):
        data = image.read(cipher, count * 2)
        # Inline initializers can end in immediate ciphertext words.
        if va == 0x736D34B0:
            data = data[:24] + struct.pack("<H", 0xD6BF)
        keys = b"".join(struct.pack("<H", scalar_key(i, salt)) for i in range(1, count + 1))
        if expected is None:
            expected = struct.unpack("<I", image.read(cipher + count * 2, 4))[0]
        add(va, xor_bytes(data, keys), expected,
            {"cipher_va": hex(cipher), "code_units_including_null": count, "salt": hex(salt)},
            "position-dependent integer mixer; scalar C equations")
    data = image.read(0x73EA571C, 82)
    keys = b"".join(struct.pack("<H", vector_key(image, i)) for i in range(1, 41)) + struct.pack("<H", 0x32B1)
    expected = struct.unpack("<I", image.read(0x73EA571C + 84, 4))[0]
    add(0x736D4B20, xor_bytes(data, keys), expected,
        {"cipher_va": "0x73ea571c", "mask_constant_range": ["0x73ea5f90", "0x73ea605f"],
         "tail_mask": "0x32b1"}, "position-dependent integer mixer; SIMD lane equations")
    return rows


def crosschecks(image: PEImage) -> list[dict]:
    templates = discover_decoders(image)
    output = []
    for suffix in ("flpmhl8j", "ixtc1hrv", "bqcgy0al", "_2cdzpn_", "tll2scfg"):
        folder = ROOT / "dist/workspace/emulation" / ("slice-" + suffix)
        request_bytes = (folder / "request.json").read_bytes()
        result_bytes = (folder / "result.json").read_bytes()
        request, result = json.loads(request_bytes), json.loads(result_bytes)
        assert result["sha256"] == EXPECTED_DLL and result["completed"]
        assert request["windows_environment"] is False
        args = bytes.fromhex(request["memory"][0]["hex"])
        _, destination, blob = struct.unpack("<III", args)
        decoder = image.base + int(request["start_rva"], 16)
        raw, checksum, latch = DecoderInterpreter(image, templates[decoder], blob).run()
        actual = bytes.fromhex(result["read_back"][0]["hex"])
        assert actual == raw and latch == 1
        assert bytes.fromhex(result["read_back"][1]["hex"]) == struct.pack("<I", 1)
        assert int(result["registers"]["eax"], 16) == destination
        output.append({
            "decoder_va": hex(decoder), "blob_va": hex(blob),
            "python_equals_mcp_bytes": True, "checksum": hex(checksum),
            "mcp_steps": result["steps"], "stop_reason": result["stop_reason"],
            "request_path": str((folder / "request.json").relative_to(ROOT)),
            "request_sha256": digest(request_bytes), "result_path": str((folder / "result.json").relative_to(ROOT)),
            "result_sha256": digest(result_bytes), "decoded_sha256": digest(raw),
            "decoded_string": decode_text(raw)[0], "windows_environment": False,
        })
    return output


def main() -> None:
    image = PEImage(DEFAULT_TARGET)
    assert digest(image.bytes) == EXPECTED_DLL
    catalog = json.loads((OUT / "recovered_core_strings.json").read_text(encoding="utf-8"))
    for relative, expected in catalog["source_hashes"].items():
        assert digest((ROOT / relative).read_bytes()) == expected, relative
    tls = recover_tls(image)
    save("recovered_tls_ui_strings.json", {
        "target_sha256": EXPECTED_DLL, "records": tls,
        "coverage": "14 reviewed helpers directly used by 736ca260; not whole-module TLS coverage",
        "verification": "UTF-16 termination and low-byte sum from initializer; separate from FNV and MCP five-sample checks",
    })
    checks = crosschecks(image)
    save("core_string_emulation_checks.json", {"target_sha256": EXPECTED_DLL, "checks": checks})
    strings = {r["decoder_va"]: r for r in catalog["records"] if r.get("checksum_verified")}
    strings.update({r["decoder_va"]: r for r in tls})
    excluded = []
    previous_manifest = OUT / "core_strings_source_manifest.json"
    if previous_manifest.exists():
        previous = json.loads(previous_manifest.read_text(encoding="utf-8"))
        excluded.extend(previous.get("excluded_originals", []))
        for row in previous["originals"]:
            assert digest((OUT / row["source"]).read_bytes()) == row["sha256"], row["source"]
            match = re.match(r"^([0-9a-fA-F]{8})", Path(row["source"]).name)
            if match and not PRODUCT_LO <= int(match.group(1), 16) < PRODUCT_HI:
                assert digest((OUT / row["source"]).read_bytes()) == row["sha256"]
                generated = (OUT / row["annotated"]).resolve()
                assert generated.is_relative_to((OUT / "core_strings_annotated").resolve())
                if generated.exists():
                    assert digest(generated.read_bytes()) == row["annotated_sha256"]
                    generated.unlink()
                excluded.append({"source": row["source"], "sha256": row["sha256"],
                                 "reason": "entry outside product code; original preserved"})
    manifest, references = [], []
    for source in source_files(ROOT):
        content = source.read_text(encoding="utf-8")
        relative = source.relative_to(OUT)
        destination = OUT / "core_strings_annotated" / relative
        lines = content.splitlines(keepends=True)
        annotated = []
        for number, line in enumerate(lines, 1):
            for match in re.finditer(r"FUN_([0-9a-f]{8})\s*\(", line):
                row = strings.get("0x" + match.group(1))
                if not row or row.get("decoded_string") is None:
                    continue
                value = json.dumps(row["decoded_string"], ensure_ascii=True).replace("*/", "* /")
                annotated.append(f"/* Recovered literal {row['decoder_va']}, original line {number}: {value} */\n")
                references.append({"source": str(relative), "line": number, "decoder_va": row["decoder_va"],
                                   "decoded_string": row["decoded_string"]})
            annotated.append(line)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("".join(annotated), encoding="utf-8")
        manifest.append({"source": str(relative), "sha256": digest(source.read_bytes()),
                         "annotated": str(destination.relative_to(OUT)),
                         "annotated_sha256": digest(destination.read_bytes())})
    unresolved = []
    for source in source_files(ROOT):
        content = source.read_text(encoding="utf-8")
        for match in re.finditer(r"FUN_([0-9a-f]{8})\s*\(\s*(0x[0-9a-f]+)\s*,\s*(0x[0-9a-f]+)", content):
            decoder = "0x" + match.group(1)
            if (image.section_name(int(match.group(2), 16)) == ".data"
                    and image.section_name(int(match.group(3), 16)) == ".data"
                    and decoder not in strings):
                unresolved.append({"source": str(source.relative_to(OUT)),
                                   "line": content.count("\n", 0, match.start()) + 1,
                                   "callee_va": decoder, "first_argument": match.group(2),
                                   "second_argument": match.group(3)})
    save("core_strings_source_manifest.json", {"target_sha256": EXPECTED_DLL, "originals": manifest,
                                              "literal_references": references,
                                              "excluded_originals": excluded,
                                              "unresolved_two_data_argument_c_calls": unresolved})
    save("core_strings_validation.json", {
        "target_sha256": EXPECTED_DLL, "target_hash_matches": True,
        "catalog_checksum_verified": sum(r["checksum_verified"] for r in catalog["records"]),
        "catalog_records": len(catalog["records"]), "tls_sum_checks": len(tls),
        "mcp_byte_checks": len(checks), "original_c_hashes_checked": len(manifest),
        "annotated_files": len(manifest), "literal_references": len(references),
        "excluded_library_originals_preserved": len(excluded),
        "unresolved_explicit_c_data_pairs": len(unresolved),
        "scope_note": "No native DLL load/execution; code entries constrained to product range",
    })
    print(json.dumps({"tls_helpers": len(tls), "mcp_checks": len(checks),
                      "annotated_files": len(manifest), "literal_references": len(references)}))


if __name__ == "__main__":
    main()
