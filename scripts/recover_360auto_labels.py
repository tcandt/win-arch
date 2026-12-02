"""Interpret only loader path/API-name literals from static decompiler evidence."""

import json
from pathlib import Path

import pefile

from inspect_360auto import REPORT, analysis_input


def rotate(value, bits):
    return ((value << bits) | (value >> (8 - bits))) & 255


def recover(pe, address, key_length, length, transform, checksum):
    table = pe.get_data(address - pe.OPTIONAL_HEADER.ImageBase, key_length + length)
    decoded = bytearray()
    previous, digest = 0, 0x811C9DC5
    for index in range(length):
        key_index = index % key_length
        key = table[key_index]
        value = transform(table[key_length + index]) & 255
        if key_index * key & 1:
            mixed = -(((value - previous) & 255) ^ key) & 255
        else:
            mixed = ~(((value + previous) & 255) ^ key) & 255
        previous = mixed ^ key
        decoded.append(previous)
        digest = ((digest ^ previous) * 0x1000193) & 0xFFFFFFFF
    if digest != checksum:
        raise ValueError(f"Static label checksum does not match for {address:x}")
    return decoded


def main():
    definitions = [
        ("core_filename", 0x42A514, 31, 24, lambda x: x + 6,
         0xB67636CD, "utf-16le", "FUN_004032f0"),
        ("path_format", 0x42A55C, 18, 12, lambda x: rotate(x ^ 0xA4, 2) ^ 0x31,
         0xC88BACB9, "utf-16le", "FUN_00403400"),
        ("entry_symbol", 0x42A595, 16, 19, lambda x: x ^ 0x64,
         0x9AC135EC, "ascii", "FUN_00403500"),
        ("entry_error", 0x42A5CD, 23, 40, lambda x: rotate(x, 3) ^ 0x75,
         0xD339143C, "utf-16le", "FUN_004035d0"),
        ("load_error", 0x42A627, 26, 54, lambda x: rotate(x, 3),
         0xCE0EFA49, "utf-16le", "FUN_004036e0"),
        ("restart_format", 0x42A4CE, 31, 10, lambda x: ~rotate(x, 3),
         0x7CE919D3, "utf-16le", "FUN_004031e0"),
    ]
    rows = []
    with pefile.PE(str(analysis_input("360Auto.exe")), fast_load=True) as pe:
        for label, address, key_length, length, transform, checksum, encoding, function in definitions:
            data = recover(pe, address, key_length, length, transform, checksum)
            rows.append({"label": label, "value": data.decode(encoding).rstrip("\0"),
                         "function": function, "table_address": hex(address),
                         "static_checksum_matches": True})
    (REPORT / "loader-labels.json").write_text(
        json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    for row in rows:
        print(json.dumps(row, ensure_ascii=True))


if __name__ == "__main__":
    main()
