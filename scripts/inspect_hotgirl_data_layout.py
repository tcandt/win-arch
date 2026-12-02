"""Inspect a bounded literal-MPK neighborhood and aggregate existing data windows.

This reads the ELF and prior evidence, never loads it, and does not recover
protected strings or infer object boundaries from inspection windows.
"""

from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
from resolve_elf_pic_bss import ELF, EXPECTED, OUT, save


def union_size(ranges):
    total, end = 0, -1
    for lo, hi in sorted(ranges):
        if hi > end:
            total += hi - max(lo, end)
            end = hi
    return total


def main():
    target = OUT / "elf_copies/libhotgirl-x86.so"
    raw = target.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED:
        raise ValueError("input digest mismatch")
    elf = ELF(raw)
    section = elf.by_name[".data"]
    data = elf.blob(section)
    directory = OUT / "deep_static"
    prior_bytes = (directory / "data_structure.json").read_bytes()
    prior = json.loads(prior_bytes)
    overlay = json.loads((directory / "hotgirl_bss_overlay.json").read_text(encoding="utf-8"))
    if prior["sha256"] != digest or overlay["sha256"] != digest:
        raise ValueError("evidence digest mismatch")
    for key in ("addr", "offset", "size"):
        if prior["data_section"][key] != section[key]:
            raise ValueError("prior section geometry mismatch")
    if hashlib.sha256(data).hexdigest() != prior["data_section"]["sha256"]:
        raise ValueError("prior data digest mismatch")
    bands = Counter()
    window_bands = Counter()
    cursor = 0
    for window in prior["windows"]:
        size = window["bytes"]
        if (int(window["file_offset"], 16) != section["offset"] + cursor
                or int(window["elf_va"], 16) != section["addr"] + cursor
                or hashlib.sha256(data[cursor:cursor + size]).hexdigest() != window["sha256"]):
            raise ValueError("prior window bounds or digest mismatch")
        entropy = window["entropy"]
        band = ("below_7" if entropy < 7 else "7_to_7.5" if entropy < 7.5
                else "7.5_to_7.9" if entropy < 7.9 else "7.9_to_8")
        bands[band] += size
        window_bands[band] += 1
        cursor += size
    if cursor != len(data):
        raise ValueError("windows do not partition data")
    occurrences = []
    position = data.find(b"MPK")
    while position >= 0:
        if position < 64 or position + 64 > len(data):
            raise ValueError("128-byte neighborhood would exceed section")
        context = data[position - 64:position + 64]
        words = struct.unpack_from("<7I", data, position + 4)
        occurrences.append(dict(
            data_relative_offset=hex(position), elf_va=hex(section["addr"] + position),
            file_offset=hex(section["offset"] + position),
            observed_four_bytes_hex=data[position:position + 4].hex(),
            required_magic_hex="4d504b00",
            exact_mpk_nul_magic=data[position:position + 4] == b"MPK\0",
            context_start_file_offset=hex(section["offset"] + position - 64),
            context_end_exclusive_file_offset=hex(section["offset"] + position + 64),
            context_bytes=len(context), match_offset_in_context=64,
            context_hex=context.hex(), context_sha256=hashlib.sha256(context).hexdigest(),
            following_u32_le_probe=[dict(relative_offset=4 + n * 4, value=v, hex=hex(v),
                                         fits_as_section_relative_offset=v < len(data))
                                    for n, v in enumerate(words)],
            header_verdict="rejected_for_requested_MPK_NUL_signature",
            qualification="Three-byte literal only. Header schema/version/stride/count are not established.",
        ))
        position = data.find(b"MPK", position + 1)
    reads = [(int(r["elf_va"], 16), int(r["elf_va"], 16) + r["size"])
             for initializer in overlay["initializers"] for r in initializer["reads"]
             if r["section"] == ".data"]
    result = dict(
        schema="elf-data-structure-followup-v1", sha256=digest,
        script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        prior_data_structure_sha256=hashlib.sha256(prior_bytes).hexdigest(),
        data_section=section, data_end_exclusive=hex(section["addr"] + len(data)),
        section_sha256=hashlib.sha256(data).hexdigest(),
        literal_mpk=occurrences, exact_mpk_nul_section_count=data.count(b"MPK\0"),
        fixed_window_distribution={
            band: dict(windows=window_bands[band], bytes=bands[band],
                       percent=round(100 * bands[band] / len(data), 5))
            for band in sorted(bands)},
        zero_bytes=data.count(0), nonzero_bytes=len(data) - data.count(0),
        admitted_initializer_data_read_union_bytes=union_size(reads),
        verified_decoder_source_union_bytes=None,
        verified_decoder_coverage_status="not_assessed; no decoder recovery performed",
        content_semantics_unclassified_bytes=len(data),
        qualifications=[
            "Fixed entropy windows describe distribution, not object or blob boundaries.",
            "Initializer reads and string-decoder reads are different populations.",
            "No verified decoder spans means coverage is unknown, not zero.",
            "Largest semantic component cannot be established from entropy or magic counts.",
            "MPK NUL rejection does not exclude arbitrary custom formats or encrypted resources.",
        ],
        validation=dict(input_unchanged=hashlib.sha256(target.read_bytes()).hexdigest() == digest,
                        all_prior_window_hashes_match=True, exactly_partitioned_data=True,
                        all_neighborhoods_exactly_128_bytes=all(
                            x["context_bytes"] == 128 for x in occurrences),
                        native_payload_execution=False),
    )
    save(directory / "data_layout_followup.json", result)
    print(json.dumps({key: result[key] for key in (
        "literal_mpk", "exact_mpk_nul_section_count", "fixed_window_distribution",
        "zero_bytes", "nonzero_bytes", "admitted_initializer_data_read_union_bytes",
        "content_semantics_unclassified_bytes", "validation")}, indent=2))


if __name__ == "__main__":
    main()
