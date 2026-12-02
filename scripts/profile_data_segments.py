"""Multiscale statistical segmentation of ELF .data; no content decoding."""
import argparse
from collections import Counter
import hashlib
import json
import math
import random
import struct
import sys

sys.dont_write_bytecode = True
from elf_structural_common import *


def segment(data, neighborhoods):
    # 256-byte plug-in entropy has a ~7.17 maximum-noise expectation, so
    # the coarse 7.9 threshold cannot be reused at this sample size.
    lows, samples, transitions = [], [], []
    for lo, hi in neighborhoods:
        rows = []
        for center in range(lo + 128, hi - 127, 64):
            h = entropy(data[center - 128:center + 128])
            rows.append((center, h, h < 6.6))
        samples.extend(dict(offset=c, entropy=h, low_mid=low) for c, h, low in rows)
        states = [False] + [row[2] for row in rows] + [False]
        boundaries = []
        for n in range(1, len(states)):
            if states[n] == states[n - 1]:
                continue
            cut = (lo if n == 1 else hi
                   if n > len(rows) else (rows[n - 2][0] + rows[n - 1][0]) // 2)
            before = entropy(data[max(lo, cut - 256):cut])
            after = entropy(data[cut:min(hi, cut + 256)])
            refined = cut
            if abs(after - before) > 0.6 and lo + 64 <= cut <= hi - 64:
                candidates = []
                for p in range(max(lo + 64, cut - 256), min(hi - 64, cut + 256) + 1, 16):
                    lh, rh = entropy(data[p - 64:p]), entropy(data[p:p + 64])
                    score = (rh - lh) if states[n - 1] else (lh - rh)
                    candidates.append((score, -abs(p - cut), p))
                if candidates:
                    refined = max(candidates)[2]
            boundaries.append((refined, states[n]))
            transitions.append(dict(coarse_cut=cut, refined_cut=refined,
                                    contrast_256=abs(after - before),
                                    refinement="64-byte windows / 16-byte step"
                                    if abs(after - before) > 0.6 else "256 / 64"))
        active = None
        for cut, low in boundaries:
            if low:
                active = cut
            elif active is not None and cut > active:
                lows.append([active, cut])
                active = None
    lows = merge_ranges(lows)
    result, position = [], 0
    for lo, hi in lows:
        if lo > position:
            result.append((position, lo, "high_entropy_run"))
        result.append((lo, hi, "low_mid_entropy_run"))
        position = hi
    if position < len(data):
        result.append((position, len(data), "high_entropy_run"))
    assert sum(hi - lo for lo, hi, _ in result) == len(data)
    assert all(a[1] == b[0] for a, b in zip(result, result[1:]))
    return result, samples, transitions


def features(data, start, elf, section, relocations):
    size = len(data)
    va = section["addr"] + start
    relevant = [p for p in relocations if va <= p < va + size]
    strides = Counter(b - a for a, b in zip(relevant, relevant[1:]))
    allowed = {n: strides[n] for n in (4, 8, 12, 16, 24, 32)}
    dominant = max(allowed, key=allowed.get) if any(allowed.values()) else None
    ranges = merge_ranges([(s["addr"], s["addr"] + s["size"]) for s in elf.sections
                           if s["flags"] & 2 and s["size"]])
    def valid(value):
        return any(lo <= value < hi for lo, hi in ranges)
    offset = (-va) % 4
    words = [struct.unpack_from("<I", data, p)[0] for p in range(offset, size - 3, 4)]
    run, maximum = 0, 0
    for byte in data:
        run = run + 1 if byte == 0 else 0
        maximum = max(maximum, run)
    correlation = {}
    for lag in (4, 8, 12, 16, 32):
        n = size - lag
        if n <= 0:
            correlation[str(lag)] = None
            continue
        a, b = data[:-lag], data[lag:]
        sa, sb = sum(a), sum(b)
        va2 = sum(x * x for x in a) - sa * sa / n
        vb2 = sum(x * x for x in b) - sb * sb / n
        covariance = sum(x * y for x, y in zip(a, b)) - sa * sb / n
        correlation[str(lag)] = dict(equal_byte_fraction=sum(x == y for x, y in zip(a, b)) / n,
                                      pearson=covariance / math.sqrt(va2 * vb2)
                                      if va2 > 0 and vb2 > 0 else None)
    probability = sum(hi - lo for lo, hi in ranges) / 2**32
    return dict(entropy=entropy(data), zero_ratio=data.count(0) / size,
                ff_ratio=data.count(255) / size,
                printable_ascii_ratio=sum(32 <= b <= 126 for b in data) / size,
                max_zero_run_len=maximum, rel_dyn_count=len(relevant),
                reloc_stride_histogram={str(k): v for k, v in sorted(strides.items())},
                dominant_reloc_stride=dominant, dominant_stride_count=allowed.get(dominant, 0),
                aligned_u32_count=len(words), aligned_u32_valid_elf_va_count=sum(map(valid, words)),
                random_u32_expected_count=len(words) * probability,
                random_u32_probability=probability,
                autocorrelation=correlation)


def self_test():
    rng = random.Random(0xE1F32)
    data = bytes(2048) + bytes(rng.randrange(256) for _ in range(6144))
    ranges, _, _ = segment(data, [[0, len(data)]])
    cuts = [hi for lo, hi, kind in ranges if kind == "low_mid_entropy_run"]
    assert cuts and min(abs(cut - 2048) for cut in cuts) <= 64, cuts
    assert ranges[0][0] == 0 and ranges[0][2] == "low_mid_entropy_run"
    assert sum(hi - lo for lo, hi, _ in ranges) == len(data)
    return dict(passed=True, noise_boundary=2048, detected_low_run_ends=cuts,
                tolerance_bytes=64, seed="0xe1f32")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    elf, snapshots = start()
    section = elf.by_name[".data"]
    data = elf.blob(section)
    prior = load("data_structure.json")
    followup = load("data_layout_followup.json")
    windows, counts = [], [0, 0, 0, 0]
    for n, offset in enumerate(range(0, len(data), 4096)):
        chunk = data[offset:offset + 4096]
        h = entropy(chunk)
        band = 0 if h < 7 else 1 if h < 7.5 else 2 if h < 7.9 else 3
        counts[band] += 1
        old = prior["windows"][n]
        assert old["sha256"] == hashlib.sha256(chunk).hexdigest()
        assert abs(old["entropy"] - h) < 1e-10
        windows.append(dict(index=n, data_offset=offset, length=len(chunk),
                            entropy=h, band=band))
    assert counts == [5, 10, 3, 831], counts
    assert len(windows) == 849 and len(data) == 3477409
    assert followup["section_sha256"] == hashlib.sha256(data).hexdigest()
    low = merge_ranges([[w["data_offset"], w["data_offset"] + w["length"]]
                        for w in windows if w["band"] < 3])
    neighborhoods = merge_ranges([[max(0, lo - 4096), min(len(data), hi + 4096)]
                                  for lo, hi in low])
    partitions, samples, transitions = segment(data, neighborhoods)
    relocs = sorted(p for p, r in elf.relocations.items() if r["table"] == ".rel.dyn")
    segments = []
    for n, (lo, hi, kind) in enumerate(partitions):
        row = dict(segment_id=f"seg_{n:03d}", kind=kind, data_offset=lo,
                   start_va=hex(section["addr"] + lo), end_va=hex(section["addr"] + hi),
                   length=hi - lo, entropy=entropy(data[lo:hi]))
        if kind == "low_mid_entropy_run":
            row.update(features(data[lo:hi], lo, elf, section, relocs))
        segments.append(row)
    result = dict(sha256=EXPECTED, self_tests=tests, coarse_band_counts=counts,
                  data_size=len(data), coarse_windows=windows,
                  expanded_neighborhoods=neighborhoods,
                  method=dict(fine_window=256, fine_step=64, low_mid_threshold=6.6,
                              refinement_contrast=0.6, micro_window=64, micro_step=16,
                              explanation="Finite-sample plug-in entropy; labels are statistical, not semantic object boundaries."),
                  segments=segments, fine_samples=samples, transition_probes=transitions,
                  validation=dict(exact_partition=True, covered_bytes=sum(s["length"] for s in segments),
                                  coarse_distribution_matched=True, prior_hashes_preserved=True))
    publish("data_segment_profile.json", result, __file__,
            [DEEP / "data_structure.json", DEEP / "data_layout_followup.json"], snapshots)
    print(json.dumps(dict(coarse=counts, segment_count=len(segments),
                          low_mid_segments=sum(s["kind"] == "low_mid_entropy_run" for s in segments),
                          covered_bytes=len(data))))


if __name__ == "__main__":
    main()
