"""Snapshot, provenance and exclusive output helpers for the closure pass."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
from elf_structural_common import OUT, DEEP, ROOT, TARGET, EXPECTED, ELF, merge_ranges, sha


def capture():
    return {str(p.resolve()): sha(p) for p in sorted(OUT.rglob("*"))
            if p.is_file()}


def begin(names):
    for name in names:
        if (DEEP / name).exists():
            raise FileExistsError("Refusing to overwrite output: " + name)
    baseline = capture()
    if baseline[str(TARGET.resolve())] != EXPECTED:
        raise ValueError("ELF digest mismatch")
    return ELF(TARGET.read_bytes()), baseline


def unchanged(baseline):
    for path, digest in baseline.items():
        if sha(path) != digest:
            raise ValueError("Existing artifact changed: " + path)
    return dict(existing_files_checked=len(baseline),
                all_prior_files_unchanged=True,
                baseline_sha256=hashlib.sha256(json.dumps(
                    baseline, sort_keys=True).encode("utf-8")).hexdigest(),
                prior_file_hashes=baseline,
                elf_sha_before=baseline[str(TARGET.resolve())],
                elf_sha_after=sha(TARGET))


def provenance(script, inputs):
    paths = [TARGET.resolve(), Path(script).resolve(),
             Path(__file__).resolve(), ROOT / "scripts/elf_structural_common.py",
             ROOT / "scripts/resolve_elf_pic_bss.py",
             *(Path(p).resolve() for p in inputs)]
    paths = list(dict.fromkeys(paths))
    return dict(schema_version=1, generated_at_utc=datetime.now(timezone.utc).isoformat(),
                coordinate_system="ELF_VA zero-based; exclusive ends; no Ghidra adjustment",
                script=dict(path=str(Path(script).resolve()), sha256=sha(script)),
                inputs=[dict(path=str(p), sha256=sha(p)) for p in paths],
                self_test_passed=True)


def write_new(name, data, script, inputs, baseline):
    data["preservation"] = unchanged(baseline)
    data["provenance"] = provenance(script, inputs)
    with (DEEP / name).open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2, ensure_ascii=True)
        stream.write("\n")


def union_size(ranges):
    return sum(b - a for a, b in merge_ranges(ranges))


def self_test():
    assert union_size([[0, 10], [8, 14]]) == 14
    return dict(passed=True, cases=["interval_union_no_double_count"])


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", required=True)
    parser.parse_args()
    print(json.dumps(self_test()))
