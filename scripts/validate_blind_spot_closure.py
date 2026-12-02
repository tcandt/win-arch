"""Validate closure evidence and retain point-in-time preservation exceptions."""
import argparse
from collections import Counter
import json
import sys

sys.dont_write_bytecode = True
from blind_spot_closure_common import *
from elf_structural_common import load

NAMES = ("fallback_xrefs_seeded.json", "data_writes_bias_algebra.json",
         "data_writes_unicorn_checks.json", "monolith_boundary_context.json")
REPORT = OUT/"LAYER4_BLIND_SPOT_CLOSURE.md"


def changes_between(before, after):
    return [dict(path=p, before=h, after=after.get(p))
            for p,h in before.items() if after.get(p) != h]


def self_test():
    assert changes_between({"a": "1", "b": "2"}, {"a": "1", "b": "3"}) == [
        dict(path="b", before="2", after="3")]
    assert changes_between({"a": "1"}, {}) == [dict(path="a", before="1", after=None)]
    assert union_size([[0, 12], [8, 20]]) == 20
    return dict(passed=True, cases=["changed_hash", "missing_file", "overlapping_ranges"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    destination = DEEP/"blind_spot_closure_validation.json"
    if destination.exists() and not args.check_only:
        raise FileExistsError("Refusing to overwrite "+str(destination))
    evidence = {n: load(n) for n in NAMES}
    inputs = [DEEP/n for n in NAMES]+[
        REPORT, DEEP/"init_array_tail_classification.json",
        DEEP/"text_to_data_xrefs.json", DEEP/"bss_bias_algebra.json"]
    hashes = {str(p.resolve()): sha(p) for p in inputs}
    for r in evidence.values():
        p = r["provenance"]
        assert p["schema_version"] == 1 and p["self_test_passed"]
        assert sha(p["script"]["path"]) == p["script"]["sha256"]
        assert all(sha(i["path"]) == i["sha256"] for i in p["inputs"])
    f, a, u, b = (evidence[n] for n in NAMES)
    c = f["coverage"]
    assert union_size([[int(r["start_va"], 16), int(r["end_va"], 16)]
                       for r in f["decoded_islands"]]) == c["new_decoded_union_bytes"]
    assert c["new_decoded_union_bytes"]+sum(r["bytes"] for r in f["skipped_ranges"]) == 4476169
    assert c["union_old_and_new_bytes"]-c["old_decoded_bytes"] == c["recovered_beyond_old_bytes"]
    assert f["combined_xref_count"] == len(load("text_to_data_xrefs.json")["xrefs"])+len(f["new_xrefs"])
    assert f["slot_recovery"]["214"]["recovered"] == 28
    assert f["slot_recovery"]["223"]["recovered"] == 25
    old = {(r["slot_index"], w["insn_va"], w["target_va"], w["width"]): w
           for r in load("init_array_tail_classification.json")["records"]
           for w in r.get("data_writes", [])}
    assert len(a["writes"]) == len(old) == 216
    for r in a["writes"]:
        prior = old[(r["slot_index"], r["insn_va"], r["target_va"], r["width"])]
        assert all(int(r["old_bias_values"][bias], 16) == int(prior["values_by_bias"][bias], 16)
                   for bias in ("0x0", "0x10000000"))
        assert r["all_u32"]["status"] == r["page_aligned"]["status"] == "unsat"
    assert u["all_passed"] and len(u["samples"]) == 4
    assert all(s["write_sequence_matches"] and s["destination_bytes_match"]
               and s["symbolic_all_writes_match"] and s["stopped_before_top_level_ret"]
               and not s["violations"] for s in u["samples"])
    assert len(b["functions"]) == 2 and len(b["site_owners"]) == 3
    assert all(not r["boundary_refs"] and not r["refs_beyond_ebe1fc"]
               and not r["indexed_memory_operands"] for r in b["functions"])
    baseline = a["preservation"]["prior_file_hashes"]
    after, errors = {}, []
    for path in baseline:
        try:
            after[path] = sha(path)
        except OSError as exc:
            after[path] = None
            errors.append(dict(path=path, error=str(exc)))
    drift = changes_between(baseline, after)
    assert sha(TARGET) == EXPECTED
    assert all(sha(p) == h for p,h in hashes.items())
    result = dict(
        technical_gates_passed=True, global_preservation_passed=not drift and not errors,
        elf_sha_before=a["preservation"]["elf_sha_before"], elf_sha_after=sha(TARGET),
        baseline_file_count=len(baseline), changed_prior_file_count=len(drift),
        changed_prior_files=drift, unreadable_prior_files=errors,
        changed_directory_counts=dict(Counter(str(Path(r["path"]).parent.relative_to(OUT))
                                               for r in drift)),
        artifacts=[dict(path=p, sha256=h) for p,h in hashes.items()],
        validation=dict(provenance_and_dependency_hashes=True, coverage_partition=True,
                        prior_byte_comparisons=432, z3_unsat_queries=432,
                        guarded_unicorn_samples=4, boundary_function_count=2),
        self_tests=tests, native_payload_execution=False,
        qualification="Point-in-time check. Observed drift is retained, not reverted or attributed.")
    result["provenance"] = provenance(__file__, inputs)
    if not args.check_only:
        with destination.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, ensure_ascii=True)
            stream.write("\n")
    print(json.dumps({k: result[k] for k in (
        "technical_gates_passed", "global_preservation_passed", "baseline_file_count",
        "changed_prior_file_count", "changed_directory_counts", "elf_sha_after")}))


if __name__ == "__main__":
    main()
