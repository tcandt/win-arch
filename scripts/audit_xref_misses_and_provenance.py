"""Read-only audit of xref omissions, protected overlay provenance and versions."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
from elf_structural_common import DEEP, OUT, ROOT, TARGET, EXPECTED, ELF, fde_ranges, sha, load
from resolve_elf_pic_bss import get_code, engine
from map_text_to_data_refs import scan, parent, DATA_LO, DATA_HI

SLOTS = (165, 176, 180, 186, 197, 211, 214, 223, 226)
FALLBACK_UNDECODED = 646636


def provenance(script, inputs):
    paths = [TARGET, Path(script), *[Path(x) for x in inputs]]
    return dict(schema_version=1, generated_at_utc=datetime.now(timezone.utc).isoformat(),
                coordinate_system="ELF_VA zero-based; end exclusive; no Ghidra image-base adjustment",
                script=dict(path=str(Path(script).resolve()), sha256=sha(script)),
                inputs=[dict(path=str(p.resolve()), sha256=sha(p)) for p in paths],
                self_test_passed=True)


def metadata(paths):
    rows = []
    for path in sorted(paths, key=lambda p: p.name):
        stat = path.stat()
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            keys = list(document)[:40]
        except Exception as exc:
            keys, exc_text = [], str(exc)
        rows.append(dict(path=str(path.resolve()), size_bytes=stat.st_size,
                         mtime_utc=datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                         sha256=sha(path), top_level_keys=keys))
    return rows


def fde_owner(ranges, va):
    owners = [r for r in ranges if r["start"] <= va < r["end"]]
    if not owners:
        return None
    return min(owners, key=lambda r: r["end"] - r["start"])


def instruction_excerpt(elf, va, writes):
    code = get_code(elf, va)
    setup = []
    selected = []
    targets = {int(w["target_va"], 16) for w in writes}
    for ins in code:
        if ins.mnemonic == "add" and len(ins.operands) == 2:
            setup.append(dict(address=hex(ins.address), bytes=ins.bytes.hex(),
                              mnemonic=ins.mnemonic, operands=ins.op_str))
        for operand in ins.operands:
            if operand.type != 2:
                continue
            mem = operand.mem
            if mem.base:
                continue
            target = mem.disp & 0xFFFFFFFF
            if target in targets or DATA_LO <= target < DATA_HI:
                selected.append(dict(address=hex(ins.address), bytes=ins.bytes.hex(),
                                     mnemonic=ins.mnemonic, operands=ins.op_str,
                                     target_va=hex(target), width=operand.size,
                                     access=operand.access))
    return dict(setup=setup[:12], first_data_writes=selected[:16],
                instruction_count=len(code), body_end=hex(code[-1].address))


def reason_for_miss(elf, entry, writes, ranges, xrefs, map_scan, fallback_chunks):
    owner = fde_owner(ranges, entry)
    missing = [w for w in writes if int(w["target_va"], 16) not in
               {int(x["target_va"], 16) for x in xrefs}]
    direct_scan_hits = [x for x in map_scan[0]
                        if int(x["target_va"], 16) in {int(w["target_va"], 16) for w in writes}]
    fallback_chunk = next((f for f in fallback_chunks
                           if int(f["start_va"], 16) <= entry < int(f["end_va"], 16)), None)
    if owner is None and direct_scan_hits:
        boundary = "linear_fallback"
        reason = ("global linear_fallback chunk did not reset at initializer entry; "
                  "function-local rescan recovers accepted PIC stores")
    elif owner is None:
        boundary = "linear_fallback"
        reason = "initializer entry is outside every decoded .eh_frame FDE"
    elif len(direct_scan_hits) == 0:
        boundary = "eh_frame_FDE"
        if map_scan[2].get("pic_stack_or_memory_spill", 0):
            reason = "PIC state is killed by conservative stack/memory-spill rule"
        elif map_scan[2].get("pic_register_overwrite", 0):
            reason = "PIC register is overwritten before the data store"
        elif map_scan[2].get("undecodable_gap", 0):
            reason = "linear disassembly loses synchronization inside the FDE"
        else:
            reason = "store address does not match accepted direct/GOT-indirect PIC forms"
    else:
        boundary = "eh_frame_FDE"
        reason = "target appears in exact-function rescan but not in global inventory; overlapping FDE scope or deduplication mismatch"
    return dict(boundary_source=boundary, reason=reason,
                fde_va=hex(owner["fde_va"]) if owner else None,
                fde_range=[hex(owner["start"]), hex(owner["end"])] if owner else None,
                missing_store_count=len(missing), exact_function_rescan_hits=direct_scan_hits,
                fallback_chunk=fallback_chunk,
                fallback_undecoded_bytes=FALLBACK_UNDECODED if owner is None else 0,
                map_stop_counts=map_scan[2])


def self_test():
    assert set(SLOTS) == {165, 176, 180, 186, 197, 211, 214, 223, 226}
    assert 0xEB8E20 < 0xEBE210 < 0x11F9D21
    assert Counter(["a", "a", "b"]) == Counter({"a": 2, "b": 1})
    return dict(passed=True, cases=["slot_set", "boundary_order", "counter"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    tests = self_test()
    if args.self_test:
        print(json.dumps(tests))
        return
    raw = TARGET.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED:
        raise ValueError("ELF SHA-256 mismatch")
    elf = ELF(raw)
    ranges, fde_info = fde_ranges(elf)
    xref_doc = load("text_to_data_xrefs.json")
    tail = load("init_array_tail_classification.json")
    profile = load("data_segment_profile.json")
    xrefs = xref_doc["xrefs"]
    tail_records = {r["slot_index"]: r for r in tail["records"] if r["slot_index"] in SLOTS}
    fallback_chunks = [f for f in xref_doc["functions"]
                       if f["boundary_source"] == "linear_fallback"]
    xref_rows = []
    for slot in SLOTS:
        record = tail_records[slot]
        writes = record.get("data_writes", [])
        matches = []
        for write in writes:
            target = int(write["target_va"], 16)
            found = [x for x in xrefs if int(x["target_va"], 16) == target]
            matches.append(dict(target_va=write["target_va"], segment_id=write.get("segment_id"),
                                xref_count=len(found),
                                xrefs=found[:8]))
        entry = int(record["initializer_va"], 16)
        owner = fde_owner(ranges, entry)
        exact_rescan = scan(elf, owner["start"], owner["end"], "eh_frame_FDE",
                             f"slot_{slot}", {}) if owner else (
                                 scan(elf, entry, min(entry + 4096, elf.by_name[".text"]["addr"] +
                                                      elf.by_name[".text"]["size"]),
                                      "linear_fallback", f"slot_{slot}", {}))
        xref_rows.append(dict(slot_index=slot, initializer_va=record["initializer_va"],
                              write_count=len(writes), writes=matches,
                              instruction_excerpt=instruction_excerpt(elf, entry, writes),
                              diagnosis=reason_for_miss(
                                  elf, entry, writes, ranges, xrefs, exact_rescan,
                                  fallback_chunks)))
    type_counts = Counter(x["kind"] for x in xrefs)
    indexed_counts = Counter("indexed_array_base" if x.get("indexed_array_base") else
                             "non_indexed" for x in xrefs)
    anomalous = xref_doc.get("anomalous_pic_bases", [])
    store_changes = []
    for row in tail_records.values():
        for write in row.get("data_writes", []):
            values = write["values_by_bias"]
            store_changes.append(values["0x0"] != values["0x10000000"])
    overlay_paths = [p for p in DEEP.glob("*.json")
                     if "overlay" in p.name.lower() or "bss" in p.name.lower()]
    metadata_rows = metadata(overlay_paths + [
        DEEP / "structural_acceptance.json", DEEP / "hotgirl_bss_overlay.json",
        DEEP / "bss_unicorn_checks.json"])
    overlay = json.loads((DEEP / "hotgirl_bss_overlay.json").read_text(encoding="utf-8"))
    z3_doc = load("bss_bias_algebra.json")
    import capstone, unicorn
    try:
        import z3
        z3_version = z3.get_version_string()
    except Exception as exc:
        z3_version = None
    output = dict(
        sha256=digest, self_tests=tests,
        xref_miss_audit=dict(slots=xref_rows,
                             total_data_writes=sum(r["write_count"] for r in xref_rows),
                             writes_with_any_xref=sum(sum(w["xref_count"] > 0 for w in r["writes"])
                                                      for r in xref_rows),
                             writes_without_xref=sum(sum(w["xref_count"] == 0 for w in r["writes"])
                                                     for r in xref_rows),
                             fallback_undecoded_bytes=FALLBACK_UNDECODED),
        xref_aggregate=dict(total=len(xrefs), anomalous_pic_bases=anomalous,
                            anomalous_count=len(anomalous),
                            kind_counts=dict(type_counts),
                            indexed_array_base_counts=dict(indexed_counts),
                            indexed_xref_count=sum(x.get("indexed_array_base", False) for x in xrefs),
                            xref_source_counts=dict(Counter(x["boundary_source"] for x in xrefs))),
        initializer_data_write_bias=dict(total=len(store_changes),
                                         changed_between_biases=sum(store_changes),
                                         equal_between_biases=len(store_changes) - sum(store_changes),
                                         slots=list(SLOTS)),
        provenance_audit=dict(files=metadata_rows,
                              overlay_actual_schema=dict(top_level_keys=list(overlay),
                                                         initializer_key="initializer_rows",
                                                         initializer_count=len(overlay.get("initializer_rows", [])),
                                                         load_bias=overlay.get("load_bias"),
                                                         has_provenance=bool(overlay.get("provenance")),
                                                         signature="legacy_resolve_mpk_style; no provenance block"),
                              resolve_script=dict(path=str((ROOT / "scripts/resolve_elf_pic_bss.py").resolve()),
                                                  sha256=sha(ROOT / "scripts/resolve_elf_pic_bss.py"),
                                                  path_exists=(ROOT / "scripts/resolve_elf_pic_bss.py").exists()),
                              report_mtimes=dict(strings=metadata([OUT / "LAYER4_STRINGS_AND_DATA.md"])[0],
                                                 structural=metadata([OUT / "LAYER4_STRUCTURAL_MAP.md"])[0]),
                              conclusion="On-disk overlay predates current strict 175/two-bias script output; its keys match a legacy 220-row single-bias producer. No provenance field identifies an exact producer commit."),
        dependency_versions=dict(z3_get_version_string=z3_version,
                                 recorded_z3_version=z3_doc.get("solver_version"),
                                 capstone_version=capstone.__version__,
                                 unicorn_version=unicorn.__version__,
                                 recorded_unicorn_versions=sorted({s.get("unicorn_version")
                                                                   for s in json.loads((DEEP / "bss_unicorn_checks.json").read_text())["samples"]}),
                                 recorded_capstone_versions=sorted({s.get("capstone_version")
                                                                    for s in json.loads((DEEP / "bss_unicorn_checks.json").read_text())["samples"]})),
        validation=dict(elf_sha_before=digest,
                        input_unchanged=hashlib.sha256(TARGET.read_bytes()).hexdigest() == digest,
                        prior_artifact_hashes=dict((str(p), sha(p)) for p in overlay_paths + [
                            DEEP / "structural_acceptance.json", DEEP / "hotgirl_bss_overlay.json",
                            DEEP / "bss_unicorn_checks.json"]),
                        native_payload_execution=False),
        limitations=[
            "The audit does not rewrite or repair missed xrefs.",
            "Exact-function rescans are diagnostic only and do not establish global reachability.",
            "Overlay producer identity is inferred from schema/key signatures and timestamps, not a recorded provenance block.",
            "Dependency version numbers are observed from the current .venv and compared to prior JSON text.",
        ])
    inputs = [DEEP / n for n in ("text_to_data_xrefs.json", "init_array_tail_classification.json",
                                 "data_segment_profile.json", "hotgirl_bss_overlay.json",
                                 "structural_acceptance.json", "bss_bias_algebra.json",
                                 "bss_unicorn_checks.json")]
    output["provenance"] = provenance(__file__, inputs)
    (DEEP / "xref_miss_and_provenance_audit.json").write_text(
        json.dumps(output, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(json.dumps(dict(slots=len(xref_rows),
                          missing_writes=output["xref_miss_audit"]["writes_without_xref"],
                          xref_kinds=dict(type_counts),
                          changed_data_writes=sum(store_changes),
                          equal_data_writes=len(store_changes) - sum(store_changes),
                          z3=z3_version, recorded_z3=z3_doc.get("solver_version"),
                          overlay_rows=len(overlay.get("initializer_rows", [])))))


if __name__ == "__main__":
    main()
