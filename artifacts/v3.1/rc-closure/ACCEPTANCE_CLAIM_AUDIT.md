# RC.01 — Independent Audit of 3.1.0 RC Baseline Claims

- **SHA256SUMS Integrity**: `23/23` valid (`all_hashes_valid=True`).
- **Raw Test Log Audit**: `Ran 93 tests`, `skipped=0`, `fail=0`, `error=0` -> `matches_claim=True`.
- **Provenance Drift Detected**: Acceptance JSON recorded commit `df3eb0e81251efed8330c965ecf346871ae5580c`, while current HEAD is `8bc799586e0f98ffc52c1d3181a42ea94fb71f1f` (`2` subsequent commits: `['8bc7995 test(mcp): assert 8 workflow skills in protocol tests and ignore dist-v3.1', '96b4593 docs(verification): release Win-Arch 3.1.0 RC with verified acceptance artifacts, changelog, and updated docs']`). Re-build and re-test required before RC closure!
- **Portable EXE Hash Match**: `True` (`26be9b6624271466e410bc51c09b9c048060f3becb75f1d226b10588c02d9b1a`).
- **Function Truncation Confirmed**: All 3 MSVC benchmarks exported exactly `150` functions vs `468–623` functions in MSVC `.map` files.

## Confirmed RC Gaps to Close
1. Ghidra export capped at max_ghidra_functions=150 in benchmarks and maxFunctions in WinArchExportC.java (no separate full function inventory).
2. Rizin analyze_functions capped at limit=250 without saving uncapped full inventory to disk.
3. PE64 RTTI scanner only created class entries for standalone COLs (1/4 concrete on x64 fixture) instead of building a full class graph including BaseClassDescriptors/TypeDescriptors.
4. Instruction cross-validation checked Capstone bytes == disk bytes instead of independent Capstone vs Rizin instruction boundary/length/mnemonic/branch cross-check.
5. Portable EXE verified 6 tools live, not full 30-tool operational matrix including Frozen Ghidra Headless Deep Pipeline.
6. Performance used Python tracemalloc only instead of full process-tree RSS/WorkingSet/CPU measurement.
7. Live .NET (ILSpy), ELF64, and Android fixtures not yet benchmarked end-to-end.
8. Commit drift: acceptance report generated at df3eb0e before docs commit 96b4593 and protocol fix 8bc7995.
