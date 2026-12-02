# Evidence-based reconstruction

## Objective
Recover a documented architecture and C/C++ implementation of behavior supported
by evidence. Decompiled pseudocode is an intermediate artifact. A percentage of
exported Ghidra functions is not a percentage of original source reconstructed.

## Workflow
1. In an explicitly selected isolated guest, run the authorized application normally.
   Record module-load events, PID identity, actual module bases and loader call
   stacks. Use `wa_memory_dump` on the selected process (or the packaged Sandbox
   capture worker). Preserve raw pe-sieve reports and record its exact flags.
   `/imp 3` attempts restrictive import rebuilding; `/dmode 3` creates realigned
   raw output. Only detected regions are dumped, and virtualized logic may remain.
2. Inspect each recovered PE before `wa_ghidra_export_c`. Work on copies. Bound
   function count, per-function time and total time. Record exported, unavailable,
   unattempted and unclassified functions, unresolved types and decompiler warnings.
   The original protected 360Auto.dll hash is excluded from broad export.
3. Use `wa_frida_trace` presets to supplement static observations. Generate scripts
   first; execute only on the selected authorized process. Hooks record calls and
   return values without changing them. Earlier calls, unhooked APIs and truncated
   events remain unknown. `wa_emulate_slice` can evaluate small code/data slices
   with explicit synthetic registers and read-back buffers, without OS execution.
4. Write a separate behavioral specification and clean implementation. Cite each
   function's evidence, assumptions and missing cases. Compare against controlled
   fixtures through normal execution paths. Source-equivalence, VMProtect removal
   and an >80% reconstruction goal remain unproven until measured with an explicit
   owned-function inventory and independently checked behavioral tests.

## Deliverables
- Original/dump hashes and capture environment.
- Module/ABI graph, loader timeline and API call sites.
- `source/index.json`, approximate `.c` and `functions.h`, with coverage limits.
- A specification separate from pseudocode, a clean implementation and meaningful
  behavioral checks when sufficient evidence exists.
- Unknowns and a next-observation plan; no fabricated recovery percentage.

## Boundaries
The Sandbox launcher uses `tools/guest-python/win32_ctypes_tracer.py` with signed
x86 embedded Python. It does not import third-party native packages. Run its
system-process self-test before the selected target. EBP frames are partial
observations, not guaranteed full stacks; a timed memory capture does not prove
unpacking. Hardware execution breakpoints set RF to skip re-triggering the same
instruction once; do not alter target instructions or protection decisions.

`wa_vmp_unpack` selects `static_vmpstatic`, `static_lzma`, `emu_sogen`,
`emu_vmp310`, or `runtime_pesieve`. Static backends operate on fresh copies.
Check `transformation` and `changed_sections`: valid PE output with
`layout_or_headers_only` is not evidence of decryption. The LZMA executable
links only upstream decompression and OEP heuristics, not runtime/lifter paths.
`emu_vmp310` is reference-only: its upstream is x64/Qiling and includes
environment-check overrides; it is not executed by this adapter.

Do not weaken license, trust, anti-debug or anti-tamper decisions, change API return
values, extract credentials, or assume a timer means unpacking has completed.
NoVmp is a reference tool; confirm architecture/version support before considering
it. TinyTracer requires Intel PIN/build prerequisites and is not installed merely
because its source directory exists.

## Runtime import evidence
The stdlib guest debugger observes for 60 seconds using WinHttpOpen, connect,
LoadLibraryW (direct core callers only), and ShellExecuteW hardware breakpoints.
It saves early/end snapshots plus each system module's same-process EAT.
`scripts/reconstruct_mapped_pe.py --rebuild-iat` creates an analysis-only `.wa_iat`
section from exact export pointer matches in data sections. Code-section matches
are excluded, aliases retained, original slots preserved. A synthetic IAT alone
does not prove the original imported names or restore program execution.
System `.drv` modules are included. For a redirected original IAT slot, require
an intact original INT name and the declared module's captured export before
restoring that name; record this evidence separately from exact address matches.
Use `wa_ghidra_export_c` with `import_apis` and `analysis_timeout_seconds=180`
to select functions from observed xrefs to original slots using the digest-matched
PE sidecar. Missing pointers/xrefs and a zero-function result must remain explicit.

## Bounded RTTI and string candidates
Run `scripts/scan_rtti_strings.py TARGET --output-dir FRESH_DIRECTORY` with the
source Python environment (stdlib, pefile and Capstone). It records MSVC x86
TypeDescriptors, validated COL/vftable links, `.text` virtual methods and
operand-validated direct string references. Library classification is heuristic;
an unfamiliar class or a word such as Execute does not establish business logic.
Keep input hashes and do not pad the seed count with framework functions.

`wa_ghidra_export_c` accepts `allowed_sections`, `skip_high_entropy_sections`,
and `seed_addresses`. Seeds accept VA/RVA strings or dictionaries with address,
address_kind, name, class_name, subsystem and evidence. Explicit `[]` selects
zero seed functions. Use `.text`, `.rdata`, `.data`, skip entropy above 7.2 and
`analysis_timeout_seconds=180` for the mapped core. Excluded blocks lose execute
permission and initialized bytes in the temporary Ghidra database; the input
file is unchanged. A completed PreScript receipt is required before export.
Only seeded exact/containing functions are selected, with unresolved outcomes
retained. Output grouping uses class or subsystem candidate labels; this is not
proof that a function implements that subsystem. Review emitted C and report
library/unknown/business classifications separately.
The bounded PreScript disables discovered no-return inference and recognizes one
exact x86 alloca-probe byte signature at direct calls near selected seeds. It
attaches Ghidra's `alloca_probe` call fixup and records each annotation. This
prevents false function truncation at that known helper; it does not modify
instructions or establish complete control-flow recovery.
Analysis completion is determined from full stdout/stderr logs, never the
32 KiB tool preview. Successful C export can follow a 180-second analysis
timeout; report both outcomes separately and retain unknown completion when
only a truncated preview is available.
