# Bounded P-code, context compression and Z3

Method references: `wul7chaos/vmp-reverse-skill/scripts/pcode_lift.py`,
`scripts/z3_verify.py`, `references/llm-z3-pipeline.md` and
`references/trace-driven-handlers.md`. WinArch uses an independent Windows
implementation; upstream commits are in `build/all-in-one-provenance.json`.

Call `wa_pcode_z3_simplify(target, start_rva, max_ops=2048)` on a selected x86/x64
function. `start_rva` is hexadecimal and excludes the preferred image base.
Ghidra runs with `-noanalysis`, explicitly creates the selected function when
needed, and exports bounded high P-code SSA, varnode widths/identity and CFG
edges. Full JSON stays on disk; the MCP result contains only selected return
and branch dependency expressions and their input map.

Z3 models pure integer/Boolean dependencies with explicit bit widths. Phi nodes
require an acyclic modeled CFG. Calls, indirect dependencies, unknown memory,
unsupported operations, loops or exceeded depth remain UNVERIFIED. Do not
invent values for them. A symbolic input is identified by its exported node ID;
source-level argument names are decompiler guesses.

Optional claims use a bounded JSON expression tree, not executable text:

```json
{"node":"n6","expression":{"op":"and","args":[
  {"op":"ne","args":[{"var":"n1"},{"const":"0x80096010","bits":32}]},
  {"op":"ne","args":[{"var":"n1"},{"const":"0x800b0100","bits":32}]}
]}}
```

First read this run's `pcode.json` to confirm node identities. UNSAT means
PROVEN for that IR dependency expression; SAT means REFUTED with a
counterexample; timeout or missing semantics means UNVERIFIED. Automatic
simplification checks algebraic equivalence to its own exported expression,
not independent equivalence of the binary, and not complete function recovery.
Use Unicorn boundary/differential tests as an additional channel.

Keep effectful operations and unknowns when compressing context. Full P-code
JSON is retained. External C/LLVM outputs are gzip-compressed losslessly, with
original SHA-256 and a visibly truncated text preview. Optimization output is
not evidence of equivalence.

Routing: native x86 uses P-code plus Frida `api_boundary` in the guest; native
x64 can use reviewed VMPLift/Mergen CLIs; .NET routes to de4vmp. `vmp-devirt`
requires multiple trace artifacts, and the inspected thresh entry point has
hardcoded paths. Missing builds or missing CLI contracts return guidance.
Static `vmpunpack` uses the pinned patched sogen and an emulation-root copy;
its OEP image still contains VM bytecode and may require IAT validation.

For native x86, `wa_vmp_devirt(..., execute=true, start_rva="0x...", max_steps=50000)`
records a bounded Unicorn trace in executable module sections. A synthetic
TIB/PEB supplies FS/GS reads, but does not implement Windows or SEH dispatch.
Unknown calls and invalid instructions stop the trace. CPU model assumptions,
reached block bytes, register changes and memory writes stay in `trace_report`.
Only the first eight complete block snapshots are lifted with Ghidra
`-noanalysis`; every invocation uses its own OSGi cache. `blocks_lifted` counts
successful nonempty raw IR reports, not recovered VM handlers. Missing reports
are `lift_unavailable`. Raw Z3 slices cover individual instructions only; they
do not prove cross-instruction alias, flag, memory, rolling-key or VM-exit
equivalence. Never remove these effects on the basis of a slice simplification.
