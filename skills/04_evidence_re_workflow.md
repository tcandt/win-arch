# Evidence-driven reverse engineering

Method adapted independently from `rancy777/reu`, especially
`references/evidence-policy.md`, `references/workflow-contract.md` and
`templates/evidence-card.md`. The source checkout and exact commit are recorded
in `build/all-in-one-provenance.json`. Upstream remains an external reference.

1. Bind every experiment to the original SHA-256, PE architecture, image base,
   selected RVA, tool version, arguments, input assumptions and output paths.
2. State the question before choosing a tool. Use PE triage first, a bounded
   function or CPU slice next, and an authorized isolated runtime only when the
   static evidence cannot answer it.
3. Separate FACT, OBSERVATION, INFERENCE, HYPOTHESIS, UNKNOWN and SUPERSEDED.
   Record applicability separately from confidence in a source.
4. Keep original output and errors. A successful tool exit, detected module,
   OEP heuristic, C export or optimized IR does not establish correct unpacking,
   complete devirtualization or source equivalence.
5. Define a falsifiable expected observation, counterexample and stop budget.
   Compare independent channels: bytes/disassembly, P-code, CPU emulation and
   runtime API observations. Record mismatches.
6. Publish the smallest supported conclusion, residual unknowns and the next
   experiment. Do not assign a recovery percentage without a measured reference.

For 360Auto: the original protected core is excluded from Ghidra imports.
Only bounded entry bytes and CPU emulation are permitted before a separately
collected guest dump. Never alter its trust, license or protection decisions.
Runtime captures cover only the processes and observation windows actually
recorded; module presence alone does not identify its loader.
