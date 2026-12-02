# Runtime Diagnostics

## Objective
Combine static evidence and controlled debugging to explain runtime behavior.

## Workflow
1. Establish a static hypothesis from `wa_inspect_pe` and Ghidra results.
2. Launch the target in dnSpyEx or the configured debugger only when needed.
3. Use `wa_x64dbg_bridge` to inspect status, registers, and memory at explicit breakpoints.
4. Compare observed values with the static hypothesis and record discrepancies.
5. Preserve reproducible steps, addresses, inputs, and outputs in the target workspace.

## Deliverable
Return a diagnostic timeline with observations, likely causes, confidence, and safe next experiments.

