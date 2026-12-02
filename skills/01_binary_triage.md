# Binary Triage

## Objective
Build a fact-based first-pass profile of a Windows binary before attempting deeper analysis.

## Workflow
1. Confirm the target path and preserve the original file.
2. Run `wa_inspect_pe` and record machine type, entry point, image base, imports, and timestamp.
3. Compare the PE metadata with Detect It Easy output to identify compiler, packer, runtime, and likely framework.
4. Note uncertainty explicitly and separate observed facts from hypotheses.
5. Create a short next-step list for managed code, Electron, PyInstaller, native C/C++, or packed binaries.

## Deliverable
Return a compact architecture profile with evidence, confidence, and recommended tools.

