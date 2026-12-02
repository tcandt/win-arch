# Skill 07: Cross-Validation, Evidence Database & Ground-Truth Verification

Use this workflow when analyzing Native Windows PE32/PE64, ELF, or Mach-O binaries where analytical precision, address normalization, and verifiable evidence matter.

## Preconditions
- Confirm target exists and is authorized for analysis.
- Check engine readiness via `wa_engine_registry(action="health")` before relying on optional engines (e.g., RetDec requires OpenSSL 1.1 `libcrypto-1_1-x64.dll` on Windows).

## Execution Sequence
1. **Run Autonomous Multi-Engine Pipeline**:
   - Call `wa_auto_analyze(target=..., depth="deep")` for native binaries (executes `pefile/DIE`, `LIEF`, `YARA-X`, `FLOSS`, `PE Resources`, `Capstone`, `capa`, `C++ RTTI` for PE32/PE64, `Rizin`, **Ghidra Headless**, Cross-Validation, and Evidence SQLite DB persistence).
   - Inspect `status` (`SUCCESS` / `PARTIAL` / `FAILED` / `BLOCKED`) and `analysis_completed`. Never treat `report_generated=True` as `SUCCESS` if required phases failed.
2. **Inspect Cross-Validation Outputs** (under `<run_dir>/cross_validation/`):
   - `STRUCTURAL_CROSSCHECK.json`: pefile ↔ LIEF ↔ DIE normalized comparison.
   - `ADDRESS_RECONCILIATION.json`: Unified `BinaryAddressSpace` VA ↔ RVA ↔ file_offset provenance.
   - `FUNCTION_MATCH_MATRIX.json`: Ghidra ↔ Rizin exact entry RVA matches and range overlaps.
   - `INSTRUCTION_CROSSCHECK.json`: Capstone decoded bytes verified directly against mapped on-disk bytes.
   - `ENGINE_DISAGREEMENTS.json`: Explicit disagreements — never hide or ignore conflicts!
3. **Query the Unified SQLite Evidence Database**:
   - Call `wa_query_evidence(entity="functions"|"classes"|"vtables"|"imports"|"artifacts"|"discrepancies", binary_sha256=..., limit=100)` with pagination instead of loading raw megabyte dumps into context.
4. **Distinguish Evidence Levels Strictly**:
   - **LEVEL A (Original Evidence)**: Bytes, Capstone disassembly, PE/ELF/Mach-O headers, resources, RTTI descriptors, imports/exports.
   - **LEVEL B (Decompiler Pseudocode)**: Ghidra / RetDec C-like output (inferred types/control flow, NOT original source).
   - **LEVEL C (Reconstructed Source)**: Independently written and behaviorally tested code, citing exact evidence provenance.

## Stop Conditions & Failure Handling
- If `ghidra_decompile` is `UNAVAILABLE` or `FAILED`, report `PARTIAL`/`BLOCKED` and fall back to `wa_rizin_analyze` + `wa_disassemble` + `wa_analyze_cpp_classes`.
- Never fabricate function names, class hierarchies, or missing decompiler outputs.
