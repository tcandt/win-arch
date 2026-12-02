# Skill 06: Autonomous Multi-Engine Reverse Engineering

Win-Arch 3.0 is an **AI-Powered Multi-Engine Reverse Engineering Framework** that unifies 20+ independent analysis engines under one MCP server so AI agents can analyze Windows PE, .NET, ELF, Mach-O, Electron, PyInstaller, and Android APK/DEX binaries autonomously.

## Recommended Autonomous Workflow

1. **Start with One-Call Orchestration**:
   - Call `wa_auto_analyze(target=..., depth="standard")` first.
   - Review `detected_kind`, `engine_status`, `summary`, `recommendations`, and the generated `analysis_report.md` / `analysis_report.json`.
2. **Verify Static Structure & Signatures Across Engines**:
   - Compare `wa_inspect_pe` (pefile + Detect It Easy) with `wa_inspect_binary` (LIEF: mitigations, Rich header, TLS, signatures, ELF/Mach-O).
   - Scan with custom or built-in signatures via `wa_yara_scan`.
   - Extract Windows PE Manifest/VersionInfo/Resources via `wa_extract_resources`.
   - Extract decoded/stack/tight strings via `wa_extract_strings` (FLOSS) and map ATT&CK/MBC behaviors via `wa_capa_analyze`.
3. **Cross-Check Disassembly & Decompilation Across Independent Engines**:
   - Native PE/ELF/Mach-O:
     - Disassemble exact slices via `wa_disassemble` (Capstone multi-arch).
     - Inspect independent CFG/functions/xrefs via `wa_rizin_analyze` (Rizin).
     - Recover MSVC C++ RTTI class hierarchy & vtables via `wa_analyze_cpp_classes`.
     - Decompile via `wa_ghidra_query` / `wa_ghidra_export_c` (Ghidra / GhidraMCP) and cross-verify ambiguous functions via `wa_retdec_decompile` (RetDec).
   - .NET Assemblies:
     - Decompile full C# project via `wa_extract_dotnet_source` (ILSpy); debug live via `wa_launch_dnspy` (dnSpyEx).
   - Android APK/DEX:
     - Decompile Java sources via `wa_decompile_apk` (JADX) and decode resources/Manifest/Smali via `wa_unpack_apk_resources` (Apktool).
   - Script/Desktop Bundles:
     - Unpack Electron ASAR or PyInstaller via `wa_extract_script_app`.
4. **Solve Complex Logic, Obfuscation, and Runtime Behavior**:
   - Symbolic execution & CFG path solving: `wa_symbolic_analyze` (angr).
   - Dynamic binary analysis, taint tracking & AST slicing: `wa_triton_analyze` (Triton).
   - Bounded CPU emulation: `wa_emulate_slice` (Unicorn + Capstone).
   - P-code + Z3 algebraic simplification: `wa_pcode_z3_simplify`.
   - Packed/virtualized binaries: `wa_vmp_unpack`, `wa_vmp_devirt`, `wa_memory_dump` (pe-sieve).
   - Live Windows runtime verification: `wa_x64dbg_bridge` (x32dbg/x64dbg MCP) and `wa_frida_trace` (Frida).

## Evidence Discipline
- Cross-check critical claims across at least two independent engines (e.g., Ghidra + RetDec or Rizin + Capstone).
- Distinguish static inference from runtime-verified execution.
- Always record workspace artifact paths (`run_dir`, `report_json`, `report_markdown`).
