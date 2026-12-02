# Win-Arch 3.1.0 — Clean Windows Sandbox Acceptance Report (RELEASE.03)

- **Guest OS**: `Microsoft Windows 11 Enterprise` (`10.0.26100`, build `26100`, `64-bit`, user `WDAGUtilityAccount`)
- **Network Isolation**: `Networking=Disable` (`True`)
- **Developer Toolchain Absent Proof**: `python=False`, `py=False`, `java=False`, `cl.exe=False`, `vs_dir=False`, `venv_in_path=False`
- **Read-Only Package CLI Check**: `winarch-mcp.exe --version` (`rc=0`), `check` (`rc=0`), EXE SHA-256 `e3ce67d8525b610c8387659bf8b115436e8df71374eed54eb5fd32c3262e46cf`
- **ZIP Extraction & Integrity**: `WinArch-3.1.0-Windows-x64-Portable.zip` (`6cfe2a07abd7b60f0d6739136e810270b6a03e04754d14d3468701f5f9884145`) -> `23` verified / `0` bad
- **MCP `initialize` & `tools/list`**: `30` tools listed
- **SQLite Evidence DB**: Created=`True` (`602112` bytes)
- **PE32 RTTI**: `10` classes (`status=SUCCESS`)
- **PE64 RTTI**: `10` classes (`status=SUCCESS`)
- **Ghidra Headless Full Decompile (`wa_ghidra_export_c` max=0)**: `590/590` (`stop_reason=inventory_exhausted`)
- **Unicorn Worker (`wa_emulate_slice`)**: `ok=True`, `stop_reason=range_end`, `rax=0xd2d09372`
- **Deep PE64 Pipeline (`wa_auto_analyze`)**: `status=SUCCESS`, `ok=True`, `engines_succeeded=12`, `engines_failed=0`, `engines_unavailable=1` (optional RetDec)

## MCP Tool Calls Inside Clean Windows Sandbox (All 17 Core Tools + Negative/Optional Contracts)

| # | Tool | Mode | ok | isError | error_code | Duration |
| --- | --- | --- | --- | --- | --- | --- |
| 10 | `wa_get_server_info` | `core_operational` | True | False | `None` | 0.075s |
| 11 | `wa_engine_registry` | `core_operational` | True | False | `None` | 0.048s |
| 12 | `wa_inspect_pe` | `unicode_and_spaces_path` | True | False | `None` | 5.026s |
| 13 | `wa_inspect_binary` | `independent_structural_lief_pe64` | True | False | `None` | 0.076s |
| 14 | `wa_inspect_binary` | `independent_structural_lief_elf64` | True | False | `None` | 0.047s |
| 15 | `wa_yara_scan` | `core_operational` | True | False | `None` | 0.104s |
| 16 | `wa_extract_strings` | `core_operational` | True | False | `None` | 0.06s |
| 17 | `wa_extract_resources` | `resource_extraction_unicode` | True | False | `None` | 0.167s |
| 18 | `wa_disassemble` | `core_operational_capstone` | True | False | `None` | 0.144s |
| 19 | `wa_analyze_cpp_classes` | `pe32_rtti` | True | False | `None` | 0.345s |
| 20 | `wa_analyze_cpp_classes` | `pe64_rtti` | True | False | `None` | 0.24s |
| 21 | `wa_rizin_analyze` | `core_operational_rizin` | True | False | `None` | 1.414s |
| 22 | `wa_capa_analyze` | `core_operational_capa` | True | False | `None` | 64.383s |
| 23 | `wa_ghidra_query` | `core_operational_ghidra_query` | True | False | `None` | 106.962s |
| 24 | `wa_ghidra_export_c` | `ghidra_headless_full_decompilation` | True | False | `None` | 119.951s |
| 25 | `wa_pcode_z3_simplify` | `core_operational_pcode_z3` | True | False | `None` | 58.197s |
| 26 | `wa_emulate_slice` | `unicorn_worker_owned_fixture` | True | False | `None` | 2.073s |
| 27 | `wa_auto_analyze` | `fast_unicode` | True | False | `None` | 5.533s |
| 28 | `wa_auto_analyze` | `standard` | True | False | `None` | 76.796s |
| 29 | `wa_auto_analyze` | `deep_ghidra_pe64` | True | False | `None` | 182.19s |
| 30 | `wa_query_evidence` | `sqlite_evidence_query_runs` | True | False | `None` | 0.038s |
| 31 | `wa_query_evidence` | `sqlite_evidence_query_classes` | True | False | `None` | 0.037s |
| 32 | `wa_inspect_pe` | `structured_error_invalid_target` | False | False | `invalid_target` | 0.033s |
| 33 | `wa_retdec_decompile` | `missing_optional_provider` | False | False | `tool_missing` | 0.036s |
| 34 | `wa_symbolic_analyze` | `source_mode_only_provider` | False | False | `dependency_missing` | 0.041s |
