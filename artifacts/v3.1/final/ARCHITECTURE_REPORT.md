# Win-Arch 3.1 Architecture Report

Win-Arch 3.1 implements a unified, evidence-driven reverse engineering pipeline:
`DETECT -> CLASSIFY -> PLAN -> ANALYZE -> DECOMPILE -> NORMALIZE -> CROSS-VALIDATE -> VERIFY -> EXPORT EVIDENCE`

- **Unified MCP Server**: FastMCP exposing 30 `wa_*` tools and 8 `skill://` workflow prompts/resources.
- **Unified Engine Registry (`engine_registry.py`)**: 25 entries (23 third-party engines + 2 internal analyzers) with 6-level health probes.
- **Unified Binary Address Space (`address_space.py`)**: Canonical VA <-> RVA <-> file_offset normalization across PE32, PE32+, ELF32, ELF64, Mach-O.
- **Autonomous Pipeline V2 (`orchestrator.py` + `pipeline_models.py`)**: Dependency-aware scheduling with parallel Stage 2 triage, Ghidra Headless primary decompilation in `deep`, strict non-fabricated verdicts, and SHA-256 artifact manifests (`artifacts.py`).
- **Real Cross-Validation (`cross_validation/`)**: Normalized structural, address, function, instruction, and ground-truth semantic checks with explicit disagreement logging.
- **Unified Evidence Database (`evidence_db.py`)**: Portable SQLite database with schema migrations, SHA-256 scoping, and paginated MCP queries (`wa_query_evidence`).
