"""STEP 01 regression tests: separate Portable Core bootstrap from Source Dev Python setup & lockfile invariants."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class InstallerContractTests(unittest.TestCase):
    def test_engines_lock_pins_core_zips_and_hashes(self):
        lock = json.loads((ROOT / "engines.lock.json").read_text(encoding="utf-8"))
        by_id = {e["engine_id"]: e for e in lock.get("engines", [])}
        for req_core in ("jdk25", "ghidra", "diec", "rizin", "capa", "floss"):
            self.assertIn(req_core, by_id, f"Missing required Core engine {req_core} in engines.lock.json")
            entry = by_id[req_core]
            self.assertTrue(entry.get("download_url"), f"{req_core} missing download_url")
            self.assertNotIn("/releases/latest", entry["download_url"])
            self.assertTrue(entry["asset_filename"].lower().endswith(".zip"), f"{req_core} must use extractable ZIP archive, got {entry['asset_filename']}")
            self.assertTrue(entry.get("published_sha256") or entry.get("verified_archive_sha256"), f"{req_core} missing archive SHA-256")
            self.assertTrue(entry.get("installed_binary_sha256"), f"{req_core} missing installed binary SHA-256")

    def test_install_portable_core_has_zero_python_or_optional_bloat(self):
        import re
        ps1 = (ROOT / "scripts" / "install_portable_core.ps1").read_text(encoding="utf-8")
        # Strip block comments (<# ... #>) and line comments (# ...) before checking executable code
        code_no_block = re.sub(r"<#.*?#>", "", ps1, flags=re.S)
        code_only = "\n".join(ln for ln in code_no_block.splitlines() if not ln.lstrip().startswith("#"))
        lowered = code_only.lower()
        for forbidden in (".venv", "requirements.lock", "pip install", "invoke-restmethod", "retdec", "angr", "triton"):
            self.assertNotIn(forbidden, lowered, f"Portable Core installer executable code must not reference {forbidden}")
        self.assertIn("refusing unpinned download url", lowered)
        for required in ("engines.lock.json", "jdk25", "ghidra", "diec", "rizin", "capa", "floss", "test-coreenginecallable", "exit 1"):
            self.assertIn(required, lowered)

    def test_install_all_engines_separates_portable_core_from_source_dev(self):
        ps1 = (ROOT / "scripts" / "install_all_engines.ps1").read_text(encoding="utf-8")
        self.assertIn("'PortableCore'", ps1)
        self.assertIn("'SourceDev'", ps1)
        self.assertIn("[string]$Suite = 'PortableCore'", ps1)
        self.assertIn("if ($IncludePython -or ($Suite -in @('SourceDev', 'Python')))", ps1)

    def test_quickstart_documents_portable_core_entrypoint(self):
        qs = (ROOT / "QUICKSTART.md").read_text(encoding="utf-8")
        self.assertIn("scripts\\install_portable_core.ps1", qs)
        self.assertIn("Zero Python", qs)


if __name__ == "__main__":
    unittest.main()
