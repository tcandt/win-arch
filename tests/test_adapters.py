"""Exercise extraction output placement and Headless command/report contracts."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from winarch_mcp.adapters.dotnet import extract_dotnet_source
from winarch_mcp.adapters.ghidra import _headless, java_environment
from winarch_mcp.adapters.script_apps import PYINSTALLER_COOKIE, extract_script_app
from winarch_mcp.config import ServiceConfig, load_config
from winarch_mcp.workspace import WorkspaceManager


class AdapterTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="winarch adapter ")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        config_file = self.root / "config.yaml"
        config_file.write_text("workspace_dir: workspace\n", encoding="utf-8")
        self.config = load_config(config_file)
        self.workspace = WorkspaceManager(self.config)
        self.target = self.root / "target with spaces.exe"
        self.target.write_bytes(b"archive" + PYINSTALLER_COOKIE)

    def test_script_extraction_uses_external_python_in_frozen_mode(self):
        extractor = self.root / "extractor.py"
        extractor.write_text(
            "from pathlib import Path\nimport sys\n"
            "out = Path.cwd() / (Path(sys.argv[1]).name + '_extracted')\n"
            "out.mkdir()\n(out/'main.pyc').write_bytes(b'fixture bytecode')\n",
            encoding="utf-8")
        self.config.tools["pyinstxtractor"] = extractor
        self.config.python_command = sys.executable
        with patch.object(sys, "frozen", True, create=True), patch.object(
                sys, "executable", str(self.root / "winarch-mcp.exe")):
            result = extract_script_app(self.target, self.config, self.workspace)
        self.assertTrue(result["ok"], result)
        self.assertTrue((Path(result["output_dir"]) / "main.pyc").is_file())
        self.assertTrue((Path(result["run_dir"]) / "manifest.json").is_file())
        self.assertEqual(self.target.read_bytes(), b"archive" + PYINSTALLER_COOKIE)

    @unittest.skipUnless(os.name == "nt", "Windows command wrapper")
    def test_ilspy_fresh_runs_and_empty_output_detection(self):
        tool = self.root / "ilspycmd.cmd"
        tool.write_text('@echo off\n@echo public class Recovered {} > "%~3\\Recovered.cs"\n',
                        encoding="ascii")
        self.config.tools["ilspycmd"] = tool
        first = extract_dotnet_source(self.target, self.config, self.workspace)
        second = extract_dotnet_source(self.target, self.config, self.workspace)
        self.assertTrue(first["ok"], first)
        self.assertTrue(second["ok"], second)
        self.assertNotEqual(first["output_dir"], second["output_dir"])
        self.assertTrue((Path(first["output_dir"]) / "Recovered.cs").is_file())
        tool.write_text("@exit /b 0\n", encoding="ascii")
        result = extract_dotnet_source(self.target, self.config, self.workspace)
        self.assertEqual(result["error"]["code"], "output_missing")

    def test_headless_report_and_selected_import_contract(self):
        launcher = self.root / "analyzeHeadless.bat"
        launcher.write_text("fixture", encoding="ascii")
        self.config.tools["ghidra_headless"] = launcher

        def emulate(command, **kwargs):
            self.assertEqual(command[command.index("-import") + 1], str(self.target))
            self.assertIn("-deleteProject", command)
            script_dir = Path(command[command.index("-scriptPath") + 1])
            self.assertTrue((script_dir / "WinArchQuery.java").is_file())
            state = Path(kwargs["env"]["APPDATA"]).parent
            self.assertEqual(state, Path(kwargs["cwd"]) / "ghidra-state")
            Path(command[-1]).write_text(json.dumps({"ok": True, "rows": [{"name": "main"}]}),
                                          encoding="utf-8")
            return {"ok": True, "available": True, "returncode": 0}

        with patch("winarch_mcp.adapters.ghidra.java_environment",
                   side_effect=lambda config, tool, state: {
                       "JAVA_HOME": str(self.root / "jdk"), "APPDATA": str(state / "roaming")}), patch(
                "winarch_mcp.adapters.ghidra.run_command", side_effect=emulate):
            result = _headless(str(self.target), self.config, "functions", "", 0, 100)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["target_binding"], "imported_selected_file")
        self.assertEqual(result["data"]["rows"][0]["name"], "main")
        with patch("winarch_mcp.adapters.ghidra.run_command",
                   return_value={"ok": True, "available": True, "returncode": 0}):
            result = _headless(str(self.target), self.config, "functions", "", 0, 100)
        self.assertEqual(result["error"]["code"], "output_missing")

    def test_portable_java_respects_ghidra_minimum_and_preserves_parent_environment(self):
        ghidra = self.root / "tools/ghidra"
        (ghidra / "support").mkdir(parents=True)
        (ghidra / "Ghidra").mkdir()
        (ghidra / "Ghidra/application.properties").write_text("application.java.min=25\n")
        java_name = "java.exe" if os.name == "nt" else "java"
        for directory, major in [("jdk", 21), ("jdk25", 25)]:
            home = self.root / "tools" / directory
            (home / "bin").mkdir(parents=True)
            (home / "bin" / java_name).write_bytes(b"fixture")
            (home / "release").write_text(f'JAVA_VERSION="{major}.0.1"\n')
        before = os.environ.get("JAVA_HOME")
        selected = java_environment(self.config, ghidra / "support/analyzeHeadless.bat")
        self.assertEqual(selected["JAVA_HOME"], str(self.root / "tools/jdk25"))
        self.assertEqual(os.environ.get("JAVA_HOME"), before)


if __name__ == "__main__":
    unittest.main()
