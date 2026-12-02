"""Config, portable paths, workspace isolation and process failure regressions."""

import json
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from winarch_mcp.__about__ import __author__, __email__, __license__, __version__
from winarch_mcp.adapters.common import command_line, run_command
from winarch_mcp.adapters.dotnet import extract_dotnet_source, launch_dnspy
from winarch_mcp.adapters.script_apps import PYINSTALLER_COOKIE, extract_script_app
from winarch_mcp.adapters.triage import inspect_pe
from winarch_mcp.cli import main
from winarch_mcp.config import AppConfig, ConfigError, bundled_path, get_app_root, load_config
from winarch_mcp.workspace import WorkspaceManager, safe_name


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.config_path = self.root / "config.yaml"
        self.config_path.write_text("workspace_dir: output\n", encoding="utf-8")
        self.config = load_config(self.config_path)
        self.target = self.root / "my target.exe"
        self.target.write_bytes(b"MZ test target")
        self.workspace = WorkspaceManager(self.config)

    def test_cli_version_and_invalid_config(self):
        result = CliRunner().invoke(main, ["--version"])
        self.assertEqual(result.exit_code, 0)
        for text in [__version__, __author__, __email__, __license__]:
            self.assertIn(text, result.output)
        result = CliRunner().invoke(main, ["--config", str(self.root / "missing.yml"), "check"])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Configuration file not found", result.output)
        self.assertNotIn("Traceback", result.output)

    def test_invalid_yaml_types_and_urls(self):
        invalid = [
            "[]", "tools: []", "process_timeout: false", "process_timeout: -1",
            "process_timeout: .nan", "services: {ghidra: {backend: []}}",
            "services: {ghidra: {transport: invalid}}",
            "services: {ghidra: {url: 'http://example.com/mcp'}}",
            "services: {ghidra: {url: 'http://127.0.0.1:no/mcp'}}",
            "tools: {diec: null}", "python_executable: []",
        ]
        for content in invalid:
            with self.subTest(content=content):
                self.config_path.write_text(content, encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(self.config_path)

    def test_custom_config_root_and_frozen_paths(self):
        self.assertEqual(self.config.tool_path("diec"), self.root / "tools/diec/diec.exe")
        with patch.dict(os.environ, {"WINARCH_ROOT": str(self.root)}):
            self.assertEqual(get_app_root(), self.root)
        with patch.dict(os.environ, {}, clear=True), patch.object(
            sys, "frozen", True, create=True
        ), patch.object(sys, "executable", str(self.root / "winarch-mcp.exe")), patch.object(
            sys, "_MEIPASS", str(self.root / "unpacked"), create=True
        ):
            self.assertEqual(get_app_root(), self.root)
            self.assertEqual(bundled_path("ghidra_scripts"),
                             self.root / "unpacked/winarch_mcp/ghidra_scripts")
            self.assertNotIn("unpacked", str(self.config.tool_path("diec")))
            with patch("winarch_mcp.config.shutil.which", return_value=None):
                self.assertIsNone(self.config.python_executable())

    def test_workspace_concurrency_content_identity_and_traversal(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            runs = list(pool.map(lambda _: self.workspace.new_run(self.target, "dotnet"), range(8)))
        self.assertEqual(len(set(runs)), 8)
        first = self.workspace.target_dir(self.target)
        self.target.write_bytes(b"changed")
        self.assertNotEqual(first, self.workspace.target_dir(self.target))
        with self.assertRaises(ValueError):
            self.workspace.output_path(self.target, "..", "..", "outside")
        self.assertEqual(safe_name("CON"), "target_CON")
        manifest = json.loads((runs[0] / "manifest.json").read_text())
        self.assertEqual(len(manifest["sha256"]), 64)

    def test_missing_tools_and_invalid_targets(self):
        result = extract_dotnet_source(self.target, self.config, self.workspace)
        self.assertEqual(result["error"]["code"], "tool_missing")
        self.assertIn("ilspycmd", result["missing"])
        self.assertFalse(launch_dnspy(self.root / "missing", self.config)["ok"])
        self.assertFalse(inspect_pe(self.target, self.config)["ok"])
        self.assertFalse(extract_script_app(self.target, self.config, self.workspace)["ok"])
        self.target.write_bytes(b"archive" + PYINSTALLER_COOKIE + b"\0" * 20)
        self.assertEqual(extract_script_app(self.target, self.config, self.workspace)
                         ["error"]["code"], "tool_missing")

    def test_process_timeout_failure_and_output_limit(self):
        result = run_command(
            [sys.executable, "-c", "import os; print(os.environ['WINARCH_TEST_ENV'])"],
            timeout=10, env={"WINARCH_TEST_ENV": "child-only"})
        self.assertEqual(result["stdout"].strip(), "child-only")
        self.assertNotIn("WINARCH_TEST_ENV", os.environ)
        result = run_command([sys.executable, "-c", "print('x'*10000)"], timeout=10, preview_limit=64)
        self.assertTrue(result["ok"])
        self.assertTrue(result["output_truncated"])
        self.assertEqual(len(result["stdout"]), 64)
        result = run_command([sys.executable, "-c", "raise SystemExit(7)"], timeout=10)
        self.assertEqual(result["returncode"], 7)
        self.assertFalse(result["ok"])
        result = run_command([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.1)
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["error"]["code"], "timeout")

    @unittest.skipUnless(os.name == "nt", "Windows batch launch test")
    def test_batch_path_with_spaces_and_shell_metacharacters(self):
        launcher = self.root / "test tool.cmd"
        launcher.write_text("@echo off\n@echo %~1\n", encoding="ascii")
        result = run_command([str(launcher), "arg with spaces"], timeout=10)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["stdout"].strip(), "arg with spaces")
        with self.assertRaises(ValueError):
            command_line([str(launcher), "hello&whoami"])


if __name__ == "__main__":
    unittest.main()
