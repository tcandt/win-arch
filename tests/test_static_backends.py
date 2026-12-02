"""Architecture routing and offline output provenance on synthetic PE fixtures."""
import importlib.util
import ctypes
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from winarch_mcp.adapters.vmp_unpack import vmp_unpack
from winarch_mcp.config import load_config
from winarch_mcp.workspace import WorkspaceManager
from test_advanced import minimal_pe


class StaticBackendTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        config = self.root / "config.yaml"
        config.write_text("workspace_dir: workspace\n", encoding="utf8")
        self.config = load_config(config)
        self.workspace = WorkspaceManager(self.config)
        self.input = self.root / "input.dll"
        minimal_pe(self.input, b"\xc3")

    def test_static_backends_accept_x86_but_preserve_original_and_require_output(self):
        for backend, key in [("static_vmpstatic", "vmpstatic"), ("static_lzma", "static_lzma")]:
            tool = self.root / (key + ".exe")
            tool.write_bytes(b"fixture")
            self.config.tools[key] = tool
            original = self.input.read_bytes()
            with patch("winarch_mcp.adapters.vmp_unpack.run_command",
                       return_value={"ok": True, "returncode": 0}):
                result = vmp_unpack(self.config, self.workspace, target=str(self.input),
                                    backend=backend, execute=True)
            self.assertEqual(result["error"]["code"], "output_missing")
            self.assertEqual(self.input.read_bytes(), original)
            self.assertNotEqual(result["input_copy"], str(self.input))
            self.assertEqual(Path(result["input_copy"]).read_bytes(), original)

    def test_output_is_validated_before_success(self):
        tool = self.root / "parser.exe"
        tool.write_bytes(b"fixture")
        self.config.tools["vmpstatic"] = tool

        def produced(command, **kwargs):
            Path(command[-1]).write_bytes(b"not a PE")
            return {"ok": True, "returncode": 0}

        with patch("winarch_mcp.adapters.vmp_unpack.run_command", side_effect=produced):
            result = vmp_unpack(self.config, self.workspace, target=str(self.input),
                                backend="static_vmpstatic", execute=True)
        self.assertEqual(result["error"]["code"], "invalid_output")

    def test_incompatible_emulator_and_runtime_target_never_launch(self):
        with patch("winarch_mcp.adapters.vmp_unpack.run_command") as launched:
            result = vmp_unpack(self.config, self.workspace, target=str(self.input),
                                backend="emu_vmp310", execute=True)
            self.assertEqual(result["error"]["code"], "unsupported_static_target")
            result = vmp_unpack(self.config, self.workspace, target=str(self.input),
                                backend="runtime_pesieve", execute=True)
            self.assertFalse(result["ok"])
            launched.assert_not_called()

    def test_x86_ctypes_structures_match_windows_sdk_and_host_launch_is_refused(self):
        path = Path(__file__).resolve().parents[1] / "tools/guest-python/win32_ctypes_tracer.py"
        spec = importlib.util.spec_from_file_location("ctypes_guest", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(ctypes.sizeof(module.CONTEXT32), 716)
        self.assertEqual(ctypes.sizeof(module.DEBUG_EVENT), 96)
        self.assertEqual(ctypes.sizeof(module.MEMORY_INFO), 28)
        with patch.dict("os.environ", {"USERNAME": "host_fixture"}):
            with self.assertRaisesRegex(RuntimeError, "Sandbox guest"):
                module.main()


if __name__ == "__main__":
    unittest.main()
