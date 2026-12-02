"""Real JSON-RPC stdio/SSE and upstream MCP HTTP/SSE integration tests."""

import asyncio
import json
import os
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import SSETransport

from winarch_mcp.__about__ import __email__, __version__
from winarch_mcp.adapters.ghidra import ghidra_query
from winarch_mcp.adapters.x64dbg import x64dbg_bridge
from winarch_mcp.config import AppConfig, ServiceConfig, load_config
from winarch_mcp.server import create_server

ROOT = Path(__file__).resolve().parents[1]


def server_command():
    """A packaged executable can run the same protocol tests via this env variable."""
    return json.loads(os.environ["WINARCH_TEST_COMMAND"]) if os.getenv("WINARCH_TEST_COMMAND") else [
        sys.executable, "-m", "winarch_mcp", "serve"]


def free_port():
    with socket.socket() as connection:
        connection.bind(("127.0.0.1", 0))
        return connection.getsockname()[1]


def wait_listening(process, port):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"Server exited early: {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError("Server did not start listening within 30 seconds")


def stop(process):
    if process.poll() is None:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
                           check=False)
        else:
            process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(10)


class ProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_all_tools_prompts_and_resources(self):
        async with Client(create_server()) as client:
            tools = await client.list_tools()
            self.assertEqual(len(tools), 30)
            self.assertEqual({tool.name for tool in tools}, {
                "wa_get_server_info", "wa_engine_registry", "wa_query_evidence",
                "wa_auto_analyze", "wa_inspect_pe", "wa_inspect_binary",
                "wa_yara_scan", "wa_extract_strings", "wa_capa_analyze", "wa_extract_resources",
                "wa_disassemble", "wa_analyze_cpp_classes", "wa_rizin_analyze",
                "wa_ghidra_query", "wa_ghidra_export_c", "wa_retdec_decompile",
                "wa_extract_dotnet_source", "wa_launch_dnspy", "wa_extract_script_app",
                "wa_decompile_apk", "wa_unpack_apk_resources",
                "wa_x64dbg_bridge", "wa_memory_dump", "wa_frida_trace", "wa_emulate_slice",
                "wa_symbolic_analyze", "wa_triton_analyze", "wa_pcode_z3_simplify",
                "wa_vmp_unpack", "wa_vmp_devirt"})
            self.assertTrue(all(tool.name.startswith("wa_") for tool in tools))
            prompts = await client.list_prompts()
            resources = await client.list_resources()
            self.assertEqual(len(prompts), 7)
            self.assertEqual(len(resources), 7)
            for prompt in prompts:
                self.assertFalse(prompt.arguments)
                result = await client.get_prompt(prompt.name)
                content = await client.read_resource(f"skill://{prompt.name[6:]}")
                self.assertEqual(result.messages[0].content.text, content[0].text)
            info = (await client.call_tool("wa_get_server_info")).data
            self.assertEqual(info["version"], __version__)
            self.assertEqual(info["email"], __email__)
            result = (await client.call_tool("wa_inspect_pe", {"target": "nonexistent.exe"})).data
            self.assertFalse(result["ok"])
            if os.name == "nt":
                result = (await client.call_tool("wa_inspect_pe", {
                    "target": sys.executable, "max_imports": 1})).data
                self.assertTrue(result["ok"])
                self.assertTrue(result["pe"]["imports_truncated"])
                self.assertEqual(len(result["pe"]["imports"]), 1)

    async def test_upstream_http_and_sse(self):
        for transport in ["http", "sse"]:
            with self.subTest(transport=transport), tempfile.TemporaryFile() as log:
                port = free_port()
                process = subprocess.Popen(
                    [sys.executable, str(ROOT / "tests/fixtures/bridge.py"), "--transport",
                     transport, "--port", str(port)], stdout=log, stderr=log, cwd=ROOT)
                try:
                    await asyncio.to_thread(wait_listening, process, port)
                    cfg = load_config()
                    endpoint = "/mcp" if transport == "http" else "/sse"
                    for name in ["ghidra", "x64dbg", "x32dbg"]:
                        cfg.services[name].backend = "mcp"
                        cfg.services[name].url = f"http://127.0.0.1:{port}{endpoint}"
                        cfg.services[name].transport = transport
                        cfg.services[name].token_env = ""
                    result = await ghidra_query("active.exe", cfg, query="main")
                    self.assertTrue(result["ok"], result)
                    self.assertEqual(result["data"]["items"][0]["name"], "main")
                    self.assertEqual(result["target_binding"], "upstream_active_program")
                    result = await ghidra_query("active.exe", cfg, "pseudocode", "00401000")
                    self.assertIn("return 0", result["data"]["code"])
                    result = await x64dbg_bridge(cfg, "registers")
                    self.assertEqual(result["data"]["rip"], "00401000")
                    result = await x64dbg_bridge(cfg, "memory", "00401000", 16)
                    self.assertTrue(result["ok"], result)
                    self.assertEqual(len(result["data"]["hex"]), 32)
                    result = await x64dbg_bridge(cfg, debugger="x32dbg")
                    self.assertTrue(result["ok"], result)
                    self.assertEqual(result["debugger"], "x32dbg")
                    cfg.services["x64dbg"].tools["status"] = {"name": "AbsentTool", "arguments": {}}
                    result = await x64dbg_bridge(cfg)
                    self.assertEqual(result["error"]["code"], "upstream_tool_missing")
                    self.assertIn("GetDebugState", result["available_tools"])
                finally:
                    await asyncio.to_thread(stop, process)

    async def test_bridge_invalid_input_missing_token_and_disconnected_service(self):
        cfg = load_config()
        cfg.services["x64dbg"].token_env = "WINARCH_NONEXISTENT_TEST_TOKEN"
        result = await x64dbg_bridge(cfg)
        self.assertEqual(result["error"]["code"], "authentication_missing")
        self.assertFalse((await x64dbg_bridge(cfg, "memory", "not hex"))["ok"])
        self.assertFalse((await x64dbg_bridge(cfg, "memory", "0x100", 4097))["ok"])
        self.assertFalse((await ghidra_query("active.exe", cfg, "pseudocode"))["ok"])
        cfg.services["ghidra"].url = f"http://127.0.0.1:{free_port()}/mcp"
        cfg.services["ghidra"].backend = "mcp"
        cfg.services["ghidra"].timeout = 1
        result = await ghidra_query("active.exe", cfg)
        self.assertEqual(result["error"]["code"], "bridge_error")

    async def test_winarch_sse_transport(self):
        port = free_port()
        with tempfile.TemporaryFile() as log:
            process = subprocess.Popen(
                [*server_command(), "--transport", "sse", "--port", str(port)],
                stdout=log, stderr=log, cwd=ROOT)
            try:
                await asyncio.to_thread(wait_listening, process, port)
                async with Client(SSETransport(f"http://127.0.0.1:{port}/sse")) as client:
                    self.assertEqual(len(await client.list_tools()), 30)
                    self.assertEqual((await client.call_tool("wa_get_server_info")).data["version"],
                                     __version__)
            finally:
                await asyncio.to_thread(stop, process)


class StdioTests(unittest.TestCase):
    def test_stdio_every_stdout_line_is_jsonrpc(self):
        with tempfile.TemporaryFile() as err:
            process = subprocess.Popen(
                [*server_command(), "--transport", "stdio"], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=err, text=True, encoding="utf-8",
                bufsize=1, cwd=ROOT)
            lines = queue.Queue()

            def read():
                for line in process.stdout:
                    lines.put(line)
                lines.put(None)

            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            try:
                def request(method, params, identifier):
                    process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": identifier,
                                                    "method": method, "params": params}) + "\n")
                    process.stdin.flush()
                    while True:
                        line = lines.get(timeout=30)
                        self.assertIsNotNone(line, "Server closed stdout before answering")
                        message = json.loads(line)  # banners/pip/print would fail here
                        self.assertEqual(message["jsonrpc"], "2.0")
                        if message.get("id") == identifier:
                            self.assertNotIn("error", message)
                            return message["result"]

                initialized = request("initialize", {
                    "protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": {"name": "winarch-test", "version": "1"}}, 1)
                self.assertEqual(initialized["serverInfo"]["name"], "WinArch-MCP")
                self.assertEqual(initialized["serverInfo"]["version"], __version__)
                self.assertIn(__email__, initialized["instructions"])
                process.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
                process.stdin.flush()
                self.assertEqual(len(request("tools/list", {}, 2)["tools"]), 30)
                self.assertEqual(len(request("prompts/list", {}, 3)["prompts"]), 7)
                self.assertEqual(len(request("resources/list", {}, 4)["resources"]), 7)
                call = request("tools/call", {"name": "wa_get_server_info", "arguments": {}}, 5)
                self.assertFalse(call.get("isError", False))
                call = request("tools/call", {
                    "name": "wa_inspect_pe", "arguments": {"target": "missing-test-file.exe"}}, 6)
                self.assertFalse(call.get("isError", False))
            finally:
                process.stdin.close()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    stop(process)
                reader.join(5)
                process.stdout.close()


if __name__ == "__main__":
    unittest.main()
