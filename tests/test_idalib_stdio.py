"""Exercise the client-managed headless transport against a real IDA kernel."""

import json
import os
from pathlib import Path
import queue
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest


def write_unwind_fixture(path: Path, marker: bytes = b"IDA_MCP_FIRST_DATABASE") -> None:
    """Write a small PE64 whose unwind record defines an unanalyzed function."""
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x22)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 4, 512)
    struct.pack_into("<II", data, optional + 16, 0x1000, 0x1000)
    struct.pack_into("<Q", data, optional + 24, 0x140000000)
    struct.pack_into("<II", data, optional + 32, 4096, 512)
    struct.pack_into("<HH", data, optional + 40, 6, 0)
    struct.pack_into("<HH", data, optional + 48, 6, 0)
    struct.pack_into("<II", data, optional + 56, 8192, 512)
    struct.pack_into("<H", data, optional + 68, 3)
    struct.pack_into("<QQQQ", data, optional + 72, 1 << 20, 4096, 1 << 20, 4096)
    struct.pack_into("<I", data, optional + 108, 16)
    struct.pack_into("<II", data, optional + 112 + 3 * 8, 0x1100, 24)
    section = optional + 240
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 512, 0x1000, 512, 512)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    # int f(int n) { return n > 0 ? n + 7 : -1; }, with an RBX save.
    code = bytes.fromhex("53 89 cb 85 c9 7e 05 8d 41 07 5b c3 b8 ff ff ff ff 5b c3")
    data[512:512 + len(code)] = code
    data[512 + 0x40:512 + 0x40 + len(code)] = code
    struct.pack_into("<III", data, 512 + 0x100, 0x1000, 0x1000 + len(code), 0x1130)
    struct.pack_into("<III", data, 512 + 0x10C, 0x1040, 0x1040 + len(code), 0x1130)
    data[512 + 0x130:512 + 0x138] = bytes.fromhex("01 01 01 00 01 30 00 00")
    data[512 + 0x180:512 + 0x180 + len(marker) + 1] = marker + b"\0"
    path.write_bytes(data)


class IdalibStdioTests(unittest.TestCase):
    def test_discovery_decompilation_and_rename_roundtrip(self):
        self._exercise_roundtrip(run_auto_analysis=True)

    def test_decompilation_prepares_a_function_in_a_cold_database(self):
        self._exercise_roundtrip(run_auto_analysis=False)

    def test_string_search_follows_database_switches(self):
        self._exercise_roundtrip(run_auto_analysis=False, switch_databases=True)

    def _exercise_roundtrip(self, *, run_auto_analysis, switch_databases=False):
        with tempfile.TemporaryDirectory(prefix="ida stdio ") as directory:
            directory = Path(directory)
            self.assertEqual(directory.parent.resolve(), Path(tempfile.gettempdir()).resolve())
            if run_auto_analysis:
                fixture = directory / "crackme03.elf"
                shutil.copy2(Path(__file__).parent / fixture.name, fixture)
                query = "main"
            else:
                fixture = directory / "unwind-fixture.exe"
                write_unwind_fixture(fixture)
                query = "0x140001000"
            with (directory / "server.log").open("w", encoding="utf-8") as log:
                process = subprocess.Popen(
                    [sys.executable, "-u", "-m", "ida_pro_mcp.idalib_server", "--transport", "stdio", "--ext", "adv"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=log,
                    env=dict(os.environ, PYTHONUTF8="1"),
                )
                replies = queue.Queue()

                def read_replies():
                    for line in process.stdout:
                        replies.put(line)
                    replies.put(None)

                reader = threading.Thread(target=read_replies, daemon=True)
                reader.start()
                sequence = 0

                def request(method, params):
                    nonlocal sequence
                    sequence += 1
                    process.stdin.write((json.dumps({"jsonrpc": "2.0", "id": sequence,
                                                    "method": method, "params": params}) + "\n").encode())
                    process.stdin.flush()
                    try:
                        line = replies.get(timeout=90)
                    except queue.Empty:
                        self.fail(f"No response to {method}; server exit={process.poll()}")
                    self.assertIsNotNone(line, f"Server exited before {method}")
                    response = json.loads(line)
                    self.assertEqual(response["id"], sequence)
                    self.assertNotIn("error", response)
                    return response["result"]

                def call(name, arguments):
                    result = request("tools/call", {"name": name, "arguments": arguments})
                    self.assertFalse(result.get("isError"), result)
                    return json.loads(result["content"][0]["text"])

                def stack_ready(address):
                    result = call("ida_extension_manager", {
                        "action": "execute", "extension_group": "exp", "tool_name": "py_eval",
                        "tool_args": {"code": "import ida_funcs\nbool(ida_funcs.get_func("
                                      + address + ").flags & ida_funcs.FUNC_SP_READY)"},
                    })
                    return result["result"]["result"] == "True"

                try:
                    initialized = request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "stdio-integration-test", "version": "1"}})
                    self.assertEqual(initialized["serverInfo"]["name"], "ida-pro-mcp")
                    tools = {tool["name"] for tool in request("tools/list", {})["tools"]}
                    self.assertTrue({"idalib_open", "lookup_funcs", "decompile", "rename"} <= tools)
                    opened = call("idalib_open", {"input_path": str(fixture), "run_auto_analysis": run_auto_analysis})
                    self.assertTrue(opened.get("success"), opened)
                    functions = call("lookup_funcs", {"queries": [query]})
                    function = functions[0]["fn"]
                    self.assertIsNotNone(function, functions)
                    address = function["addr"]
                    if not run_auto_analysis:
                        self.assertFalse(stack_ready(address))
                        self.assertFalse(stack_ready("0x140001040"))
                    code = call("decompile", {"addr": address})
                    self.assertIn(function["name"], code["code"])
                    self.assertIn("return", code["code"])
                    if not run_auto_analysis:
                        self.assertRegex(code["code"], r"\+\s*7\b")
                        self.assertRegex(code["code"], r"-1\b|0xFFFFFFFF")
                        self.assertTrue(stack_ready(address))
                        self.assertFalse(stack_ready("0x140001040"), "Unrelated function was analyzed")
                        self.assertEqual(call("decompile", {"addr": address})["code"], code["code"])
                    if switch_databases:
                        def strings():
                            result = call("find_regex", {"pattern": "IDA_MCP_.*_DATABASE"})
                            return [match["string"] for match in result["matches"]]

                        self.assertEqual(strings(), ["IDA_MCP_FIRST_DATABASE"])
                        second_fixture = directory / "second-fixture.exe"
                        write_unwind_fixture(second_fixture, b"IDA_MCP_SECOND_DATABASE")
                        second = call("idalib_open", {"input_path": str(second_fixture), "run_auto_analysis": False})
                        self.assertTrue(second.get("success"), second)
                        self.assertEqual(strings(), ["IDA_MCP_SECOND_DATABASE"])
                        switched = call("idalib_switch", {"session_id": opened["session"]["session_id"]})
                        self.assertTrue(switched.get("success"), switched)
                        self.assertEqual(strings(), ["IDA_MCP_FIRST_DATABASE"])
                        closed = call("idalib_close", {"session_id": second["session"]["session_id"]})
                        self.assertTrue(closed.get("success"), closed)
                    renamed = call("rename", {"batch": {"func": [{"addr": address, "name": "stdio_probe_main"}]}})
                    self.assertTrue(renamed["func"][0]["ok"], renamed)
                    found = call("lookup_funcs", {"queries": ["stdio_probe_main"]})
                    self.assertEqual(found[0]["fn"]["addr"], address)
                    saved = call("idalib_save", {})
                    self.assertTrue(saved.get("ok"), saved)
                    self.assertTrue(Path(saved["path"]).is_file())
                    closed = call("idalib_close", {"session_id": opened["session"]["session_id"]})
                    self.assertTrue(closed.get("success"), closed)
                    reopened = call("idalib_open", {"input_path": str(fixture), "run_auto_analysis": False})
                    self.assertTrue(reopened.get("success"), reopened)
                    persisted = call("lookup_funcs", {"queries": ["stdio_probe_main"]})
                    self.assertEqual(persisted[0]["fn"]["addr"], address)
                    restored = call("rename", {"batch": {"func": [{"addr": address, "name": function["name"]}]}})
                    self.assertTrue(restored["func"][0]["ok"], restored)
                    self.assertEqual(call("lookup_funcs", {"queries": [function["name"]]})[0]["fn"]["addr"], address)
                    # EOF is how a client shuts down its managed stdio child.
                    process.stdin.close()
                    self.assertEqual(process.wait(timeout=30), 0)
                    reader.join(timeout=5)
                    self.assertIsNone(replies.get(timeout=5), "Non-protocol output followed the final response")
                finally:
                    if not process.stdin.closed:
                        process.stdin.close()
                    if process.poll() is None:
                        try:
                            process.wait(timeout=30)
                        except subprocess.TimeoutExpired:
                            process.terminate()
                            process.wait(timeout=30)
                    reader.join(timeout=5)
                    process.stdout.close()


if __name__ == "__main__":
    unittest.main()
