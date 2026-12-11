"""Exercise the client-managed headless transport against a real IDA kernel."""

import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest


class IdalibStdioTests(unittest.TestCase):
    def test_discovery_decompilation_and_rename_roundtrip(self):
        with tempfile.TemporaryDirectory(prefix="ida stdio ") as directory:
            directory = Path(directory)
            self.assertEqual(directory.parent.resolve(), Path(tempfile.gettempdir()).resolve())
            fixture = directory / "crackme03.elf"
            shutil.copy2(Path(__file__).parent / fixture.name, fixture)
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

                try:
                    initialized = request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "stdio-integration-test", "version": "1"}})
                    self.assertEqual(initialized["serverInfo"]["name"], "ida-pro-mcp")
                    tools = {tool["name"] for tool in request("tools/list", {})["tools"]}
                    self.assertTrue({"idalib_open", "lookup_funcs", "decompile", "rename"} <= tools)
                    opened = call("idalib_open", {"input_path": str(fixture)})
                    self.assertTrue(opened.get("success"), opened)
                    functions = call("lookup_funcs", {"queries": ["main"]})
                    function = functions[0]["fn"]
                    self.assertIsNotNone(function, functions)
                    address = function["addr"]
                    code = call("decompile", {"addr": address})
                    self.assertIn("main", code["code"])
                    self.assertIn("return", code["code"])
                    renamed = call("rename", {"batch": {"func": [{"addr": address, "name": "stdio_probe_main"}]}})
                    self.assertTrue(renamed["func"][0]["ok"], renamed)
                    found = call("lookup_funcs", {"queries": ["stdio_probe_main"]})
                    self.assertEqual(found[0]["fn"]["addr"], address)
                    restored = call("rename", {"batch": {"func": [{"addr": address, "name": function["name"]}]}})
                    self.assertTrue(restored["func"][0]["ok"], restored)
                    self.assertEqual(call("lookup_funcs", {"queries": ["main"]})[0]["fn"]["addr"], address)
                    # EOF is how a client shuts down its managed stdio child.
                    process.stdin.close()
                    self.assertEqual(process.wait(timeout=30), 0)
                    reader.join(timeout=5)
                    self.assertIsNone(replies.get(timeout=5), "Non-protocol output followed the final response")
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=30)
                    process.stdout.close()
                    if not process.stdin.closed:
                        process.stdin.close()


if __name__ == "__main__":
    unittest.main()
