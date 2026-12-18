"""Smoke tests for syscope (stdlib only, no sudo or eBPF required)."""

import json
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def _ensure_mcp_stub() -> None:
    """Provide a lightweight MCPServer stub when `mcp` is not installed."""
    try:
        import mcp.server.mcpserver  # noqa: F401
        return
    except ModuleNotFoundError:
        pass

    mcp_mod = types.ModuleType("mcp")
    server_mod = types.ModuleType("mcp.server")
    mcpserver_mod = types.ModuleType("mcp.server.mcpserver")

    class _StubMCPServer:
        def __init__(self, _name: str) -> None:
            pass

        def tool(self):
            def decorator(fn):
                return fn

            return decorator

        def run(self) -> None:
            pass

    mcpserver_mod.MCPServer = _StubMCPServer
    sys.modules["mcp"] = mcp_mod
    sys.modules["mcp.server"] = server_mod
    sys.modules["mcp.server.mcpserver"] = mcpserver_mod


_ensure_mcp_stub()

from mcp_server import server  # noqa: E402


MOCK_JSONL_EVENTS = "\n".join([
    json.dumps({
        "event": "openat",
        "pid": 1001,
        "ppid": 1000,
        "comm": "curl",
        "path": "/home/user/.ssh/known_hosts",
        "ret": 3,
    }),
    json.dumps({
        "event": "openat",
        "pid": 1002,
        "ppid": 1000,
        "comm": "cat",
        "path": "/etc/shadow",
        "ret": -13,
    }),
    json.dumps({
        "event": "execve",
        "pid": 2001,
        "ppid": 1000,
        "comm": "payload",
        "path": "/tmp/payload",
    }),
    json.dumps({
        "event": "connect",
        "pid": 2001,
        "ppid": 1000,
        "comm": "payload",
        "family": "ipv6",
        "daddr": "2001:db8::1",
        "dport": 443,
        "ret": 0,
    }),
])


def _make_mock_popen(stdout_text: str):
    proc = MagicMock()
    proc.poll.return_value = 0
    proc.returncode = 0
    proc.communicate.return_value = (stdout_text, "")
    return proc


class SyscopeSmokeTests(unittest.TestCase):
    def test_trace_command_ls(self) -> None:
        result = server.trace_command(["ls"])
        serialized = json.dumps(result)
        parsed = json.loads(serialized)

        self.assertNotIn("error", parsed)
        self.assertGreater(parsed["total_syscalls"], 0)
        self.assertEqual(parsed["command"], ["ls"])

    def test_ret_to_errno_name(self) -> None:
        self.assertEqual(server.ret_to_errno_name(-2), "ENOENT")
        self.assertEqual(server.ret_to_errno_name(-13), "EACCES")
        self.assertEqual(server.ret_to_errno_name(0), "OK")

    def test_security_watch_default_allowlist(self) -> None:
        mock_proc = _make_mock_popen(MOCK_JSONL_EVENTS)
        with (
            patch.object(server, "EBPF_BIN", new=Path(__file__)),
            patch.object(server.subprocess, "Popen", return_value=mock_proc),
            patch.object(server.time, "sleep", return_value=None),
        ):
            result = server.security_watch(duration_sec=1)

        self.assertEqual(result["total_scanned"], 4)
        self.assertEqual(result["alert_count"], 3)

        comms_and_reasons = {(a["comm"], a["reason"]) for a in result["alerts"]}
        self.assertNotIn(("curl", "sensitive file access attempt"), comms_and_reasons)
        self.assertIn(("cat", "sensitive file access attempt"), comms_and_reasons)
        self.assertIn(("payload", "execve from writable temp directory"), comms_and_reasons)
        self.assertIn(("payload", "outbound connect from temp-executed process"), comms_and_reasons)

        ipv6_alerts = [a for a in result["alerts"] if a.get("family") == "ipv6"]
        self.assertEqual(len(ipv6_alerts), 1)
        self.assertEqual(ipv6_alerts[0]["ppid"], 1000)

    def test_security_watch_empty_allowlist_flags_curl(self) -> None:
        mock_proc = _make_mock_popen(MOCK_JSONL_EVENTS)
        with (
            patch.object(server, "EBPF_BIN", new=Path(__file__)),
            patch.object(server.subprocess, "Popen", return_value=mock_proc),
            patch.object(server.time, "sleep", return_value=None),
        ):
            result = server.security_watch(duration_sec=1, allowlist=[])

        self.assertEqual(result["alert_count"], 4)
        curl_alerts = [a for a in result["alerts"] if a["comm"] == "curl"]
        self.assertEqual(len(curl_alerts), 1)
        self.assertEqual(curl_alerts[0]["path"], "/home/user/.ssh/known_hosts")

    def test_security_watch_custom_allowlist(self) -> None:
        alerts, scanned = server.analyze_security_events(
            MOCK_JSONL_EVENTS.splitlines(),
            allowlist=[("curl", "/.ssh/known_hosts"), ("cat", "/etc/shadow")],
        )
        self.assertEqual(scanned, 4)
        self.assertEqual(len(alerts), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
