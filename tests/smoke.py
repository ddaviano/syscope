"""Smoke tests for syscope (stdlib only, no sudo or eBPF required)."""

import json
import sys
import tempfile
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
        import mcp.server.mcpserver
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

from mcp_server import server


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
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = Path(tmpdir) / "alerts.db"
            with (
                patch.object(server, "DB_PATH", new=tmp_db),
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
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = Path(tmpdir) / "alerts.db"
            with (
                patch.object(server, "DB_PATH", new=tmp_db),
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

    def test_v05_ptrace_memfd_uid_argv_detection(self) -> None:
        events = [
            json.dumps({
                "event": "execve",
                "pid": 3001,
                "ppid": 1000,
                "uid": 1000,
                "comm": "bash",
                "path": "/tmp/dropper.sh",
                "argv": "/tmp/dropper.sh -i --stealth",
            }),
            json.dumps({
                "event": "memfd_create",
                "pid": 3002,
                "ppid": 3001,
                "uid": 1000,
                "comm": "python3",
                "name": "mem_payload",
            }),
            json.dumps({
                "event": "ptrace",
                "pid": 3003,
                "ppid": 3001,
                "uid": 0,
                "comm": "injector",
                "request": 16,
                "target_pid": 1234,
            }),
            json.dumps({
                "event": "ptrace",
                "pid": 3004,
                "ppid": 1000,
                "uid": 1000,
                "comm": "gdb",
                "request": 16,
                "target_pid": 2222,
            }),
        ]
        alerts, scanned = server.analyze_security_events(
            events,
            allowlist=[("gdb", "ptrace")],
        )
        self.assertEqual(scanned, 4)
        self.assertEqual(len(alerts), 3)

        exec_alert, memfd_alert, ptrace_alert = alerts
        self.assertEqual(exec_alert["severity"], "HIGH")
        self.assertEqual(exec_alert["uid"], 1000)
        self.assertEqual(exec_alert["argv"], "/tmp/dropper.sh -i --stealth")

        self.assertEqual(memfd_alert["severity"], "HIGH")
        self.assertEqual(memfd_alert["reason"], "fileless execution attempt")
        self.assertEqual(memfd_alert["name"], "mem_payload")
        self.assertEqual(memfd_alert["uid"], 1000)

        self.assertEqual(ptrace_alert["severity"], "HIGH")
        self.assertEqual(ptrace_alert["reason"], "process tracing / injection attempt")
        self.assertEqual(ptrace_alert["request"], 16)
        self.assertEqual(ptrace_alert["target_pid"], 1234)
        self.assertEqual(ptrace_alert["uid"], 0)

    def test_sqlite_alert_history_save_and_query(self) -> None:
        mock_events = "\n".join([
            json.dumps({
                "event": "memfd_create",
                "pid": 4001,
                "ppid": 1000,
                "uid": 1000,
                "comm": "loader",
                "name": "jit_code",
            }),
            json.dumps({
                "event": "openat",
                "pid": 4002,
                "ppid": 1000,
                "uid": 1000,
                "comm": "cat",
                "path": "/etc/shadow",
                "ret": -13,
            }),
        ])
        mock_proc = _make_mock_popen(mock_events)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = Path(tmpdir) / "alerts.db"
            with (
                patch.object(server, "DB_PATH", new=tmp_db),
                patch.object(server, "EBPF_BIN", new=Path(__file__)),
                patch.object(server.subprocess, "Popen", return_value=mock_proc),
                patch.object(server.time, "sleep", return_value=None),
            ):
                watch_res = server.security_watch(duration_sec=1)
                self.assertEqual(watch_res["alert_count"], 2)

                all_res = server.query_alerts(since_minutes=60)
                self.assertEqual(all_res["count"], 2)

                high_res = server.query_alerts(since_minutes=60, severity="high")
                self.assertEqual(high_res["count"], 1)
                self.assertEqual(high_res["alerts"][0]["comm"], "loader")
                self.assertEqual(high_res["alerts"][0]["name"], "jit_code")

                comm_res = server.query_alerts(since_minutes=60, comm="cat", limit=10)
                self.assertEqual(comm_res["count"], 1)
                self.assertEqual(comm_res["alerts"][0]["severity"], "MEDIUM")

    def test_lineage_and_risk_scoring(self) -> None:
        events = [
            json.dumps({
                "event": "execve",
                "pid": 1000,
                "ppid": 1,
                "uid": 1000,
                "comm": "bash",
                "path": "/usr/bin/bash",
            }),
            json.dumps({
                "event": "execve",
                "pid": 3001,
                "ppid": 1000,
                "uid": 1000,
                "comm": "dropper.sh",
                "path": "/tmp/dropper.sh",
            }),
            json.dumps({
                "event": "memfd_create",
                "pid": 3002,
                "ppid": 3001,
                "uid": 0,
                "comm": "python3",
                "name": "payload",
            }),
        ]
        alerts, scanned, edges = server.security.analyze_security_events_with_context(
            events,
            known_edges={("systemd", "bash")},
        )
        self.assertEqual(scanned, 3)
        self.assertEqual(len(alerts), 2)
        memfd_alert = alerts[1]
        self.assertIn("bash(1000) -> dropper.sh(3001) -> python3(3002)", memfd_alert["lineage"])
        self.assertTrue(memfd_alert.get("anomalous_lineage"))
        self.assertGreaterEqual(memfd_alert["risk_score"], 90)
        self.assertIn(("bash", "dropper.sh"), edges)

    def test_persistent_allowlist_management(self) -> None:
        mock_events = "\n".join([
            json.dumps({
                "event": "ptrace",
                "pid": 5001,
                "ppid": 1000,
                "uid": 1000,
                "comm": "gdb",
                "request": 16,
                "target_pid": 999,
            }),
        ])
        mock_proc = _make_mock_popen(mock_events)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = Path(tmpdir) / "alerts.db"
            with (
                patch.object(server, "DB_PATH", new=tmp_db),
                patch.object(server, "EBPF_BIN", new=Path(__file__)),
                patch.object(server.subprocess, "Popen", return_value=mock_proc),
                patch.object(server.time, "sleep", return_value=None),
            ):
                add_res = server.manage_allowlist(
                    action="add", comm="gdb", target="ptrace", reason="local debugger"
                )
                self.assertEqual(add_res["status"], "added")

                list_res = server.manage_allowlist(action="list")
                self.assertGreaterEqual(list_res["count"], 2)

                watch_res = server.security_watch(duration_sec=1)
                self.assertEqual(watch_res["alert_count"], 0)

                rm_res = server.manage_allowlist(action="remove", comm="gdb", target="ptrace")
                self.assertEqual(rm_res["deleted_count"], 1)

    def test_guard_command_safe_and_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = Path(tmpdir) / "alerts.db"
            with patch.object(server, "DB_PATH", new=tmp_db):
                safe_res = server.guard_command(["ls"], block_sensitive=True)
                self.assertNotIn("error", safe_res)
                self.assertTrue(safe_res["safe"])
                self.assertFalse(safe_res["blocked"])

                blocked_res = server.guard_command(
                    ["cat", "/etc/shadow"], block_sensitive=True
                )
                self.assertNotIn("error", blocked_res)
                self.assertFalse(blocked_res["safe"])
                self.assertTrue(blocked_res["blocked"])
                self.assertGreaterEqual(blocked_res["violation_count"], 1)

    def test_system_health_and_proc_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = Path(tmpdir) / "alerts.db"
            with patch.object(server, "DB_PATH", new=tmp_db):
                health = server.system_health()
                self.assertIn("capabilities", health)
                self.assertIn("collector", health)
                self.assertGreaterEqual(health["allowlist_rule_count"], 1)

        procs = server.collector.proc_snapshot_fallback(limit=5)
        self.assertGreater(len(procs), 0)
        self.assertIn("pid", procs[0])
        self.assertIn("comm", procs[0])

    def test_collector_control_status_and_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = Path(tmpdir) / "alerts.db"
            with patch.object(server, "DB_PATH", new=tmp_db):
                st = server.collector_control(action="status")
                self.assertEqual(st["collector"]["status"], "stopped")

                stop_res = server.collector_control(action="stop")
                self.assertEqual(stop_res["status"], "already_stopped")

                with patch.object(
                    server.collector,
                    "probe_capabilities",
                    return_value={"ebpf_mode": "unavailable"},
                ):
                    start_res = server.collector_control(action="start")
                    self.assertIn("error", start_res)


if __name__ == "__main__":
    unittest.main(verbosity=2)
