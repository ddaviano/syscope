"""Security event correlation, process lineage, risk scoring, and ptrace guardrails."""

import errno
import json
import os
import signal
import subprocess
from pathlib import Path

SENSITIVE_PATHS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/.ssh/",
    "/.gnupg/",
    "/.aws/credentials",
    "/.env",
)

TEMP_EXEC_PREFIXES = ("/tmp/", "/dev/shm/")

DEFAULT_ALLOWLIST: list[tuple[str, str]] = [
    ("curl", "/.ssh/known_hosts"),
]

SHELL_OR_STAGER_COMMS = {
    "sh", "bash", "dash", "zsh", "python", "python3", "perl", "ruby",
    "php", "nc", "ncat", "curl", "wget", "socat",
}


def ret_to_errno_name(ret: int) -> str:
    """Translate a negative syscall return code to its symbolic errno name."""
    if ret >= 0:
        return "OK"
    code = -ret
    return errno.errorcode.get(code, f"ERRNO_{code}")


def is_allowlisted(
    comm: str,
    path: str,
    rules: list[tuple[str, str]] | list[list[str]],
) -> bool:
    """Return True if (comm, path) matches any (rule_comm, rule_path) allowlist entry."""
    for entry in rules:
        if len(entry) != 2:
            continue
        rule_comm, rule_path = entry
        if (rule_comm == "*" or rule_comm == comm) and rule_path in path:
            return True
    return False


def _read_proc_comm(pid: int) -> str:
    """Best-effort read of /proc/<pid>/comm for missing parent processes."""
    if pid <= 0:
        return ""
    try:
        return Path(f"/proc/{pid}/comm").read_text(errors="replace").strip()
    except OSError:
        return ""


def _read_proc_ppid(pid: int) -> int:
    """Best-effort read of PPid from /proc/<pid>/stat."""
    if pid <= 0:
        return 0
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(errors="replace")
        rparen = stat_text.rfind(")")
        if rparen == -1:
            return 0
        fields = stat_text[rparen + 2 :].split()
        # fields[0] is state, fields[1] is ppid
        return int(fields[1])
    except (OSError, ValueError, IndexError):
        return 0


def build_lineage(
    pid: int,
    proc_table: dict[int, dict],
    resolve_proc: bool = False,
    max_depth: int = 6,
) -> tuple[str, list[str]]:
    """Build a human-readable process lineage chain for pid."""
    chain: list[tuple[int, str]] = []
    visited: set[int] = set()
    cur_pid = pid

    for _ in range(max_depth):
        if cur_pid <= 0 or cur_pid in visited:
            break
        visited.add(cur_pid)
        info = proc_table.get(cur_pid)
        if info is not None:
            comm = info.get("comm") or f"pid:{cur_pid}"
            ppid = int(info.get("ppid", 0) or 0)
        elif resolve_proc:
            comm = _read_proc_comm(cur_pid)
            if not comm:
                break
            ppid = _read_proc_ppid(cur_pid)
        else:
            break

        chain.append((cur_pid, comm))
        if cur_pid == 1 or ppid <= 0:
            break
        cur_pid = ppid

    if not chain:
        return "", []

    chain.reverse()
    lineage_str = " -> ".join(f"{comm}({p})" for p, comm in chain)
    comm_chain = [comm for _, comm in chain]
    return lineage_str, comm_chain


def compute_risk_score(
    alert: dict,
    comm_chain: list[str],
    is_anomalous_edge: bool = False,
) -> int:
    """Compute a 0-100 risk score combining severity, privilege, syscall type, and lineage."""
    score = 70 if alert.get("severity") == "HIGH" else 40

    if alert.get("uid") == 0:
        score += 15
    reason = alert.get("reason", "")
    if "fileless" in reason or "injection" in reason:
        score += 15
    elif "outbound connect" in reason:
        score += 20

    # Check if any ancestor (excluding leaf) is a shell/stager
    ancestors = comm_chain[:-1] if len(comm_chain) > 1 else []
    if any(a in SHELL_OR_STAGER_COMMS for a in ancestors):
        score += 10

    if is_anomalous_edge:
        score += 10

    return max(0, min(score, 100))


def analyze_security_events_with_context(
    lines: list[str],
    max_events: int = 500,
    allowlist: list[tuple[str, str]] | list[list[str]] | None = None,
    known_edges: set[tuple[str, str]] | None = None,
    resolve_proc: bool = False,
) -> tuple[list[dict], int, list[tuple[str, str]]]:
    """
    Parse JSONL eBPF events, correlate process lineage & risk scores,
    and return (alerts, total_scanned, observed_edges).
    """
    active_allowlist = DEFAULT_ALLOWLIST if allowlist is None else allowlist
    alerts: list[dict] = []
    suspicious_pids: set[int] = set()
    proc_table: dict[int, dict] = {}
    observed_edges: list[tuple[str, str]] = []
    total_scanned = 0

    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        if total_scanned >= max_events:
            break
        total_scanned += 1

        ev_type = ev.get("event")
        ev_pid = int(ev.get("pid", 0) or 0)
        ev_ppid = int(ev.get("ppid", 0) or 0)
        ev_uid = ev.get("uid")
        ev_comm = ev.get("comm", "")
        ev_path = ev.get("path", "")

        if ev_pid > 0 and ev_comm:
            existing = proc_table.get(ev_pid, {})
            proc_table[ev_pid] = {
                "comm": ev_comm,
                "ppid": ev_ppid or existing.get("ppid", 0),
                "path": ev_path or existing.get("path", ""),
            }
            if ev_ppid > 0 and ev_ppid in proc_table:
                parent_comm = proc_table[ev_ppid].get("comm", "")
                if parent_comm:
                    observed_edges.append((parent_comm, ev_comm))

        alert: dict | None = None
        if ev_type == "execve" and ev_path.startswith(TEMP_EXEC_PREFIXES):
            suspicious_pids.add(ev_pid)
            alert = {
                "severity": "HIGH",
                "reason": "execve from writable temp directory",
                "pid": ev_pid,
                "ppid": ev_ppid,
                "comm": ev_comm,
                "path": ev_path,
            }
            if ev.get("argv"):
                alert["argv"] = ev["argv"]
        elif ev_type == "openat" and any(s in ev_path for s in SENSITIVE_PATHS):
            if is_allowlisted(ev_comm, ev_path, active_allowlist):
                continue
            alert = {
                "severity": "MEDIUM",
                "reason": "sensitive file access attempt",
                "pid": ev_pid,
                "ppid": ev_ppid,
                "comm": ev_comm,
                "path": ev_path,
                "errno": ret_to_errno_name(ev.get("ret", 0)),
            }
        elif ev_type == "connect" and ev_pid in suspicious_pids:
            alert = {
                "severity": "HIGH",
                "reason": "outbound connect from temp-executed process",
                "pid": ev_pid,
                "ppid": ev_ppid,
                "comm": ev_comm,
                "family": ev.get("family", "ipv4"),
                "daddr": ev.get("daddr"),
                "dport": ev.get("dport"),
            }
        elif ev_type == "memfd_create":
            alert = {
                "severity": "HIGH",
                "reason": "fileless execution attempt",
                "pid": ev_pid,
                "ppid": ev_ppid,
                "comm": ev_comm,
                "name": ev.get("name") or ev_path,
            }
        elif ev_type == "ptrace":
            if is_allowlisted(ev_comm, "ptrace", active_allowlist):
                continue
            alert = {
                "severity": "HIGH",
                "reason": "process tracing / injection attempt",
                "pid": ev_pid,
                "ppid": ev_ppid,
                "comm": ev_comm,
                "request": ev.get("request", 0),
                "target_pid": ev.get("target_pid", 0),
            }

        if alert is not None:
            if ev_uid is not None:
                alert["uid"] = ev_uid
            lineage_str, comm_chain = build_lineage(
                ev_pid, proc_table, resolve_proc=resolve_proc
            )
            if lineage_str:
                alert["lineage"] = lineage_str

            is_anomalous = False
            if known_edges is not None and len(comm_chain) >= 2:
                edge = (comm_chain[-2], comm_chain[-1])
                if edge not in known_edges:
                    is_anomalous = True
                    alert["anomalous_lineage"] = True

            alert["risk_score"] = compute_risk_score(
                alert, comm_chain, is_anomalous_edge=is_anomalous
            )
            alerts.append(alert)

    return alerts, total_scanned, observed_edges


def analyze_security_events(
    lines: list[str],
    max_events: int = 500,
    allowlist: list[tuple[str, str]] | list[list[str]] | None = None,
) -> tuple[list[dict], int]:
    """Parse JSONL eBPF events and return (alerts, total_scanned) applying allowlist."""
    alerts, total_scanned, _ = analyze_security_events_with_context(
        lines,
        max_events=max_events,
        allowlist=allowlist,
    )
    return alerts, total_scanned


def guard_command(
    command: list[str],
    tracer_bin: Path,
    block_sensitive: bool = False,
    allowlist: list[tuple[str, str]] | list[list[str]] | None = None,
    timeout_sec: int = 15,
) -> dict:
    """
    Run a command inside ptrace_tracer as a pre-flight security sandbox.
    Detects sensitive file opens and temp-directory execution; when block_sensitive=True,
    terminates the traced process group immediately on the first policy violation.
    """
    if not command:
        return {"error": "command cannot be empty"}
    if not tracer_bin.exists():
        return {"error": f"Tracer binary not found at {tracer_bin}"}

    active_allowlist = DEFAULT_ALLOWLIST if allowlist is None else allowlist
    timeout_sec = max(1, min(timeout_sec, 60))
    cmd_name = Path(command[0]).name

    proc = subprocess.Popen(
        [str(tracer_bin), *command],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )

    violations: list[dict] = []
    execves: list[str] = []
    total_syscalls = 0
    blocked = False
    timed_out = False

    try:
        assert proc.stdout is not None
        # Read streamed JSONL lines so blocking can happen before process finishes
        for raw_line in proc.stdout:
            line = raw_line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue

            ev_type = ev.get("event")
            if ev_type == "execve":
                path = ev.get("path", "")
                execves.append(path)
                if path.startswith(TEMP_EXEC_PREFIXES):
                    violations.append({
                        "severity": "HIGH",
                        "reason": "execve from writable temp directory",
                        "path": path,
                    })
                    if block_sensitive:
                        blocked = True
                        os.killpg(proc.pid, signal.SIGKILL)
                        break
            elif ev_type == "openat":
                path = ev.get("path", "")
                if any(s in path for s in SENSITIVE_PATHS) and not is_allowlisted(
                    cmd_name, path, active_allowlist
                ):
                    violations.append({
                        "severity": "MEDIUM",
                        "reason": "sensitive file access attempt",
                        "path": path,
                        "errno": ret_to_errno_name(ev.get("ret", 0)),
                    })
                    if block_sensitive:
                        blocked = True
                        os.killpg(proc.pid, signal.SIGKILL)
                        break
            elif ev_type == "summary":
                total_syscalls = ev.get("total_syscalls", 0)

        proc.wait(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)
    except ProcessLookupError:
        pass

    stderr_text = ""
    try:
        if proc.stderr is not None:
            try:
                stderr_text = proc.stderr.read().strip()
            except OSError:
                pass
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

    return {
        "command": command,
        "safe": len(violations) == 0 and not timed_out,
        "blocked": blocked,
        "timed_out": timed_out,
        "block_sensitive": block_sensitive,
        "violation_count": len(violations),
        "violations": violations,
        "execve": execves,
        "total_syscalls": total_syscalls,
        "target_stderr": stderr_text,
    }
