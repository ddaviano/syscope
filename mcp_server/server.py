import errno
import json
import signal
import sqlite3
import subprocess
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("syscope")

ROOT_DIR = Path(__file__).resolve().parent.parent
TRACER_BIN = ROOT_DIR / "engine" / "ptrace_tracer"
EBPF_BIN = ROOT_DIR / "engine" / "ebpf" / "syscope_loader"
DB_PATH = ROOT_DIR / "data" / "alerts.db"

SENSITIVE_PATHS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/.ssh/",
    "/.gnupg/",
    "/.aws/credentials",
    "/.env",
)

ALLOWLIST: list[tuple[str, str]] = [
    ("curl", "/.ssh/known_hosts"),
]


def _is_allowlisted(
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


def analyze_security_events(
    lines: list[str],
    max_events: int = 500,
    allowlist: list[tuple[str, str]] | list[list[str]] | None = None,
) -> tuple[list[dict], int]:
    """Parse JSONL eBPF events and return (alerts, total_scanned) applying allowlist."""
    active_allowlist = ALLOWLIST if allowlist is None else allowlist
    alerts: list[dict] = []
    suspicious_pids: set[int] = set()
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
        ev_pid = ev.get("pid", 0)
        ev_ppid = ev.get("ppid", 0)
        ev_uid = ev.get("uid")
        ev_comm = ev.get("comm", "")
        ev_path = ev.get("path", "")

        alert: dict | None = None
        if ev_type == "execve" and (ev_path.startswith("/tmp/") or ev_path.startswith("/dev/shm/")):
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
            if _is_allowlisted(ev_comm, ev_path, active_allowlist):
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
            if _is_allowlisted(ev_comm, "ptrace", active_allowlist):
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
            alerts.append(alert)

    return alerts, total_scanned


def _alert_target(alert: dict) -> str:
    """Return a concise target string for an alert."""
    if alert.get("path"):
        return str(alert["path"])
    if alert.get("name"):
        return str(alert["name"])
    if "target_pid" in alert:
        return f"pid:{alert['target_pid']}"
    if alert.get("daddr") is not None:
        return f"{alert.get('daddr')}:{alert.get('dport')}"
    return ""


def _init_db(db_path: Path | None = None) -> sqlite3.Connection:
    """Open the SQLite alert history database and ensure schema exists."""
    target_path = DB_PATH if db_path is None else db_path
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path))
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            severity TEXT NOT NULL,
            reason TEXT NOT NULL,
            pid INTEGER NOT NULL,
            ppid INTEGER NOT NULL,
            uid INTEGER,
            comm TEXT NOT NULL,
            target TEXT,
            argv TEXT,
            payload_json TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp)")
    conn.commit()
    return conn


def save_alerts(alerts: list[dict], db_path: Path | None = None) -> int:
    """Persist new security_watch alerts to SQLite and return inserted row count."""
    if not alerts:
        return 0
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = [
        (
            ts,
            a.get("severity", "UNKNOWN"),
            a.get("reason", ""),
            int(a.get("pid", 0)),
            int(a.get("ppid", 0)),
            a.get("uid"),
            a.get("comm", ""),
            _alert_target(a),
            a.get("argv"),
            json.dumps(a),
        )
        for a in alerts
    ]
    conn = _init_db(db_path)
    try:
        conn.executemany(
            """
            INSERT INTO alerts (
                timestamp, severity, reason, pid, ppid, uid, comm, target, argv, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    finally:
        conn.close()
    return len(rows)


def ret_to_errno_name(ret: int) -> str:
    if ret >= 0:
        return "OK"
    code = -ret
    return errno.errorcode.get(code, f"ERRNO_{code}")


@mcp.tool()
def trace_command(command: list[str], ignore_locale: bool = True) -> dict:
    """
    Run a command under engine/ptrace_tracer (C11)
    and return a summary of system calls and failed file opens (openat).
    """
    if not command:
        return {"error": "command cannot be empty"}

    if not TRACER_BIN.exists():
        return {"error": f"Tracer binary not found at {TRACER_BIN}"}

    proc = subprocess.run(
        [str(TRACER_BIN), *command],
        capture_output=True,
        text=True,
    )

    open_counts: Counter[tuple[str, int, str]] = Counter()
    execve_events = []
    total_syscalls = 0

    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        event_type = ev.get("event")
        if event_type == "openat":
            ret = ev.get("ret", 0)
            path = ev.get("path", "")
            if ret < 0:
                if ignore_locale and "/usr/share/locale/" in path:
                    continue
                open_counts[(path, ret, ret_to_errno_name(ret))] += 1
        elif event_type == "execve":
            execve_events.append(ev.get("path", ""))
        elif event_type == "summary":
            total_syscalls = ev.get("total_syscalls", 0)

    failed_opens = [
        {"path": path, "ret": ret, "errno": err_name, "count": count}
        for (path, ret, err_name), count in open_counts.most_common()
    ]

    return {
        "command": command,
        "execve": execve_events,
        "total_syscalls": total_syscalls,
        "failed_opens": failed_opens,
        "target_stderr": proc.stderr.strip(),
    }


@mcp.tool()
def trace_ebpf_errors(
    pid: int | None = None,
    comm: str | None = None,
    duration_sec: int = 3,
    max_events: int = 200,
    ignore_locale: bool = True,
) -> dict:
    """
    Trace execve events as well as openat & connect errors (IPv4/IPv6, ret < 0)
    using eBPF (syscope_loader) for duration_sec seconds, with optional
    --pid or --comm (kernel-space) filtering, then aggregate them by count.
    """
    if not EBPF_BIN.exists():
        return {"error": f"eBPF loader binary not found at {EBPF_BIN}"}

    duration_sec = max(1, min(duration_sec, 15))
    cmd = ["sudo", "-n", str(EBPF_BIN), "--errors-only"]
    if pid is not None and pid > 0:
        cmd.extend(["--pid", str(pid)])
    if comm:
        cmd.extend(["--comm", comm])

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(ROOT_DIR),
    )

    time.sleep(duration_sec)
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)

    stdout, stderr = proc.communicate(timeout=5)

    if proc.returncode not in (0, -signal.SIGINT) and stderr.strip():
        return {
            "error": "Failed to run syscope_loader via sudo -n. Run `sudo -v` first.",
            "stderr": stderr.strip(),
        }

    execve_counts: Counter[tuple[str, str, int]] = Counter()
    open_counts: Counter[tuple[str, str, int, str]] = Counter()
    connect_counts: Counter[tuple[str, str, str, int, int, str]] = Counter()
    total_raw = 0

    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        if total_raw >= max_events:
            break

        event_type = ev.get("event")
        ev_comm = ev.get("comm", "")

        if event_type == "openat":
            path = ev.get("path", "")
            if ignore_locale and "/usr/share/locale/" in path:
                continue
            ret = ev.get("ret", 0)
            open_counts[(ev_comm, path, ret, ret_to_errno_name(ret))] += 1
        elif event_type == "execve":
            execve_counts[(ev_comm, ev.get("path", ""), ev.get("ppid", 0))] += 1
        elif event_type == "connect":
            ret = ev.get("ret", 0)
            connect_counts[(
                ev_comm,
                ev.get("family", "ipv4"),
                ev.get("daddr", ""),
                ev.get("dport", 0),
                ret,
                ret_to_errno_name(ret),
            )] += 1
        else:
            continue

        total_raw += 1

    return {
        "pid_filter": pid,
        "comm_filter": comm,
        "duration_sec": duration_sec,
        "ignore_locale": ignore_locale,
        "total_raw_events": total_raw,
        "execve_events": [
            {"comm": c, "path": p, "ppid": pp, "count": cnt}
            for (c, p, pp), cnt in execve_counts.most_common()
        ],
        "failed_opens": [
            {"comm": c, "path": p, "ret": r, "errno": en, "count": cnt}
            for (c, p, r, en), cnt in open_counts.most_common()
        ],
        "failed_connects": [
            {
                "comm": c,
                "family": fam,
                "daddr": daddr,
                "dport": dport,
                "ret": r,
                "errno": en,
                "count": cnt,
            }
            for (c, fam, daddr, dport, r, en), cnt in connect_counts.most_common()
        ],
    }


@mcp.tool()
def security_watch(
    duration_sec: int = 5,
    comm: str | None = None,
    max_events: int = 500,
    report_format: str | None = None,
    allowlist: list[list[str]] | None = None,
) -> dict:
    """
    Monitor suspicious activity via eBPF for duration_sec seconds:
    sensitive file access (/etc/shadow, ~/.ssh/, .env, etc.) and execution/connections
    (IPv4/IPv6) from /tmp or /dev/shm. Supports optional allowlist filtering (default: ALLOWLIST)
    and exporting reports to JSON or Markdown.
    """
    if not EBPF_BIN.exists():
        return {"error": f"eBPF loader binary not found at {EBPF_BIN}"}

    duration_sec = max(1, min(duration_sec, 15))
    cmd = ["sudo", "-n", str(EBPF_BIN)]
    if comm:
        cmd.extend(["--comm", comm])

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(ROOT_DIR),
    )

    time.sleep(duration_sec)
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)

    stdout, stderr = proc.communicate(timeout=5)

    if proc.returncode not in (0, -signal.SIGINT) and stderr.strip():
        return {
            "error": "Failed to run syscope_loader via sudo -n. Run `sudo -v` first.",
            "stderr": stderr.strip(),
        }

    alerts, total_scanned = analyze_security_events(
        stdout.splitlines(),
        max_events=max_events,
        allowlist=allowlist,
    )
    save_alerts(alerts)

    result = {
        "duration_sec": duration_sec,
        "comm_filter": comm,
        "total_scanned": total_scanned,
        "alert_count": len(alerts),
        "alerts": alerts,
    }

    if report_format in ("json", "md"):
        reports_dir = ROOT_DIR / "reports"
        reports_dir.mkdir(exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = reports_dir / f"security_watch_{ts}.{report_format}"
        if report_format == "json":
            out_path.write_text(json.dumps(result, indent=2))
        else:
            lines = [
                f"# syscope Security Watch Report ({ts})",
                f"- Duration: `{duration_sec}s` | Scanned: `{total_scanned}` | Alerts: `{len(alerts)}`",
                "",
            ]
            for a in alerts:
                target = _alert_target(a)
                lines.append(
                    f"- **[{a['severity']}]** `{a['comm']}` (pid `{a['pid']}`, ppid `{a['ppid']}`): {a['reason']} — `{target}`"
                )
            out_path.write_text("\n".join(lines) + "\n")
        result["report_file"] = str(out_path)

    return result


@mcp.tool()
def query_alerts(
    since_minutes: int = 60,
    severity: str | None = None,
    comm: str | None = None,
    limit: int = 50,
) -> dict:
    """
    Query persisted security_watch alerts from the local SQLite history (data/alerts.db)
    without re-running eBPF.
    """
    since_minutes = max(1, since_minutes)
    limit = max(1, min(limit, 500))
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=since_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")

    clauses = ["timestamp >= ?"]
    params: list[object] = [cutoff]

    if severity:
        clauses.append("severity = ?")
        params.append(severity.upper())
    if comm:
        clauses.append("comm = ?")
        params.append(comm)

    params.append(limit)
    sql = f"SELECT id, timestamp, payload_json FROM alerts WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT ?"

    conn = _init_db()
    try:
        rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()

    alerts = []
    for row_id, ts, payload_json in rows:
        item = {"id": row_id, "timestamp": ts}
        try:
            item.update(json.loads(payload_json))
        except json.JSONDecodeError:
            pass
        alerts.append(item)

    return {
        "since_minutes": since_minutes,
        "severity_filter": severity,
        "comm_filter": comm,
        "count": len(alerts),
        "alerts": alerts,
    }


if __name__ == "__main__":
    mcp.run()
