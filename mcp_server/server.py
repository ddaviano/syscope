"""syscope MCP Server: hybrid ptrace + eBPF observability, security triage, and guardrails."""

import json
import signal
import subprocess
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from mcp_server import collector, db, security

mcp = MCPServer("syscope")

ROOT_DIR = Path(__file__).resolve().parent.parent
TRACER_BIN = ROOT_DIR / "engine" / "ptrace_tracer"
EBPF_BIN = ROOT_DIR / "engine" / "ebpf" / "syscope_loader"
DB_PATH = db.DEFAULT_DB_PATH

SENSITIVE_PATHS = security.SENSITIVE_PATHS
ALLOWLIST = security.DEFAULT_ALLOWLIST

ret_to_errno_name = security.ret_to_errno_name
analyze_security_events = security.analyze_security_events


def save_alerts(alerts: list[dict], db_path: Path | None = None) -> int:
    """Persist security_watch alerts to SQLite and return inserted row count."""
    return db.save_alerts(alerts, db_path=DB_PATH if db_path is None else db_path)


def _run_ebpf_window(
    extra_args: list[str],
    duration_sec: int,
) -> tuple[str, str, int] | dict:
    """Run syscope_loader for duration_sec using direct caps or sudo -n, with fallback info."""
    if not EBPF_BIN.exists():
        return {
            "error": f"eBPF loader binary not found at {EBPF_BIN}. Run `make` first.",
            "capabilities": collector.probe_capabilities(EBPF_BIN, TRACER_BIN),
        }

    duration_sec = max(1, min(duration_sec, 15))
    cmd = collector.build_ebpf_command(EBPF_BIN, extra_args)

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
            "error": (
                "Failed to run syscope_loader. Run `make setcap` (recommended) "
                "or `sudo -v` first."
            ),
            "stderr": stderr.strip(),
            "capabilities": collector.probe_capabilities(EBPF_BIN, TRACER_BIN),
            "proc_fallback": collector.proc_snapshot_fallback(limit=15),
        }

    return stdout, stderr, duration_sec


@mcp.tool()
def trace_command(command: list[str], ignore_locale: bool = True) -> dict:
    """
    [Single-Command Debugging | No sudo required]
    Run a command under ptrace_tracer (C11) to inspect execve calls, total syscalls,
    and failed file opens (openat) with symbolic errno names (ENOENT, EACCES, etc.).
    Use this when troubleshooting why a specific CLI command or script is failing.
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
def guard_command(
    command: list[str],
    block_sensitive: bool = False,
    allowlist: list[list[str]] | None = None,
    timeout_sec: int = 15,
) -> dict:
    """
    [Pre-flight Security Sandbox | No sudo required]
    Execute an untrusted or unfamiliar command inside ptrace_tracer to audit or block
    access to sensitive files (/etc/shadow, ~/.ssh/, ~/.aws/credentials, .env) and
    execution from /tmp/ or /dev/shm/. Set block_sensitive=True to SIGKILL immediately
    on the first policy violation.
    """
    effective_allowlist = (
        db.get_allowlist_pairs(DB_PATH) if allowlist is None else allowlist
    )
    return security.guard_command(
        command=command,
        tracer_bin=TRACER_BIN,
        block_sensitive=block_sensitive,
        allowlist=effective_allowlist,
        timeout_sec=timeout_sec,
    )


@mcp.tool()
def trace_ebpf_errors(
    pid: int | None = None,
    comm: str | None = None,
    duration_sec: int = 3,
    max_events: int = 200,
    ignore_locale: bool = True,
) -> dict:
    """
    [System-wide Troubleshooting | eBPF]
    Trace execve events plus failed openat and IPv4/IPv6 connect syscalls (ret < 0)
    across the host using eBPF for duration_sec (1..15s), with optional kernel-space
    --pid or --comm filtering. Falls back to /proc snapshot diagnostics if eBPF is unavailable.
    """
    extra_args = ["--errors-only"]
    if pid is not None and pid > 0:
        extra_args.extend(["--pid", str(pid)])
    if comm:
        extra_args.extend(["--comm", comm])

    res = _run_ebpf_window(extra_args, duration_sec)
    if isinstance(res, dict):
        return res
    stdout, _, clamped_dur = res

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
        "duration_sec": clamped_dur,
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
    [On-Demand Security Triage | eBPF + Lineage + Risk Score]
    Monitor system-wide eBPF events for duration_sec (1..15s) to detect /tmp or /dev/shm
    execution, outbound connections from temp processes, fileless memfd_create, ptrace injection,
    and sensitive file access. Enriches alerts with process lineage & 0-100 risk_score,
    applies persistent SQLite allowlist (unless allowlist is explicitly passed),
    updates behavioral baseline, and optionally exports JSON/Markdown reports.
    """
    extra_args = ["--comm", comm] if comm else []
    res = _run_ebpf_window(extra_args, duration_sec)
    if isinstance(res, dict):
        return res
    stdout, _, clamped_dur = res

    effective_allowlist = (
        db.get_allowlist_pairs(DB_PATH) if allowlist is None else allowlist
    )
    known_edges = db.get_known_edges(DB_PATH)
    alerts, total_scanned, observed_edges = security.analyze_security_events_with_context(
        stdout.splitlines(),
        max_events=max_events,
        allowlist=effective_allowlist,
        known_edges=known_edges,
        resolve_proc=True,
    )
    save_alerts(alerts)
    db.record_baseline_edges(observed_edges, db_path=DB_PATH)

    result: dict = {
        "duration_sec": clamped_dur,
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
                f"- Duration: `{clamped_dur}s` | Scanned: `{total_scanned}` | Alerts: `{len(alerts)}`",
                "",
            ]
            for a in alerts:
                target = db.alert_target(a)
                risk = a.get("risk_score", 0)
                lineage = a.get("lineage", "")
                extra = f" | lineage: `{lineage}`" if lineage else ""
                lines.append(
                    f"- **[{a['severity']} | risk {risk}]** `{a['comm']}` "
                    f"(pid `{a['pid']}`, ppid `{a['ppid']}`): {a['reason']} — `{target}`{extra}"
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
    [Instant Historical Query | No eBPF needed]
    Query persisted alerts (from security_watch or the background collector) stored in
    data/alerts.db without re-running eBPF. Returns severity, risk_score, process lineage,
    and full alert metadata.
    """
    alerts = db.query_alerts_db(
        since_minutes=since_minutes,
        severity=severity,
        comm=comm,
        limit=limit,
        db_path=DB_PATH,
    )
    return {
        "since_minutes": max(1, since_minutes),
        "severity_filter": severity,
        "comm_filter": comm,
        "count": len(alerts),
        "alerts": alerts,
    }


@mcp.tool()
def manage_allowlist(
    action: str = "list",
    comm: str | None = None,
    target: str | None = None,
    reason: str = "",
    rule_id: int | None = None,
) -> dict:
    """
    [False-Positive Management | Persistent SQLite]
    Manage persistent allowlist rules in data/alerts.db used by security_watch,
    guard_command, and the background collector.
    - action="list": Show all active allowlist rules.
    - action="add": Add/update rule for (comm, target), e.g. comm="gdb", target="ptrace".
    - action="remove": Delete rule by rule_id or (comm, target).
    """
    act = action.lower().strip()
    if act == "list":
        rules = db.list_allowlist_rules(DB_PATH)
        return {"count": len(rules), "rules": rules}
    if act == "add":
        if not comm or not target:
            return {"error": "Both `comm` and `target` are required for action='add'."}
        rule = db.add_allowlist_rule(comm=comm, target=target, reason=reason, db_path=DB_PATH)
        return {"status": "added", "rule": rule}
    if act == "remove":
        deleted = db.remove_allowlist_rule(
            rule_id=rule_id, comm=comm, target=target, db_path=DB_PATH
        )
        return {"status": "removed", "deleted_count": deleted}
    return {"error": f"Unknown action '{action}'. Use 'list', 'add', or 'remove'."}


@mcp.tool()
def collector_control(
    action: str = "status",
    comm: str | None = None,
) -> dict:
    """
    [24/7 Background eBPF Monitoring]
    Control the continuous background eBPF security collector daemon that streams alerts
    and process baselines into data/alerts.db so query_alerts is always up to date.
    - action="status": Inspect collector state, PID, heartbeat, and event/alert counters.
    - action="start": Start background collector (optional comm filter).
    - action="stop": Gracefully stop the background collector.
    """
    act = action.lower().strip()
    if act == "status":
        return {"collector": collector.get_collector_health(DB_PATH)}
    if act == "start":
        return collector.start_collector(comm=comm, ebpf_bin=EBPF_BIN, db_path=DB_PATH)
    if act == "stop":
        return collector.stop_collector(db_path=DB_PATH)
    return {"error": f"Unknown action '{action}'. Use 'status', 'start', or 'stop'."}


@mcp.tool()
def system_health() -> dict:
    """
    [Diagnostics & Capability Check]
    Inspect syscope readiness: C/eBPF binary availability, kernel BTF support,
    privilege mode (root / setcap / sudo_nopasswd / unprivileged), background collector
    status, persistent allowlist count, and /proc fallback readiness.
    """
    caps = collector.probe_capabilities(EBPF_BIN, TRACER_BIN)
    coll = collector.get_collector_health(DB_PATH)
    rules = db.list_allowlist_rules(DB_PATH)
    return {
        "capabilities": caps,
        "collector": coll,
        "allowlist_rule_count": len(rules),
        "db_path": str(DB_PATH),
    }


if __name__ == "__main__":
    mcp.run()
