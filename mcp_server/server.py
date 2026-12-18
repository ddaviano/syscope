import errno
import json
import signal
import subprocess
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("syscope")

ROOT_DIR = Path(__file__).resolve().parent.parent
TRACER_BIN = ROOT_DIR / "engine" / "ptrace_tracer"
EBPF_BIN = ROOT_DIR / "engine" / "ebpf" / "syscope_loader"

SENSITIVE_PATHS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/.ssh/",
    "/.gnupg/",
    "/.aws/credentials",
    "/.env",
)

# Format: (comm, path_substring). Set comm to "*" to match any process.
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
        ev_comm = ev.get("comm", "")
        ev_path = ev.get("path", "")

        if ev_type == "execve" and (ev_path.startswith("/tmp/") or ev_path.startswith("/dev/shm/")):
            suspicious_pids.add(ev_pid)
            alerts.append({
                "severity": "HIGH",
                "reason": "execve from writable temp directory",
                "pid": ev_pid,
                "ppid": ev_ppid,
                "comm": ev_comm,
                "path": ev_path,
            })
        elif ev_type == "openat" and any(s in ev_path for s in SENSITIVE_PATHS):
            if _is_allowlisted(ev_comm, ev_path, active_allowlist):
                continue
            alerts.append({
                "severity": "MEDIUM",
                "reason": "sensitive file access attempt",
                "pid": ev_pid,
                "ppid": ev_ppid,
                "comm": ev_comm,
                "path": ev_path,
                "errno": ret_to_errno_name(ev.get("ret", 0)),
            })
        elif ev_type == "connect" and ev_pid in suspicious_pids:
            alerts.append({
                "severity": "HIGH",
                "reason": "outbound connect from temp-executed process",
                "pid": ev_pid,
                "ppid": ev_ppid,
                "comm": ev_comm,
                "family": ev.get("family", "ipv4"),
                "daddr": ev.get("daddr"),
                "dport": ev.get("dport"),
            })

    return alerts, total_scanned


def ret_to_errno_name(ret: int) -> str:
    if ret >= 0:
        return "OK"
    code = -ret
    return errno.errorcode.get(code, f"ERRNO_{code}")


@mcp.tool()
def trace_command(command: list[str], ignore_locale: bool = True) -> dict:
    """
    Menjalankan sebuah perintah di bawah engine/ptrace_tracer (C11)
    dan mengembalikan ringkasan system call serta file yang gagal dibuka (openat).
    """
    if not command:
        return {"error": "command tidak boleh kosong"}

    if not TRACER_BIN.exists():
        return {"error": f"Binary tracer tidak ditemukan di {TRACER_BIN}"}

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
    Menyadap event execve serta error openat & connect (IPv4/IPv6, ret < 0)
    menggunakan eBPF (syscope_loader) selama duration_sec detik, dengan filter
    opsional --pid atau --comm (kernel-space), lalu mengagregasinya berdasarkan count.
    """
    if not EBPF_BIN.exists():
        return {"error": f"Binary eBPF loader tidak ditemukan di {EBPF_BIN}"}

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
            "error": "Gagal menjalankan syscope_loader via sudo -n. Jalankan `sudo -v` terlebih dahulu.",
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
    Memantau aktivitas mencurigakan via eBPF selama duration_sec detik:
    akses file sensitif (/etc/shadow, ~/.ssh/, .env, dll.) dan eksekusi/koneksi
    IPv4/IPv6 dari /tmp atau /dev/shm. Opsional filter allowlist (default: ALLOWLIST)
    serta ekspor laporan ke JSON atau Markdown.
    """
    if not EBPF_BIN.exists():
        return {"error": f"Binary eBPF loader tidak ditemukan di {EBPF_BIN}"}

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
            "error": "Gagal menjalankan syscope_loader via sudo -n. Jalankan `sudo -v` terlebih dahulu.",
            "stderr": stderr.strip(),
        }

    alerts, total_scanned = analyze_security_events(
        stdout.splitlines(),
        max_events=max_events,
        allowlist=allowlist,
    )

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
                target = a.get("path") or f"{a.get('daddr')}:{a.get('dport')}"
                lines.append(
                    f"- **[{a['severity']}]** `{a['comm']}` (pid `{a['pid']}`, ppid `{a['ppid']}`): {a['reason']} — `{target}`"
                )
            out_path.write_text("\n".join(lines) + "\n")
        result["report_file"] = str(out_path)

    return result


if __name__ == "__main__":
    mcp.run()
