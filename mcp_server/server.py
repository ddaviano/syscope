import errno
import json
import signal
import subprocess
import time
from collections import Counter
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
    Menyadap event execve serta error openat & connect (ret < 0) menggunakan eBPF
    (syscope_loader) selama duration_sec detik, dengan filter opsional --pid atau --comm,
    lalu mengagregasinya berdasarkan count.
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
            "error": "Gagal menjalankan syscope_loader. Pastikan sudah diberi CAP_BPF (make setcap) atau jalankan dengan sudo.",
            "stderr": stderr.strip(),
        }

    execve_counts: Counter[tuple[str, str]] = Counter()
    open_counts: Counter[tuple[str, str, int, str]] = Counter()
    connect_counts: Counter[tuple[str, str, int, int, str]] = Counter()
    total_raw = 0

    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        event_type = ev.get("event")
        ev_comm = ev.get("comm", "")

        if event_type == "openat":
            path = ev.get("path", "")
            if ignore_locale and "/usr/share/locale/" in path:
                continue
            ret = ev.get("ret", 0)
            open_counts[(ev_comm, path, ret, ret_to_errno_name(ret))] += 1
        elif event_type == "execve":
            execve_counts[(ev_comm, ev.get("path", ""))] += 1
        elif event_type == "connect":
            ret = ev.get("ret", 0)
            connect_counts[(
                ev_comm,
                ev.get("daddr", ""),
                ev.get("dport", 0),
                ret,
                ret_to_errno_name(ret),
            )] += 1
        else:
            continue

        total_raw += 1
        if total_raw >= max_events:
            break

    return {
        "pid_filter": pid,
        "comm_filter": comm,
        "duration_sec": duration_sec,
        "ignore_locale": ignore_locale,
        "total_raw_events": total_raw,
        "execve_events": [
            {"comm": c, "path": p, "count": cnt}
            for (c, p), cnt in execve_counts.most_common()
        ],
        "failed_opens": [
            {"comm": c, "path": p, "ret": r, "errno": en, "count": cnt}
            for (c, p, r, en), cnt in open_counts.most_common()
        ],
        "failed_connects": [
            {"comm": c, "daddr": daddr, "dport": dport, "ret": r, "errno": en, "count": cnt}
            for (c, daddr, dport, r, en), cnt in connect_counts.most_common()
        ],
    }

@mcp.tool()
def security_watch(
    duration_sec: int = 5,
    comm: str | None = None,
    max_events: int = 500,
) -> dict:
    """
    Memantau aktivitas mencurigakan via eBPF selama duration_sec detik:
    akses file sensitif (/etc/shadow, ~/.ssh/, .env, dll.) dan eksekusi binary dari /tmp atau /dev/shm.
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
            "error": "Gagal menjalankan syscope_loader. Pastikan sudah diberi CAP_BPF (make setcap) atau jalankan dengan sudo.",
            "stderr": stderr.strip(),
        }

    alerts = []
    suspicious_pids: set[int] = set()
    total_scanned = 0

    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        total_scanned += 1
        if total_scanned > max_events:
            break

        ev_type = ev.get("event")
        ev_pid = ev.get("pid", 0)
        ev_comm = ev.get("comm", "")
        ev_path = ev.get("path", "")

        if ev_type == "execve" and (ev_path.startswith("/tmp/") or ev_path.startswith("/dev/shm/")):
            suspicious_pids.add(ev_pid)
            alerts.append({
                "severity": "HIGH",
                "reason": "execve from writable temp directory",
                "pid": ev_pid,
                "comm": ev_comm,
                "path": ev_path,
            })
        elif ev_type == "openat" and any(s in ev_path for s in SENSITIVE_PATHS):
            alerts.append({
                "severity": "MEDIUM",
                "reason": "sensitive file access attempt",
                "pid": ev_pid,
                "comm": ev_comm,
                "path": ev_path,
                "errno": ret_to_errno_name(ev.get("ret", 0)),
            })
        elif ev_type == "connect" and ev_pid in suspicious_pids:
            alerts.append({
                "severity": "HIGH",
                "reason": "outbound connect from temp-executed process",
                "pid": ev_pid,
                "comm": ev_comm,
                "daddr": ev.get("daddr"),
                "dport": ev.get("dport"),
            })

    return {
        "duration_sec": duration_sec,
        "comm_filter": comm,
        "total_scanned": total_scanned,
        "alert_count": len(alerts),
        "alerts": alerts,
    }

if __name__ == "__main__":
    mcp.run()
