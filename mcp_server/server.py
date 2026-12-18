import errno
import json
import signal
import subprocess
import time
from pathlib import Path
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("syscope")

ROOT_DIR = Path(__file__).resolve().parent.parent
TRACER_BIN = ROOT_DIR / "engine" / "ptrace_tracer"
EBPF_BIN = ROOT_DIR / "engine" / "ebpf" / "syscope_loader"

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

    failed_opens = []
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
                failed_opens.append({
                    "path": path,
                    "ret": ret,
                    "errno": ret_to_errno_name(ret),
                })
        elif event_type == "execve":
            execve_events.append(ev.get("path", ""))
        elif event_type == "summary":
            total_syscalls = ev.get("total_syscalls", 0)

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
    duration_sec: int = 3,
    max_events: int = 50,
    ignore_locale: bool = True,
) -> dict:
    """
    Menyadap event execve serta error openat & connect (ret < 0) menggunakan eBPF
    (syscope_loader) selama duration_sec detik. Membutuhkan hak akses sudo/CAP_BPF.
    """
    if not EBPF_BIN.exists():
        return {"error": f"Binary eBPF loader tidak ditemukan di {EBPF_BIN}"}

    duration_sec = max(1, min(duration_sec, 15))
    cmd = [str(EBPF_BIN), "--errors-only"]
    if pid is not None and pid > 0:
        cmd.extend(["--pid", str(pid)])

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

    if proc.returncode not in (0, -signal.SIGINT) and "password" in stderr.lower():
        return {
            "error": "Akses sudo non-interaktif ditolak. Jalankan 'sudo -v' dulu di terminal atau beri CAP_BPF ke syscope_loader.",
            "stderr": stderr.strip(),
        }

    execve_events = []
    failed_opens = []
    failed_connects = []
    total = 0

    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        event_type = ev.get("event")
        if event_type == "openat":
            path = ev.get("path", "")
            if ignore_locale and "/usr/share/locale/" in path:
                continue
            ret = ev.get("ret", 0)
            failed_opens.append({
                "pid": ev.get("pid"),
                "comm": ev.get("comm"),
                "path": path,
                "ret": ret,
                "errno": ret_to_errno_name(ret),
            })
        elif event_type == "execve":
            execve_events.append({
                "pid": ev.get("pid"),
                "comm": ev.get("comm"),
                "path": ev.get("path", ""),
            })
        elif event_type == "connect":
            ret = ev.get("ret", 0)
            failed_connects.append({
                "pid": ev.get("pid"),
                "comm": ev.get("comm"),
                "daddr": ev.get("daddr"),
                "dport": ev.get("dport"),
                "ret": ret,
                "errno": ret_to_errno_name(ret),
            })
        else:
            continue

        total += 1
        if total >= max_events:
            break

    return {
        "pid_filter": pid,
        "duration_sec": duration_sec,
        "ignore_locale": ignore_locale,
        "total_events": total,
        "execve_events": execve_events,
        "failed_opens": failed_opens,
        "failed_connects": failed_connects,
    }

if __name__ == "__main__":
    mcp.run()
