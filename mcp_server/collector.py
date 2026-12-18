"""Privilege detection, eBPF command builder, /proc fallback, and background collector daemon."""

import argparse
import os
import selectors
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from mcp_server import db, security

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_TRACER_BIN = ROOT_DIR / "engine" / "ptrace_tracer"
DEFAULT_EBPF_BIN = ROOT_DIR / "engine" / "ebpf" / "syscope_loader"
BTF_PATH = Path("/sys/kernel/btf/vmlinux")
COLLECTOR_LOG = ROOT_DIR / "data" / "collector.log"


def _has_bpf_caps(ebpf_bin: Path) -> bool:
    """Return True if ebpf_bin has file capabilities (security.capability xattr) set."""
    if not ebpf_bin.exists():
        return False
    if hasattr(os, "getxattr"):
        try:
            xattr_val = os.getxattr(str(ebpf_bin), "security.capability")
            return len(xattr_val) > 0
        except OSError:
            return False
    return False


def _has_sudo_nopasswd() -> bool:
    """Return True if non-interactive sudo is currently cached/configured."""
    sudo = shutil.which("sudo")
    if not sudo:
        return False
    try:
        res = subprocess.run([sudo, "-n", "true"], capture_output=True, timeout=2)
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def probe_capabilities(
    ebpf_bin: Path = DEFAULT_EBPF_BIN,
    tracer_bin: Path = DEFAULT_TRACER_BIN,
) -> dict:
    """Inspect binary, kernel BTF, and privilege readiness for syscope."""
    is_root = os.geteuid() == 0
    has_caps = _has_bpf_caps(ebpf_bin)
    has_sudo = False if (is_root or has_caps) else _has_sudo_nopasswd()
    btf_ready = BTF_PATH.exists()
    ebpf_bin_ready = ebpf_bin.exists()
    tracer_bin_ready = tracer_bin.exists()

    if ebpf_bin_ready and btf_ready and (is_root or has_caps):
        ebpf_mode = "direct"
    elif ebpf_bin_ready and btf_ready and has_sudo:
        ebpf_mode = "sudo"
    else:
        ebpf_mode = "unavailable"

    if is_root:
        priv_mode = "root"
    elif has_caps:
        priv_mode = "setcap"
    elif has_sudo:
        priv_mode = "sudo_nopasswd"
    else:
        priv_mode = "unprivileged"

    return {
        "tracer_ready": tracer_bin_ready,
        "ebpf_binary_ready": ebpf_bin_ready,
        "btf_ready": btf_ready,
        "privilege_mode": priv_mode,
        "ebpf_mode": ebpf_mode,
        "fallback_mode": "ptrace_and_proc" if ebpf_mode == "unavailable" else "none",
    }


def build_ebpf_command(
    ebpf_bin: Path = DEFAULT_EBPF_BIN,
    extra_args: list[str] | None = None,
) -> list[str]:
    """Build syscope_loader command, preferring direct capability execution over sudo -n."""
    args = extra_args or []
    if os.geteuid() == 0 or _has_bpf_caps(ebpf_bin):
        return [str(ebpf_bin), *args]
    return ["sudo", "-n", str(ebpf_bin), *args]


def proc_snapshot_fallback(limit: int = 30) -> list[dict]:
    """Read-only /proc fallback listing active processes when eBPF is unavailable."""
    procs: list[dict] = []
    proc_root = Path("/proc")
    if not proc_root.exists():
        return procs

    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            comm = (entry / "comm").read_text(errors="replace").strip()
            status_text = (entry / "status").read_text(errors="replace")
            ppid = 0
            uid = None
            for line in status_text.splitlines():
                if line.startswith("PPid:"):
                    ppid = int(line.split(":", 1)[1].strip())
                elif line.startswith("Uid:"):
                    uid = int(line.split(":", 1)[1].split()[0])
            procs.append({"pid": pid, "ppid": ppid, "uid": uid, "comm": comm})
        except (OSError, ValueError, IndexError):
            continue
        if len(procs) >= limit:
            break
    return procs


def _pid_alive(pid: int | None) -> bool:
    if pid is None or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def get_collector_health(db_path: Path | None = None) -> dict:
    """Return accurate collector state, reconciling stale PIDs if needed."""
    state = db.get_collector_state(db_path)
    if state["status"] == "running" and not _pid_alive(state.get("pid")):
        db.update_collector_state(
            status="stopped",
            pid=None,
            last_error=state.get("last_error") or "Collector process exited unexpectedly",
            db_path=db_path,
        )
        state = db.get_collector_state(db_path)
    return state


def start_collector(
    comm: str | None = None,
    ebpf_bin: Path = DEFAULT_EBPF_BIN,
    db_path: Path | None = None,
) -> dict:
    """Start the background eBPF collector daemon if not already running."""
    current = get_collector_health(db_path)
    if current["status"] == "running":
        return {"status": "already_running", "collector": current}

    caps = probe_capabilities(ebpf_bin=ebpf_bin)
    if caps["ebpf_mode"] == "unavailable":
        return {
            "error": "Cannot start background collector: eBPF is unavailable.",
            "capabilities": caps,
            "hint": "Ensure /sys/kernel/btf/vmlinux exists, run `make`, and run `make setcap` or `sudo -v`.",
        }

    COLLECTOR_LOG.parent.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-m", "mcp_server.collector", "--daemon"]
    if comm:
        cmd.extend(["--comm", comm])
    if db_path is not None:
        cmd.extend(["--db", str(db_path)])

    log_fh = open(COLLECTOR_LOG, "a", encoding="utf-8")
    proc = subprocess.Popen(
        cmd,
        stdout=log_fh,
        stderr=log_fh,
        stdin=subprocess.DEVNULL,
        cwd=str(ROOT_DIR),
        start_new_session=True,
    )
    log_fh.close()

    time.sleep(0.4)
    state = get_collector_health(db_path)
    if proc.poll() is not None:
        return {
            "error": "Background collector exited immediately on startup.",
            "collector": state,
            "log_file": str(COLLECTOR_LOG),
        }

    return {
        "status": "started",
        "pid": proc.pid,
        "collector": state,
        "log_file": str(COLLECTOR_LOG),
    }


def stop_collector(db_path: Path | None = None) -> dict:
    """Stop the running background collector daemon."""
    state = get_collector_health(db_path)
    pid = state.get("pid")
    if state["status"] != "running" or not _pid_alive(pid):
        db.update_collector_state(status="stopped", pid=None, db_path=db_path)
        return {"status": "already_stopped", "collector": get_collector_health(db_path)}

    assert pid is not None
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as exc:
        return {"error": f"Failed to signal collector pid {pid}: {exc}"}

    for _ in range(30):
        if not _pid_alive(pid):
            break
        time.sleep(0.1)

    if _pid_alive(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass

    db.update_collector_state(status="stopped", pid=None, db_path=db_path)
    return {"status": "stopped", "collector": get_collector_health(db_path)}


def run_daemon_loop(
    comm: str | None = None,
    ebpf_bin: Path = DEFAULT_EBPF_BIN,
    db_path: Path | None = None,
) -> int:
    """Main loop for the background eBPF security collector."""
    running = True

    def _stop(_sig: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    extra = ["--comm", comm] if comm else []
    cmd = build_ebpf_command(ebpf_bin, extra)
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(ROOT_DIR),
    )

    started_at = db._utc_now()
    db.update_collector_state(
        status="running",
        pid=os.getpid(),
        comm_filter=comm,
        started_at=started_at,
        last_error="",
        db_path=db_path,
    )

    sel = selectors.DefaultSelector()
    assert proc.stdout is not None
    sel.register(proc.stdout, selectors.EVENT_READ)

    buffer: list[str] = []
    last_flush = time.monotonic()

    try:
        while running:
            if proc.poll() is not None:
                err = proc.stderr.read().strip() if proc.stderr else ""
                db.update_collector_state(
                    status="stopped",
                    pid=None,
                    last_error=err or f"syscope_loader exited with code {proc.returncode}",
                    db_path=db_path,
                )
                return 1

            events = sel.select(timeout=1.0)
            for key, _ in events:
                line = key.fileobj.readline()
                if line:
                    buffer.append(line)

            now = time.monotonic()
            if buffer and (len(buffer) >= 50 or now - last_flush >= 1.5):
                allowlist = db.get_allowlist_pairs(db_path)
                known_edges = db.get_known_edges(db_path)
                alerts, scanned, edges = security.analyze_security_events_with_context(
                    buffer,
                    max_events=len(buffer),
                    allowlist=allowlist,
                    known_edges=known_edges,
                    resolve_proc=True,
                )
                saved = db.save_alerts(alerts, db_path=db_path)
                db.record_baseline_edges(edges, db_path=db_path)
                db.update_collector_state(
                    status="running",
                    pid=os.getpid(),
                    events_delta=scanned,
                    alerts_delta=saved,
                    db_path=db_path,
                )
                buffer.clear()
                last_flush = now
            elif now - last_flush >= 5.0:
                db.update_collector_state(
                    status="running",
                    pid=os.getpid(),
                    db_path=db_path,
                )
                last_flush = now
    finally:
        sel.close()
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        db.update_collector_state(status="stopped", pid=None, db_path=db_path)

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="syscope background eBPF collector")
    parser.add_argument("--daemon", action="store_true", help="Run collector loop")
    parser.add_argument("--comm", default=None, help="Optional comm filter")
    parser.add_argument("--db", default=None, help="Optional SQLite DB path")
    args = parser.parse_args()
    if args.daemon:
        db_p = Path(args.db) if args.db else None
        sys.exit(run_daemon_loop(comm=args.comm, db_path=db_p))


if __name__ == "__main__":
    main()
