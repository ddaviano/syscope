import json
import subprocess
import sys

def trace_command(cmd: list[str]) -> dict:
    proc = subprocess.run(["./engine/ptrace_tracer", *cmd], capture_output=True, text=True)

    events = []
    failed_opens = []
    total_syscalls = 0

    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        events.append(ev)

        if ev.get("event") == "openat" and ev.get("ret", 0) < 0:
            failed_opens.append({
                "path": ev.get("path"),
                "ret": ev.get("ret")
            })
        elif ev.get("event") == "summary":
            total_syscalls = ev.get("total_syscalls", 0)

    return {
        "command": cmd,
        "total_syscalls": total_syscalls,
        "failed_opens": failed_opens,
        "target_stderr": proc.stderr.strip(),
    }

if __name__ == "__main__":
    target = sys.argv[1:]
    if not target:
        print("Penggunaan: python3 mcp_server/analyzer.py <program> [argumen...]", file=sys.stderr)
        sys.exit(1)

    report = trace_command(target)
    print(json.dumps(report, indent=2))

