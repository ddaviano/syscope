# syscope

A hybrid Linux syscall & eBPF observability agent built in C11 and Python, exposed to AI agents via MCP (Model Context Protocol).

## Overview

`syscope` combines two complementary tracing engines with a Python MCP server:

- **Single-command `ptrace` tracer** (`engine/ptrace_tracer.c`): Traces a target command without `sudo`, emitting structured JSONL events for `openat`, `execve`, and syscall totals.
- **System-wide eBPF CO-RE tracer** (`engine/ebpf/syscope.bpf.c` + `engine/ebpf/syscope_loader.c`): Attaches to kernel tracepoints for `openat`, `execve` (with `argv` summary), IPv4/IPv6 `connect`, `ptrace`, and `memfd_create` via `libbpf` ring buffers, with kernel-space `--pid` and `--comm` filtering (`.rodata`), `ppid` tracking, and `uid` capture.
- **MCP Server** (`mcp_server/server.py`): Exposes `trace_command`, `trace_ebpf_errors`, `security_watch`, and `query_alerts` to AI clients with automatic `errno` translation, event aggregation, allowlist filtering, SQLite alert history (`data/alerts.db`), and JSON/Markdown report export.

## Project Structure

```text
syscope/
├── engine/
│   ├── ptrace_tracer.c          # Single-target ptrace tracer (JSONL output, no sudo)
│   └── ebpf/
│       ├── syscope.bpf.c        # eBPF CO-RE tracepoints (openat, execve, connect)
│       ├── syscope_loader.c     # libbpf ring-buffer consumer emitting JSONL
│       └── vmlinux.h            # Kernel type definitions for CO-RE
├── mcp_server/
│   ├── server.py                # MCPServer exposing 8 syscope tools
│   ├── db.py                    # SQLite persistence (alerts, allowlist, baseline, collector state)
│   ├── security.py              # Process lineage, 0-100 risk scoring & ptrace guardrails
│   ├── collector.py             # Privilege detection (setcap/sudo), /proc fallback & daemon collector
│   └── analyzer.py              # Standalone CLI wrapper for ptrace_tracer
├── tests/
│   └── smoke.py                 # Stdlib-only smoke tests (no sudo or eBPF required)
├── reports/                     # Generated JSON/Markdown security_watch reports
├── Makefile
└── README.md
```

## Features (v0.5.0)

- **High-risk syscall detection (`ptrace` & `memfd_create`)**: Detects potential process injection/tracing (`sys_enter_ptrace` with `request` and `target_pid`) and fileless execution from RAM (`sys_enter_memfd_create` with `name`).
- **`uid` & `argv` visibility**: Captures `uid` (`bpf_get_current_uid_gid()`) on all eBPF events and an `argv` summary (up to 128 bytes / first 4 arguments) on `execve`, surfaced in `security_watch` alert payloads.
- **SQLite alert history (`data/alerts.db`)**: Automatically persists `security_watch` alerts using stdlib `sqlite3`, queryable via the new `query_alerts` MCP tool without re-running eBPF.
- **Kernel-space `--comm` & `--pid` filtering**: Filters processes directly inside the eBPF program (`.rodata`) before events hit the ring buffer, reducing overhead.
- **IPv4 & IPv6 `connect` tracing**: Captures outbound `AF_INET` and `AF_INET6` connection attempts (`family`, `daddr`, `dport`, `ret`).
- **Parent PID (`ppid`) tracking**: Included in eBPF JSONL events and surfaced in `trace_ebpf_errors` (`execve_events`) and `security_watch` alerts.
- **Noise reduction**: Optional `ignore_locale` filtering for `/usr/share/locale/` lookups and configurable `allowlist` rules in `security_watch`.
- **Report export**: Optional `json` or `md` output written to `reports/security_watch_<timestamp>.<ext>`.

## Prerequisites & Installation

- **OS / Arch**: Linux (`x86_64`)
- **Kernel**: eBPF CO-RE support with BTF enabled (`/sys/kernel/btf/vmlinux`) for `syscope_loader`
- **Python**: Python 3 with `mcp` installed in `.venv`

### 1. System Dependencies

**Fedora:**
```bash
sudo dnf install -y clang llvm libbpf-devel elfutils-libelf-devel zlib-devel gcc bpftool
```

**Ubuntu / Debian:**
```bash
sudo apt-get update
sudo apt-get install -y clang llvm libbpf-dev libelf-dev zlib1g-dev gcc linux-tools-generic
```

### 2. Python Virtual Environment

```bash
python3 -m venv .venv
.venv/bin/pip install mcp
```

### 3. Build & Verify

Compile `engine/ptrace_tracer`, `engine/ebpf/syscope.bpf.o`, and `engine/ebpf/syscope_loader`:

```bash
make
```

Run the smoke tests (uses stdlib only; no `sudo` or eBPF required):

```bash
python3 tests/smoke.py
```

To clean compiled binaries:

```bash
make clean
```

### 4. Privileges for eBPF

`trace_ebpf_errors` and `security_watch` invoke `engine/ebpf/syscope_loader` via `sudo -n`, so refresh your sudo credentials before using eBPF MCP tools (or configure `NOPASSWD` for `syscope_loader`):

```bash
sudo -v
```

*(Optional)* To run `engine/ebpf/syscope_loader` directly from the CLI without `sudo`, grant the required capabilities:

```bash
make setcap
chmod 700 engine/ebpf/syscope_loader
```

## Standalone CLI Usage

You can run the tracers directly without an MCP client:

```bash
# Trace a single command with ptrace (no sudo required)
./engine/ptrace_tracer ls -la

# Or via the standalone Python analyzer wrapper
python3 mcp_server/analyzer.py ls -la

# Stream system-wide eBPF events as JSONL
sudo ./engine/ebpf/syscope_loader

# Filter in kernel space by comm or pid, and only show failed openat/connect + execve
sudo ./engine/ebpf/syscope_loader --errors-only --comm curl
sudo ./engine/ebpf/syscope_loader --pid 1234
```

Example JSONL events emitted by `syscope_loader`:

```json
{"event":"execve","pid":2001,"ppid":1000,"uid":1000,"comm":"bash","path":"/tmp/payload","argv":"/tmp/payload -i"}
{"event":"openat","pid":1002,"ppid":1000,"uid":1000,"comm":"cat","path":"/etc/shadow","ret":-13}
{"event":"connect","pid":2001,"ppid":1000,"uid":1000,"comm":"payload","family":"ipv6","daddr":"2001:db8::1","dport":443,"ret":0}
{"event":"ptrace","pid":3003,"ppid":3001,"uid":0,"comm":"injector","request":16,"target_pid":1234}
{"event":"memfd_create","pid":3002,"ppid":3001,"uid":1000,"comm":"python3","name":"mem_payload"}
```

## MCP Tools Reference

### `trace_command(command, ignore_locale=True)`
Runs `command` (`list[str]`) under `engine/ptrace_tracer` without `sudo`.
- **`command`**: Command and arguments to execute (e.g. `["ls", "-la"]`).
- **`ignore_locale`**: Skip failed `openat` calls under `/usr/share/locale/` (default: `True`).
- **Returns**: `command`, `execve` list, `total_syscalls`, aggregated `failed_opens` (`path`, `ret`, `errno`, `count`), and `target_stderr`.

### `trace_ebpf_errors(pid=None, comm=None, duration_sec=3, max_events=200, ignore_locale=True)`
Runs `syscope_loader --errors-only` for `duration_sec` (clamped to `1..15` seconds) and aggregates `execve`, failed `openat`, and failed IPv4/IPv6 `connect` events by `count`.
- **`pid`**: Optional PID filter applied in kernel space (`--pid`).
- **`comm`**: Optional process name filter applied in kernel space (`--comm`, up to 15 chars).
- **`duration_sec`**: Capture window in seconds (default: `3`, range: `1..15`).
- **`max_events`**: Maximum raw JSONL events to process (default: `200`).
- **`ignore_locale`**: Skip `/usr/share/locale/` `openat` errors (default: `True`).
- **Returns**: `total_raw_events`, `execve_events` (with `ppid` and `count`), `failed_opens`, and `failed_connects` (`family`, `daddr`, `dport`, `ret`, `errno`, `count`).

### `security_watch(duration_sec=5, comm=None, max_events=500, report_format=None, allowlist=None)`
Monitors system-wide eBPF events for `duration_sec` (clamped to `1..15` seconds), persists any detected alerts to `data/alerts.db`, and flags suspicious activity:
- **HIGH** — `execve` from `/tmp/` or `/dev/shm/` (includes `uid` and `argv` when available).
- **HIGH** — Outbound IPv4/IPv6 `connect` from a PID previously seen executing from `/tmp/` or `/dev/shm/`.
- **HIGH** — `memfd_create` (`fileless execution attempt`).
- **HIGH** — `ptrace` by a non-allowlisted process (`process tracing / injection attempt`).
- **MEDIUM** — `openat` matching `SENSITIVE_PATHS` (`/etc/shadow`, `/etc/gshadow`, `/.ssh/`, `/.gnupg/`, `/.aws/credentials`, `/.env`).

Parameters:
- **`duration_sec`**: Capture window in seconds (default: `5`, range: `1..15`).
- **`comm`**: Optional kernel-space process name filter (`--comm`).
- **`max_events`**: Maximum raw JSONL events to scan (default: `500`).
- **`report_format`**: Set to `"json"` or `"md"` to export the result to `reports/security_watch_<timestamp>.<ext>` (returns `report_file`).
- **`allowlist`**: List of `[comm, path_substring]` pairs to suppress expected sensitive-path or `ptrace` accesses (`"*"` matches any `comm`; for `ptrace`, `"ptrace"` is matched as the target). Defaults to `[["curl", "/.ssh/known_hosts"]]`; pass `[]` to disable allowlisting.

### `query_alerts(since_minutes=60, severity=None, comm=None, limit=50)`
Queries persisted `security_watch` / background-collector alerts from `data/alerts.db` without re-running eBPF.
- **`since_minutes`**: Lookback window in minutes (default: `60`, minimum: `1`).
- **`severity`**: Optional severity filter (e.g. `"HIGH"`, `"MEDIUM"`).
- **`comm`**: Optional process name filter (`comm`).
- **`limit`**: Maximum number of alerts to return, newest first (default: `50`, range: `1..500`).
- **Returns**: `since_minutes`, `severity_filter`, `comm_filter`, `count`, and `alerts` (including `risk_score` and `lineage`).

### `guard_command(command, block_sensitive=False, allowlist=None, timeout_sec=15)`
Pre-flight security sandbox using `ptrace_tracer` (no `sudo` required). Audits or blocks (`SIGKILL`) commands that access sensitive files (`/etc/shadow`, `/.ssh/`, `/.aws/credentials`, `/.env`) or execute from `/tmp/` or `/dev/shm/`.
- **`command`**: Command and arguments to run (`list[str]`).
- **`block_sensitive`**: Immediately `SIGKILL` the process group on the first policy violation (default: `False`).
- **`allowlist`**: Optional override list of `[comm, path_substring]`; defaults to persistent SQLite allowlist.
- **`timeout_sec`**: Maximum execution time in seconds (default: `15`, range: `1..60`).

### `manage_allowlist(action="list", comm=None, target=None, reason="", rule_id=None)`
Manage persistent false-positive allowlist rules in `data/alerts.db`.
- **`action`**: `"list"`, `"add"`, or `"remove"`.
- **`comm` / `target`**: Process name and path/target substring (e.g. `comm="gdb"`, `target="ptrace"`).
- **`reason`**: Optional description for the rule.
- **`rule_id`**: Rule ID to delete when `action="remove"`.

### `collector_control(action="status", comm=None)`
Control the continuous 24/7 background eBPF collector daemon that streams alerts and process-lineage baselines into `data/alerts.db`.
- **`action`**: `"status"`, `"start"`, or `"stop"`.
- **`comm`**: Optional kernel-space `--comm` filter when starting the collector.

### `system_health()`
Diagnostics tool reporting binary readiness, kernel BTF availability, privilege mode (`root`, `setcap`, `sudo_nopasswd`, or `unprivileged`), background collector status, persistent allowlist count, and `/proc` fallback readiness.

## MCP Client Configuration

Replace `/path/to/syscope` with the project folder location on your machine.

### 1. Gemini CLI
Add to `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "syscope": {
      "command": "/path/to/syscope/.venv/bin/python",
      "args": ["/path/to/syscope/mcp_server/server.py"]
    }
  }
}
```

### 2. Claude Desktop
Add to `~/.config/Claude/claude_desktop_config.json` (Linux) or `claude_desktop_config.json` in your Claude Desktop configuration directory:

```json
{
  "mcpServers": {
    "syscope": {
      "command": "/path/to/syscope/.venv/bin/python",
      "args": ["/path/to/syscope/mcp_server/server.py"]
    }
  }
}
```

### 3. Cursor
Add to `~/.cursor/mcp.json` (or `.cursor/mcp.json` inside the project):

```json
{
  "mcpServers": {
    "syscope": {
      "command": "/path/to/syscope/.venv/bin/python",
      "args": ["/path/to/syscope/mcp_server/server.py"]
    }
  }
}
```

### 4. VS Code (MCP / GitHub Copilot)
Add to `.vscode/mcp.json`:

```json
{
  "servers": {
    "syscope": {
      "type": "stdio",
      "command": "/path/to/syscope/.venv/bin/python",
      "args": ["/path/to/syscope/mcp_server/server.py"]
    }
  }
}
```

## Troubleshooting

- **`Failed to run syscope_loader via sudo -n. Run sudo -v first.`** — The MCP server runs `syscope_loader` non-interactively with `sudo -n`. Run `sudo -v` in your terminal before starting or invoking eBPF tools.
- **`syscope_loader` exits with code `1` on attach** — Verify that your kernel exposes BTF at `/sys/kernel/btf/vmlinux` and that you have root / `CAP_BPF` privileges.
- **`Tracer binary not found` / `eBPF loader binary not found`** — Run `make` from the repository root to build all C and eBPF binaries.

## LICENSE

MIT.
