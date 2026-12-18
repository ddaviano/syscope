# syscope

A hybrid Linux syscall & eBPF observability agent built in C11 and Python, exposed to AI agents via MCP (Model Context Protocol).

## Architecture
- `engine/ptrace_tracer.c` — Single-target `ptrace` tracer (no `sudo` required) outputting JSONL.
- `engine/ebpf/syscope.bpf.c` — Kernel-space eBPF CO-RE tracepoints for `openat`, `execve`, and IPv4/IPv6 `connect`, with kernel-space `--comm` & `--pid` filtering (`.rodata`) and `ppid` tracking.
- `engine/ebpf/syscope_loader.c` — User-space `libbpf` ring buffer loader emitting structured JSONL (exits with code `1` on attach failure).
- `mcp_server/server.py` — Python MCP server exposing `trace_command`, `trace_ebpf_errors`, and `security_watch` with automatic `errno` translation, event aggregation (`count`), `allowlist` filtering, and JSON/Markdown report export.

## Features (v0.4.0)
- **Kernel-space `--comm` & `--pid` filtering**: Filters processes directly inside the eBPF program (`.rodata`) before events hit the ring buffer, reducing overhead.
- **IPv4 & IPv6 `connect` tracing**: Captures outbound `AF_INET` and `AF_INET6` connection attempts (`family`, `daddr`, `dport`, `ret`).
- **Parent PID (`ppid`) tracking**: Included in eBPF JSONL events and surfaced in `trace_ebpf_errors` (`execve_events`) and `security_watch` alerts.
- **MCP Tools**:
  - `trace_command(command, ignore_locale=True)`: Runs a target binary under `ptrace_tracer` without `sudo`.
  - `trace_ebpf_errors(pid=None, comm=None, duration_sec=3, max_events=200, ignore_locale=True)`: Aggregates `execve`, failed `openat`, and failed IPv4/IPv6 `connect` events by `count`.
  - `security_watch(duration_sec=5, comm=None, max_events=500, report_format=None, allowlist=None)`: Detects `execve` from `/tmp` or `/dev/shm`, outbound `connect` from those processes, and sensitive file access (`SENSITIVE_PATHS`). Supports false-positive reduction via `ALLOWLIST` (e.g. `curl` reading `/.ssh/known_hosts`) or a custom `allowlist` parameter, plus optional `report_format="json"|"md"` export to `reports/`.

## Build
### Fedora
Dependencies: `clang`, `llvm`, `libbpf-devel`, `elfutils-libelf-devel`, `zlib-devel`, `gcc`, `bpftool`, and Python 3 with `mcp`.

### Ubuntu / Debian
Dependencies: `clang`, `llvm`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, `gcc`, `linux-tools-generic`, and Python 3 with `mcp`.

```bash
make
```

### Smoke Tests
```bash
python3 tests/smoke.py
```

### Optional: Run eBPF without `sudo`
```bash
make setcap
chmod 700 engine/ebpf/syscope_loader
```

## MCP Client Configuration

Ganti `/path/to/syscope` dengan lokasi folder proyek di mesin kamu.

### 1. Gemini CLI
Tambahkan ke `~/.gemini/settings.json`:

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
Tambahkan ke `~/.config/Claude/claude_desktop_config.json` (Linux) atau `claude_desktop_config.json` di direktori konfigurasi Claude Desktop:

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
Tambahkan ke `~/.cursor/mcp.json` (atau `.cursor/mcp.json` di dalam proyek):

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
Tambahkan ke `.vscode/mcp.json`:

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
