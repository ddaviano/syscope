# syscope

A hybrid Linux syscall & eBPF observability agent built in C11 and Python, exposed to AI agents via MCP (Model Context Protocol).

## Architecture
- `engine/ptrace_tracer.c` — Single-target `ptrace` tracer (no `sudo` required) outputting JSONL.
- `engine/ebpf/syscope.bpf.c` — Kernel-space eBPF CO-RE tracepoints for `openat`, `execve`, and IPv4 `connect`.
- `engine/ebpf/syscope_loader.c` — User-space `libbpf` ring buffer loader emitting structured JSONL.
- `mcp_server/server.py` — Python MCP server exposing `trace_command` and `trace_ebpf_errors` with automatic `errno` translation.

## Build (Fedora)
Dependencies: `clang`, `llvm`, `libbpf-devel`, `elfutils-libelf-devel`, `zlib-devel`, `gcc`, `bpftool`, and Python 3 with `mcp`.

```bash
make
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
