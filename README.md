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

## MCP Client Configuration (Gemini CLI)
Add to `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "syscope": {
      "command": "/home/matcha/vscode/syscope/.venv/bin/python",
      "args": ["/home/matcha/vscode/syscope/mcp_server/server.py"]
    }
  }
}
```
