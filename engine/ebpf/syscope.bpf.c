#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define MAX_PATH_LEN 256
#define AF_INET 2

enum event_type {
    EVENT_OPENAT = 1,
    EVENT_EXECVE = 2,
    EVENT_CONNECT = 3,
};

struct event {
    __u32 type;
    __u32 pid;
    __s64 ret;
    char comm[16];
    char path[MAX_PATH_LEN];
    __u32 daddr;   /* IPv4 tujuan (network byte order) untuk connect */
    __u16 dport;   /* Port tujuan (host byte order) untuk connect */
};

struct inflight_open {
    char path[MAX_PATH_LEN];
};

struct inflight_connect {
    __u32 daddr;
    __u16 dport;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, struct inflight_open);
} open_inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, struct inflight_connect);
} conn_inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

/* --- Filter Opsional dari User-space (.rodata) --- */
const volatile __u32 target_pid = 0;

static __always_inline bool pass_pid_filter(__u32 pid) {
    if (target_pid == 0)
        return true;
    return pid == target_pid;
}

/* ==================== 1. OPENAT ==================== */
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    if (!pass_pid_filter(pid))
        return 0;

    const char *filename = (const char *)ctx->args[1];
    struct inflight_open data = {};
    bpf_probe_read_user_str(data.path, sizeof(data.path), filename);
    bpf_map_update_elem(&open_inflight, &pid_tgid, &data, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat")
int handle_exit_openat(struct trace_event_raw_sys_exit *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct inflight_open *data = bpf_map_lookup_elem(&open_inflight, &pid_tgid);
    if (!data)
        return 0;

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) {
        bpf_map_delete_elem(&open_inflight, &pid_tgid);
        return 0;
    }

    e->type = EVENT_OPENAT;
    e->pid = pid_tgid >> 32;
    e->ret = ctx->ret;
    e->daddr = 0;
    e->dport = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    __builtin_memcpy(e->path, data->path, sizeof(e->path));

    bpf_ringbuf_submit(e, 0);
    bpf_map_delete_elem(&open_inflight, &pid_tgid);
    return 0;
}

/* ==================== 2. EXECVE ==================== */
SEC("tracepoint/syscalls/sys_enter_execve")
int handle_enter_execve(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    if (!pass_pid_filter(pid))
        return 0;

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return 0;

    const char *filename = (const char *)ctx->args[0];
    e->type = EVENT_EXECVE;
    e->pid = pid;
    e->ret = 0;
    e->daddr = 0;
    e->dport = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_probe_read_user_str(e->path, sizeof(e->path), filename);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* ==================== 3. CONNECT (IPv4) ==================== */
SEC("tracepoint/syscalls/sys_enter_connect")
int handle_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    if (!pass_pid_filter(pid))
        return 0;

    struct sockaddr *addr = (struct sockaddr *)ctx->args[1];
    if (!addr)
        return 0;

    __u16 family = 0;
    bpf_probe_read_user(&family, sizeof(family), &addr->sa_family);
    if (family != AF_INET)
        return 0;

    struct sockaddr_in sin = {};
    bpf_probe_read_user(&sin, sizeof(sin), addr);

    struct inflight_connect data = {};
    data.daddr = sin.sin_addr.s_addr;
    data.dport = bpf_ntohs(sin.sin_port);
    bpf_map_update_elem(&conn_inflight, &pid_tgid, &data, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_connect")
int handle_exit_connect(struct trace_event_raw_sys_exit *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct inflight_connect *data = bpf_map_lookup_elem(&conn_inflight, &pid_tgid);
    if (!data)
        return 0;

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) {
        bpf_map_delete_elem(&conn_inflight, &pid_tgid);
        return 0;
    }

    e->type = EVENT_CONNECT;
    e->pid = pid_tgid >> 32;
    e->ret = ctx->ret;
    e->daddr = data->daddr;
    e->dport = data->dport;
    e->path[0] = '\0';
    bpf_get_current_comm(e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    bpf_map_delete_elem(&conn_inflight, &pid_tgid);
    return 0;
}
