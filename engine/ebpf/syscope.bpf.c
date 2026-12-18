#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define MAX_PATH_LEN 256
#define AF_INET  2
#define AF_INET6 10

enum event_type {
    EVENT_OPENAT  = 1,
    EVENT_EXECVE  = 2,
    EVENT_CONNECT = 3,
};

struct event {
    __u32 type;
    __u32 pid;
    __u32 ppid;
    __u16 family;
    __u16 dport;
    __s64 ret;
    char comm[16];
    char path[MAX_PATH_LEN];
    __u8 daddr[16]; // IPv4 di 4 byte pertama, IPv6 penuh 16 byte
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct event);
} inflight SEC(".maps");

const volatile __u32 target_pid = 0;
const volatile char target_comm[16] = {};

static __always_inline bool pass_filter(__u32 pid, const char *comm) {
    if (target_pid > 0 && pid != target_pid)
        return false;
    if (target_comm[0] != '\0') {
        #pragma unroll
        for (int i = 0; i < 16; i++) {
            if (comm[i] != target_comm[i])
                return false;
            if (target_comm[i] == '\0')
                break;
        }
    }
    return true;
}

static __always_inline __u32 get_ppid(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    return BPF_CORE_READ(task, real_parent, tgid);
}

/* ---------- openat ---------- */
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;

    char comm[16] = {};
    bpf_get_current_comm(comm, sizeof(comm));
    if (!pass_filter(pid, comm))
        return 0;

    struct event e = {};
    e.type = EVENT_OPENAT;
    e.pid = pid;
    e.ppid = get_ppid();
    __builtin_memcpy(e.comm, comm, sizeof(e.comm));
    bpf_probe_read_user_str(e.path, sizeof(e.path), (const char *)ctx->args[1]);
    bpf_map_update_elem(&inflight, &tid, &e, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat")
int handle_exit_openat(struct trace_event_raw_sys_exit *ctx) {
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct event *e = bpf_map_lookup_elem(&inflight, &tid);
    if (!e)
        return 0;

    struct event *out = bpf_ringbuf_reserve(&rb, sizeof(*out), 0);
    if (out) {
        __builtin_memcpy(out, e, sizeof(*out));
        out->ret = ctx->ret;
        bpf_ringbuf_submit(out, 0);
    }
    bpf_map_delete_elem(&inflight, &tid);
    return 0;
}

/* ---------- execve ---------- */
SEC("tracepoint/syscalls/sys_enter_execve")
int handle_enter_execve(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    char comm[16] = {};
    bpf_get_current_comm(comm, sizeof(comm));
    if (!pass_filter(pid, comm))
        return 0;

    struct event *out = bpf_ringbuf_reserve(&rb, sizeof(*out), 0);
    if (!out)
        return 0;

    out->type = EVENT_EXECVE;
    out->pid = pid;
    out->ppid = get_ppid();
    out->family = 0;
    out->dport = 0;
    out->ret = 0;
    __builtin_memcpy(out->comm, comm, sizeof(out->comm));
    bpf_probe_read_user_str(out->path, sizeof(out->path), (const char *)ctx->args[0]);
    bpf_ringbuf_submit(out, 0);
    return 0;
}

/* ---------- connect (IPv4 & IPv6) ---------- */
SEC("tracepoint/syscalls/sys_enter_connect")
int handle_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;

    char comm[16] = {};
    bpf_get_current_comm(comm, sizeof(comm));
    if (!pass_filter(pid, comm))
        return 0;

    struct sockaddr *addr = (struct sockaddr *)ctx->args[1];
    __u16 family = 0;
    bpf_probe_read_user(&family, sizeof(family), &addr->sa_family);

    struct event e = {};
    e.type = EVENT_CONNECT;
    e.pid = pid;
    e.ppid = get_ppid();
    e.family = family;
    __builtin_memcpy(e.comm, comm, sizeof(e.comm));

    if (family == AF_INET) {
        struct sockaddr_in sin = {};
        bpf_probe_read_user(&sin, sizeof(sin), addr);
        __builtin_memcpy(e.daddr, &sin.sin_addr.s_addr, 4);
        e.dport = bpf_ntohs(sin.sin_port);
    } else if (family == AF_INET6) {
        struct sockaddr_in6 sin6 = {};
        bpf_probe_read_user(&sin6, sizeof(sin6), addr);
        __builtin_memcpy(e.daddr, &sin6.sin6_addr, 16);
        e.dport = bpf_ntohs(sin6.sin6_port);
    } else {
        return 0;
    }

    bpf_map_update_elem(&inflight, &tid, &e, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_connect")
int handle_exit_connect(struct trace_event_raw_sys_exit *ctx) {
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct event *e = bpf_map_lookup_elem(&inflight, &tid);
    if (!e || e->type != EVENT_CONNECT)
        return 0;

    struct event *out = bpf_ringbuf_reserve(&rb, sizeof(*out), 0);
    if (out) {
        __builtin_memcpy(out, e, sizeof(*out));
        out->ret = ctx->ret;
        bpf_ringbuf_submit(out, 0);
    }
    bpf_map_delete_elem(&inflight, &tid);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
