#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define MAX_PATH_LEN 256
#define MAX_ARGV_LEN 128
#define AF_INET  2
#define AF_INET6 10

enum event_type {
    EVENT_OPENAT       = 1,
    EVENT_EXECVE       = 2,
    EVENT_CONNECT      = 3,
    EVENT_PTRACE       = 4,
    EVENT_MEMFD_CREATE = 5,
};

struct event {
    __u32 type;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 target_pid;
    __u16 family;
    __u16 dport;
    __s64 ret;
    __u64 ptrace_req;
    char comm[16];
    char path[MAX_PATH_LEN];
    char argv[MAX_ARGV_LEN];
    __u8 daddr[16];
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

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct event);
} scratch SEC(".maps");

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

static __always_inline __u32 get_uid(void) {
    return (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
}

static __always_inline struct event *get_scratch(void) {
    __u32 zero = 0;
    struct event *e = bpf_map_lookup_elem(&scratch, &zero);
    if (e)
        __builtin_memset(e, 0, sizeof(*e));
    return e;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;

    char comm[16] = {};
    bpf_get_current_comm(comm, sizeof(comm));
    if (!pass_filter(pid, comm))
        return 0;

    struct event *e = get_scratch();
    if (!e)
        return 0;

    e->type = EVENT_OPENAT;
    e->pid = pid;
    e->ppid = get_ppid();
    e->uid = get_uid();
    __builtin_memcpy(e->comm, comm, sizeof(e->comm));
    bpf_probe_read_user_str(e->path, sizeof(e->path), (const char *)ctx->args[1]);
    bpf_map_update_elem(&inflight, &tid, e, BPF_ANY);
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

    __builtin_memset(out, 0, sizeof(*out));
    out->type = EVENT_EXECVE;
    out->pid = pid;
    out->ppid = get_ppid();
    out->uid = get_uid();
    __builtin_memcpy(out->comm, comm, sizeof(out->comm));
    bpf_probe_read_user_str(out->path, sizeof(out->path), (const char *)ctx->args[0]);

    const char **argv_ptr = (const char **)ctx->args[1];
    __u32 off = 0;
    #pragma unroll
    for (int i = 0; i < 4; i++) {
        const char *argp = NULL;
        if (bpf_probe_read_user(&argp, sizeof(argp), &argv_ptr[i]) < 0 || !argp)
            break;
        if (i > 0 && off < MAX_ARGV_LEN - 1) {
            out->argv[off++] = ' ';
        }
        if (off >= MAX_ARGV_LEN - 1)
            break;
        __u32 rem = MAX_ARGV_LEN - off;
        if (rem > MAX_ARGV_LEN)
            break;
        long n = bpf_probe_read_user_str(&out->argv[off], rem, argp);
        if (n <= 0)
            break;
        off += (__u32)(n - 1);
        if (off >= MAX_ARGV_LEN - 1)
            break;
    }
    out->argv[MAX_ARGV_LEN - 1] = '\0';

    bpf_ringbuf_submit(out, 0);
    return 0;
}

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

    if (family != AF_INET && family != AF_INET6)
        return 0;

    struct event *e = get_scratch();
    if (!e)
        return 0;

    e->type = EVENT_CONNECT;
    e->pid = pid;
    e->ppid = get_ppid();
    e->uid = get_uid();
    e->family = family;
    __builtin_memcpy(e->comm, comm, sizeof(e->comm));

    if (family == AF_INET) {
        struct sockaddr_in sin = {};
        bpf_probe_read_user(&sin, sizeof(sin), addr);
        __builtin_memcpy(e->daddr, &sin.sin_addr.s_addr, 4);
        e->dport = bpf_ntohs(sin.sin_port);
    } else {
        struct sockaddr_in6 sin6 = {};
        bpf_probe_read_user(&sin6, sizeof(sin6), addr);
        __builtin_memcpy(e->daddr, &sin6.sin6_addr, 16);
        e->dport = bpf_ntohs(sin6.sin6_port);
    }

    bpf_map_update_elem(&inflight, &tid, e, BPF_ANY);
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

SEC("tracepoint/syscalls/sys_enter_ptrace")
int handle_enter_ptrace(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    char comm[16] = {};
    bpf_get_current_comm(comm, sizeof(comm));
    if (!pass_filter(pid, comm))
        return 0;

    struct event *out = bpf_ringbuf_reserve(&rb, sizeof(*out), 0);
    if (!out)
        return 0;

    __builtin_memset(out, 0, sizeof(*out));
    out->type = EVENT_PTRACE;
    out->pid = pid;
    out->ppid = get_ppid();
    out->uid = get_uid();
    out->ptrace_req = (__u64)ctx->args[0];
    out->target_pid = (__u32)ctx->args[1];
    __builtin_memcpy(out->comm, comm, sizeof(out->comm));
    bpf_ringbuf_submit(out, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int handle_enter_memfd_create(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    char comm[16] = {};
    bpf_get_current_comm(comm, sizeof(comm));
    if (!pass_filter(pid, comm))
        return 0;

    struct event *out = bpf_ringbuf_reserve(&rb, sizeof(*out), 0);
    if (!out)
        return 0;

    __builtin_memset(out, 0, sizeof(*out));
    out->type = EVENT_MEMFD_CREATE;
    out->pid = pid;
    out->ppid = get_ppid();
    out->uid = get_uid();
    __builtin_memcpy(out->comm, comm, sizeof(out->comm));
    bpf_probe_read_user_str(out->path, sizeof(out->path), (const char *)ctx->args[0]);
    bpf_ringbuf_submit(out, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
