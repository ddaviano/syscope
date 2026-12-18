#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct event {
    u32 pid;
    s64 ret;
    char comm[16];
    char filename[256];
};

struct inflight_val {
    char filename[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, u64);
    __type(value, struct inflight_val);
} inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

SEC("tp/syscalls/sys_enter_openat")
int handle_openat_enter(struct trace_event_raw_sys_enter *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    struct inflight_val val = {};

    const char *filename_ptr = (const char *)ctx->args[1];
    bpf_probe_read_user_str(&val.filename, sizeof(val.filename), filename_ptr);

    bpf_map_update_elem(&inflight, &id, &val, BPF_ANY);
    return 0;
}

SEC("tp/syscalls/sys_exit_openat")
int handle_openat_exit(struct trace_event_raw_sys_exit *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    struct inflight_val *val = bpf_map_lookup_elem(&inflight, &id);
    if (!val) {
        return 0;
    }

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (e) {
        e->pid = id >> 32;
        e->ret = ctx->ret;
        bpf_get_current_comm(&e->comm, sizeof(e->comm));
        __builtin_memcpy(e->filename, val->filename, sizeof(e->filename));
        bpf_ringbuf_submit(e, 0);
    }

    bpf_map_delete_elem(&inflight, &id);
    return 0;
}
