#include <errno.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_PATH_LEN 256
#define MAX_ARGV_LEN 128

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

struct rodata_cfg {
    __u32 target_pid;
    char target_comm[16];
};

static volatile sig_atomic_t exiting = 0;
static bool errors_only = false;

static void sig_handler(int sig) {
    (void)sig;
    exiting = 1;
}

static void print_json_escaped(const char *s) {
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar(c);
        } else if (c == '\n') {
            fputs("\\n", stdout);
        } else if (c == '\r') {
            fputs("\\r", stdout);
        } else if (c == '\t') {
            fputs("\\t", stdout);
        } else if (c >= 0x20) {
            putchar(c);
        }
    }
    putchar('"');
}

static int handle_event(void *ctx, void *data, size_t data_sz) {
    (void)ctx;
    if (data_sz < sizeof(struct event))
        return 0;

    const struct event *e = (const struct event *)data;

    if (errors_only && e->type != EVENT_EXECVE && e->ret >= 0)
        return 0;

    fputs("{\"event\":", stdout);
    if (e->type == EVENT_OPENAT) {
        fputs("\"openat\"", stdout);
    } else if (e->type == EVENT_EXECVE) {
        fputs("\"execve\"", stdout);
    } else if (e->type == EVENT_CONNECT) {
        fputs("\"connect\"", stdout);
    } else if (e->type == EVENT_PTRACE) {
        fputs("\"ptrace\"", stdout);
    } else if (e->type == EVENT_MEMFD_CREATE) {
        fputs("\"memfd_create\"", stdout);
    } else {
        fputs("\"unknown\"", stdout);
    }

    printf(",\"pid\":%u,\"ppid\":%u,\"uid\":%u,\"comm\":", e->pid, e->ppid, e->uid);
    print_json_escaped(e->comm);

    if (e->type == EVENT_OPENAT) {
        fputs(",\"path\":", stdout);
        print_json_escaped(e->path);
        printf(",\"ret\":%lld", (long long)e->ret);
    } else if (e->type == EVENT_EXECVE) {
        fputs(",\"path\":", stdout);
        print_json_escaped(e->path);
        fputs(",\"argv\":", stdout);
        print_json_escaped(e->argv);
    } else if (e->type == EVENT_CONNECT) {
        char ip[INET6_ADDRSTRLEN] = "0.0.0.0";
        inet_ntop(e->family, e->daddr, ip, sizeof(ip));
        printf(",\"family\":\"%s\",\"daddr\":\"%s\",\"dport\":%u,\"ret\":%lld",
               e->family == AF_INET6 ? "ipv6" : "ipv4",
               ip, e->dport, (long long)e->ret);
    } else if (e->type == EVENT_PTRACE) {
        printf(",\"request\":%llu,\"target_pid\":%u",
               (unsigned long long)e->ptrace_req, e->target_pid);
    } else if (e->type == EVENT_MEMFD_CREATE) {
        fputs(",\"name\":", stdout);
        print_json_escaped(e->path);
    }

    puts("}");
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    int exit_code = 1;
    struct rodata_cfg cfg = {};

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--errors-only") == 0) {
            errors_only = true;
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            cfg.target_pid = (__u32)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--comm") == 0 && i + 1 < argc) {
            strncpy(cfg.target_comm, argv[++i], sizeof(cfg.target_comm) - 1);
        }
    }

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    struct bpf_object *obj = bpf_object__open_file("engine/ebpf/syscope.bpf.o", NULL);
    if (!obj) {
        fprintf(stderr, "Failed to open engine/ebpf/syscope.bpf.o\n");
        return 1;
    }

    struct bpf_map *rodata = bpf_object__find_map_by_name(obj, ".rodata");
    if (rodata && (cfg.target_pid > 0 || cfg.target_comm[0] != '\0')) {
        bpf_map__set_initial_value(rodata, &cfg, sizeof(cfg));
    }

    if (bpf_object__load(obj)) {
        fprintf(stderr, "Failed to load BPF object into kernel\n");
        bpf_object__close(obj);
        return 1;
    }

    struct bpf_link *links[16];
    int nlinks = 0;
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        if (nlinks >= 16)
            break;
        struct bpf_link *link = bpf_program__attach(prog);
        if (!link) {
            fprintf(stderr, "Failed to attach program: %s\n", bpf_program__name(prog));
            goto cleanup;
        }
        links[nlinks++] = link;
    }

    int rb_fd = bpf_object__find_map_fd_by_name(obj, "rb");
    if (rb_fd < 0) {
        fprintf(stderr, "Map 'rb' not found\n");
        goto cleanup;
    }

    struct ring_buffer *rb = ring_buffer__new(rb_fd, handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        goto cleanup;
    }

    while (!exiting) {
        int err = ring_buffer__poll(rb, 100);
        if (err == -EINTR)
            break;
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }
    }

    ring_buffer__free(rb);
    exit_code = 0;

cleanup:
    for (int i = 0; i < nlinks; i++)
        bpf_link__destroy(links[i]);
    bpf_object__close(obj);
    return exit_code;
}
