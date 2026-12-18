#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <bpf/libbpf.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct event {
    uint32_t pid;
    int64_t ret;
    char comm[16];
    char filename[256];
};

static volatile sig_atomic_t running = 1;
static uint32_t filter_pid = 0;   /* 0 = semua PID */
static int filter_errors_only = 0;

static void handle_sigint(int sig) {
    (void)sig;
    running = 0;
}

static void print_json_escaped(const char *s) {
    putchar('"');
    for (const char *p = s; *p; p++) {
        if (*p == '"' || *p == '\\') {
            putchar('\\');
            putchar(*p);
        } else if (*p == '\n') {
            fputs("\\n", stdout);
        } else {
            putchar(*p);
        }
    }
    putchar('"');
}

static int handle_event(void *ctx, void *data, size_t data_sz) {
    (void)ctx;
    if (data_sz < sizeof(struct event)) {
        return 0;
    }

    const struct event *e = data;

    if (filter_pid != 0 && e->pid != filter_pid) {
        return 0;
    }
    if (filter_errors_only && e->ret >= 0) {
        return 0;
    }

    printf("{\"pid\":%u,\"comm\":", e->pid);
    print_json_escaped(e->comm);
    printf(",\"event\":\"openat\",\"path\":");
    print_json_escaped(e->filename);
    printf(",\"ret\":%ld}\n", (long)e->ret);
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            filter_pid = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--errors-only") == 0) {
            filter_errors_only = 1;
        } else {
            fprintf(stderr, "Penggunaan: %s [--pid <pid>] [--errors-only]\n", argv[0]);
            return 1;
        }
    }

    struct bpf_object *obj = NULL;
    struct bpf_program *prog_enter = NULL, *prog_exit = NULL;
    struct bpf_link *link_enter = NULL, *link_exit = NULL;
    struct ring_buffer *rb = NULL;
    int map_fd;

    signal(SIGINT, handle_sigint);
    signal(SIGTERM, handle_sigint);

    obj = bpf_object__open_file("engine/ebpf/openat.bpf.o", NULL);
    if (!obj) {
        fprintf(stderr, "Gagal membuka engine/ebpf/openat.bpf.o\n");
        return 1;
    }

    if (bpf_object__load(obj)) {
        fprintf(stderr, "Gagal memuat eBPF object ke kernel\n");
        goto cleanup;
    }

    prog_enter = bpf_object__find_program_by_name(obj, "handle_openat_enter");
    prog_exit = bpf_object__find_program_by_name(obj, "handle_openat_exit");
    if (!prog_enter || !prog_exit) {
        fprintf(stderr, "Program enter/exit tidak ditemukan\n");
        goto cleanup;
    }

    link_enter = bpf_program__attach(prog_enter);
    link_exit = bpf_program__attach(prog_exit);
    if (!link_enter || !link_exit) {
        fprintf(stderr, "Gagal attach ke tracepoint sys_enter/exit_openat\n");
        goto cleanup;
    }

    map_fd = bpf_object__find_map_fd_by_name(obj, "rb");
    if (map_fd < 0) {
        fprintf(stderr, "Map ringbuf 'rb' tidak ditemukan\n");
        goto cleanup;
    }

    rb = ring_buffer__new(map_fd, handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Gagal membuat ring buffer\n");
        goto cleanup;
    }

    fprintf(stderr, "[syscope-ebpf] Aktif (pid=%u, errors_only=%d). Ctrl+C untuk berhenti...\n",
            filter_pid, filter_errors_only);

    while (running) {
        int err = ring_buffer__poll(rb, 100);
        if (err == -EINTR) {
            break;
        }
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }
    }

cleanup:
    ring_buffer__free(rb);
    bpf_link__destroy(link_exit);
    bpf_link__destroy(link_enter);
    bpf_object__close(obj);
    return 0;
}
