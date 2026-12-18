#include <stddef.h>
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static void read_child_string(pid_t pid, unsigned long addr, char *out, size_t max_len) {
    if (!out || max_len == 0) return;
    out[0] = '\0';
    if (addr == 0) return;

    size_t offset = 0;

    while(offset + sizeof(long) < max_len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + offset, NULL);
        if (word == -1 && errno != 0) break;
        memcpy(out + offset, &word, sizeof(long));
        for (size_t i = 0;i < sizeof(long);i++) {
            if (((char *)&word)[i] == '\0') return;
        }
        offset += sizeof(long);
    }
    out[max_len - 1] = '\0';
}

static void print_json_escaped(const char *s) {
    putchar('"');
    for (const char *p = s;*p;p++){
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

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Penggunaan: %s <program> [argumen...]\n", argv[0]);
        return 1;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }

    if (child == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("ptrace(TRACEME)");
            _exit(1);
        }
        raise(SIGSTOP);
        execvp(argv[1], &argv[1]);
        perror("execvp");
        _exit(1);
    }

    int status = 0;
    if (waitpid(child, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }

    if (ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_TRACESYSGOOD) < 0) {
        perror("ptrace(SETOPTIONS)");
        return 1;
    }

    int in_syscall = 0;
    long pending_sysno = -1;
    char pending_path[256] = {0};
    unsigned long total_syscalls = 0;

    while (1) {
        if (ptrace(PTRACE_SYSCALL, child, 0, 0) < 0) {
            break;
        }
        if (waitpid(child, &status, 0) < 0) {
            break;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            break;
        }

        if (WIFSTOPPED(status) && WSTOPSIG(status) == (SIGTRAP | 0x80)) {
            struct user_regs_struct regs;
            if (ptrace(PTRACE_GETREGS, child, 0, &regs) < 0) {
                break;
            }

            if (!in_syscall) {
                in_syscall = 1;
                total_syscalls++;

                long sysno = (long)regs.orig_rax;
                if (sysno == SYS_openat) {
                    pending_sysno = SYS_openat;
                    read_child_string(child, (unsigned long)regs.rsi, pending_path,
                                      sizeof(pending_path));
                } else if (sysno == SYS_execve) {
                    char path[256];
                    read_child_string(child, (unsigned long)regs.rdi, path,
                                      sizeof(path));
                    printf("{\"pid\":%d,\"event\":\"execve\",\"path\":", child);
                    print_json_escaped(path);
                    printf("}\n");
                }
            } else {
                in_syscall = 0;
                long ret = (long)regs.rax;

                if (pending_sysno == SYS_openat) {
                    printf("{\"pid\":%d,\"event\":\"openat\",\"path\":", child);
                    print_json_escaped(pending_path);
                    printf(",\"ret\":%ld}\n", ret);
                    pending_sysno = -1;
                }
            }
        }
    }

    printf("{\"pid\":%d,\"event\":\"summary\",\"total_syscalls\":%lu}\n", child,
           total_syscalls);
    return 0;
}
