ifeq ($(origin CC),default)
CC := gcc
endif
BPF_CLANG ?= clang
ARCH := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
CFLAGS ?= -O2 -Wall -Wextra
BPF_CFLAGS ?= -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I engine/ebpf -Wno-missing-declarations
BPF_LIBS := -lbpf -lelf -lz

.PHONY: all clean setcap test

all: engine/ptrace_tracer engine/ebpf/syscope.bpf.o engine/ebpf/syscope_loader

engine/ptrace_tracer: engine/ptrace_tracer.c
	$(CC) $(CFLAGS) $< -o $@

engine/ebpf/syscope.bpf.o: engine/ebpf/syscope.bpf.c engine/ebpf/vmlinux.h
	$(BPF_CLANG) $(BPF_CFLAGS) -c $< -o $@

engine/ebpf/syscope_loader: engine/ebpf/syscope_loader.c
	$(CC) $(CFLAGS) $< -o $@ $(BPF_LIBS)

setcap: engine/ebpf/syscope_loader engine/ebpf/syscope.bpf.o
	sudo setcap cap_bpf,cap_perfmon,cap_sys_resource+ep engine/ebpf/syscope_loader

test: all
	python3 tests/smoke.py

clean:
	rm -f engine/ptrace_tracer engine/ebpf/syscope.bpf.o engine/ebpf/syscope_loader

