# ebpf_lb

eBPF XDP L4 load balancer and observability engine in C and Go (CO-RE).

## Prerequisites

- Linux with kernel BTF (`/sys/kernel/btf/vmlinux`)
- `clang`, `llvm-strip`, `bpftool`, `libbpf-dev`, `iproute2`, `go`

## Layout

- `bpf/` — XDP eBPF C programs and CO-RE `vmlinux.h`
- `cmd/ebpf_lb/` — Go control plane and metrics reader
- `pkg/` — Maglev hashing, control-plane map sync, and active health checks
