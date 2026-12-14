# ebpf_lb

eBPF XDP L4 load balancer and observability engine in C and Go (CO-RE).

## Prerequisites

- Linux with kernel BTF (`/sys/kernel/btf/vmlinux`)
- `clang`, `llvm-strip`, `bpftool`, `libbpf-dev`, `iproute2`, `go`

## Layout

- `bpf/` — XDP eBPF C programs and CO-RE `vmlinux.h`
- `cmd/ebpf_lb/` — Go control plane, metrics reader, and `BPF_PROG_TEST_RUN` tests
- `cmd/echo-server/` — Test HTTP backend for the virtual lab
- `scripts/` — `ip netns` + `veth` lab setup and teardown
