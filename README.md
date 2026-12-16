# ebpf_lb

`ebpf_lb` is a Layer 4 load balancer and TCP monitor written in C and Go using Linux eBPF and XDP.

I built this to move the load balancing hot path directly into the Linux kernel instead of routing every packet through iptables or a user space proxy. It handles incoming packets at the network driver hook before Linux allocates `sk_buff` structures, spreads traffic across backends using Maglev consistent hashing, and tracks TCP health from kernel tracepoints without needing sidecars.

## How it works

In a regular Linux setup, every incoming packet travels through the full kernel networking stack and often up into user space just to pick a backend and send it back out. That adds latency and burns CPU.

Here is how `ebpf_lb` handles a packet instead:

### 1. Packet routing at XDP
When a packet arrives on the interface, the C program in `bpf/xdp_lb.c` parses the Ethernet, VLAN, IPv4, and TCP or UDP headers with verifier bounds checks. If the destination matches a configured Virtual IP in `vip_map`, the kernel rewrites the headers, updates IP and TCP checksums incrementally using RFC 1624 math, and forwards the packet straight out of the target interface using a `DEVMAP` redirect.

### 2. Connection tracking and Maglev hashing
Active TCP connections are stored in an LRU hash map called `conntrack_map`. Once a flow is established, it sticks to the same backend even if other backends join or leave the pool.

For brand new connections, the load balancer looks up a backend from a Google Maglev table of 65,537 slots. If a backend goes down, only the traffic mapped to that backend moves while healthy backends keep their existing flows.

To avoid packets reading a half-written table during updates, the Go control plane keeps two maps named `maglev_A` and `maglev_B`. It writes the full updated table into the inactive map using `BatchUpdate` and then flips a single index in `active_table_idx`.

### 3. NAT mode and DSR mode
You can run the load balancer in two modes depending on your network layout:

In NAT mode, the load balancer rewrites the destination IP and port to the chosen backend and saves the client info in `reverse_map`. When the backend replies, XDP intercepts the return packet and rewrites the source back to the VIP before sending it to the client.

In DSR mode, the load balancer does not touch the inner IP or TCP headers at all. It uses `bpf_xdp_adjust_head` to prepend a 20 byte outer IPIP header and sends the packet to the backend. The backend decapsulates the outer header on `tunl0` and sends the response straight back to the client, completely bypassing the load balancer on the return path.

### 4. Health checks and kernel observability
A Go worker polls `/health` on each backend. Three failed checks mark a backend unhealthy in `backend_health` and trigger an atomic Maglev table swap. Two successful checks bring it back into rotation.

Alongside the load balancer, `bpf/obs_trace.c` attaches to two Linux tracepoints: `tcp_retransmit_skb` and `inet_sock_set_state`. It detects TCP retransmissions and calculates handshake latency from `SYN_SENT` to `ESTABLISHED` in nanoseconds. Events stream into Go over an eBPF RingBuffer and are exposed at `/metrics` for Prometheus.

## Architecture

```mermaid
flowchart TB
    Client["Client"] --> NIC["Ingress Interface XDP"]
    NIC --> XDP["xdp_lb in C"]
    XDP --> CT["conntrack_map"]
    CT --> Maglev["maglev_A or maglev_B"]
    Maglev --> Mode{"lb mode"}
    Mode -->|"nat"| DNAT["Rewrite IP and Port + reverse_map"]
    Mode -->|"dsr"| IPIP["Add 20B IPIP Header"]
    DNAT --> Out["tx_ports DEVMAP Redirect"]
    IPIP --> Out
    Out --> Backends["Backends"]

    Backends -.-> Trace["obs_trace TCP Tracepoints"]
    Trace --> RingBuf[("eBPF RingBuffer")]
    XDP --- Maps[("vip, backend, health, per-CPU stats maps")]

    Maps <--> GoCP["Go Control Plane"]
    RingBuf --> Obs["RingBuffer Reader and Prometheus"]
    GoCP --> API["HTTP API and /metrics on :9090"]
    Obs --> API
```

The C side in `bpf/` stays minimal and runs inside the kernel with lock-free per-CPU counters and explicit struct padding verified by `_Static_assert`. The Go side handles loading the eBPF objects via `bpf2go`, running health checks, swapping Maglev tables, serving the admin HTTP API, and reloading config on `SIGHUP`.

## Benchmarks

I benchmarked `ebpf_lb` against Linux `iptables` DNAT on my Linux machine running kernel `7.0.0-44-generic` with 12 CPUs. The test ran 3 HTTP backends across network namespaces connected by `veth` pairs with 32 concurrent workers for 10 seconds per mode.

| Mode | HTTP RPS | p50 Latency | p95 Latency | p99 Latency | Control CPU | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| ebpf_lb XDP NAT | 101,307.1 | 0.235 ms | 0.850 ms | 1.402 ms | 0.10% | 0 |
| ebpf_lb XDP DSR | 98,506.9 | 0.233 ms | 0.900 ms | 1.517 ms | 0.20% | 0 |
| iptables DNAT | 88,047.5 | 0.295 ms | 0.889 ms | 1.453 ms | kernel softirq | 0 |

XDP NAT pushed about 15% more requests per second than iptables and cut median latency by 20% with zero failed requests across more than a million requests.

One interesting detail from the numbers is why DSR was slightly slower than NAT in this local test. The test server returned tiny 22 byte JSON responses on a single machine, so the extra work of adding an IPIP header, decapsulating on `tunl0`, and crossing a virtual bridge all ran on the same CPU. On a real multi-host network serving larger responses, DSR saves most of the egress bandwidth on the load balancer.

```mermaid
xychart-beta
    title "HTTP Throughput in Requests per Second"
    x-axis ["ebpf_lb NAT", "ebpf_lb DSR", "iptables DNAT"]
    y-axis "RPS" 80000 --> 105000
    bar [101307, 98507, 88048]
```

```mermaid
xychart-beta
    title "Median p50 Latency in ms"
    x-axis ["ebpf_lb DSR", "ebpf_lb NAT", "iptables DNAT"]
    y-axis "ms" 0.15 --> 0.32
    bar [0.233, 0.235, 0.295]
```

### Kernel and memory footprint

While running under the 100k+ RPS load above, I checked the compiled BPF programs with `bpftool` and the Go control plane heap with `pprof`:

| Component | Measured Footprint |
| :--- | :--- |
| `xdp_lb` | 1,480 BPF instructions, 12,176 bytes translated, 6,869 bytes JIT machine code |
| `trace_tcp_retransmit` | 65 BPF instructions, 544 bytes translated, 317 bytes JIT machine code |
| `trace_inet_sock_set_state` | 110 BPF instructions, 928 bytes translated, 527 bytes JIT machine code |
| Go control plane | 14.9 MB live heap, 16.8 MB heap in use, 7 GC cycles during the run |

## Requirements and usage

You need Linux with kernel BTF enabled at `/sys/kernel/btf/vmlinux`, along with `clang`, `llvm-strip`, `bpftool`, `libbpf-dev`, and Go. If you want to test DSR mode, the `ipip` kernel module also needs to be loaded.

```bash
# Compile the C eBPF programs and build the Go binary
make build

# Run C/Go struct layout checks
go test -race -v ./...

# Start in NAT mode
sudo ./bin/ebpf_lb -iface eth0 -config config.yaml -lb-mode nat

# Start in DSR mode with pprof enabled
sudo ./bin/ebpf_lb -iface eth0 -config config.yaml -lb-mode dsr -pprof-addr 127.0.0.1:6060
```

### Flags

- `-iface`: ingress interface name where XDP attaches, defaults to `veth-lb-c`
- `-mode`: XDP attach mode, accepts `best-effort`, `native`, or `generic`
- `-lb-mode`: forwarding mode, accepts `nat` or `dsr`
- `-config`: path to the YAML file describing VIPs and backends
- `-admin-addr`: listen address for the admin API and Prometheus metrics, defaults to `:9090`
- `-obs` and `-obs-json`: toggle the kernel TCP tracepoint observer and live JSON printing
- `-pprof-addr`: optional address to expose Go `pprof` endpoints like `127.0.0.1:6060`

### Admin API and metrics

The HTTP server on `:9090` exposes a few operational endpoints:

- `GET /metrics` serves Prometheus metrics for XDP packet and byte counts, backend health, conntrack states, active Maglev table, TCP retransmissions, handshake latency histogram, and dropped RingBuffer events
- `GET /v1/health` returns the current LB mode, active Maglev table, and health status of each backend
- `GET`, `POST`, and `DELETE /v1/vips` let you inspect or update VIP entries without restarting
- `GET` and `POST /v1/backends` let you list or add backends live and trigger an atomic Maglev swap
- `GET /v1/conntrack/stats` shows active entries in `conntrack_map` grouped by TCP state
- `POST /v1/reload` reloads the YAML config from disk with zero dropped connections, and sending `SIGHUP` to the process does the same thing

## Code structure

```text
bpf/
  headers/vmlinux.h        kernel BTF types for CO-RE builds
  xdp_lb.c                 XDP packet parsing, NAT, DSR, Maglev, conntrack
  obs_trace.c              TCP retransmit and handshake latency tracepoints
cmd/ebpf_lb/
  main.go                  binary entrypoint, XDP attach/detach, SIGHUP reload, pprof
  admin.go                 admin HTTP handlers and Prometheus /metrics route
  config.go                YAML config parser and kernel map loader
  maps.go                  Go struct definitions matching the C map layouts
  metrics.go               per-CPU XDP counter reader
  gen.go                   bpf2go directive for xdp_lb.c
pkg/
  maglev/maglev.go         Maglev consistent hashing table builder
  controlplane/maglev.go   BatchUpdate writer and atomic A/B table flipper
  health/checker.go        concurrent HTTP health checker with hysteresis
  metrics/                 obs_trace loader, RingBuffer consumer, Prometheus formatter
Makefile
```
