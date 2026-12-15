package metrics

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"sync"
)

var handshakeBuckets = []float64{
	0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0,
}

type ActionStat struct {
	Action string
	Packets uint64
	Bytes uint64
}

type BackendHealthStat struct {
	ID uint32
	Name string
	Healthy bool
}

type ScrapeSnapshot struct {
	Actions []ActionStat
	Backends []BackendHealthStat
	ConntrackByState map[string]int
	ActiveTableIdx uint32
	KernelDropped uint64
	UserspaceDropped uint64
}

type PromCollector struct {
	mu sync.Mutex
	retransByBackend map[string]uint64
	handshakeBuckets []uint64
	handshakeCount uint64
	handshakeSumSec float64
}

func NewPromCollector() *PromCollector {
	return &PromCollector{
		retransByBackend: make(map[string]uint64),
		handshakeBuckets: make([]uint64, len(handshakeBuckets)),
	}
}

func (p *PromCollector) RecordEvent(ev NetEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch ev.EventType {
	case "tcp_retransmit":
		label := "unknown"
		if ev.BackendID >= 0 {
			label = strconv.Itoa(ev.BackendID)
		}
		p.retransByBackend[label]++
	case "tcp_handshake":
		sec := float64(ev.LatencyNS) / 1e9
		p.handshakeCount++
		p.handshakeSumSec += sec
		for i, bound := range handshakeBuckets {
			if sec <= bound {
				p.handshakeBuckets[i]++
			}
		}
	}
}

func (p *PromCollector) WritePrometheus(w io.Writer, snap ScrapeSnapshot) {
	fmt.Fprintln(w, "# HELP pulselb_xdp_packets_total Total packets processed by XDP per verdict.")
	fmt.Fprintln(w, "# TYPE pulselb_xdp_packets_total counter")
	for _, a := range snap.Actions {
		fmt.Fprintf(w, "pulselb_xdp_packets_total{action=%q} %d\n", a.Action, a.Packets)
	}
	fmt.Fprintln(w, "# HELP pulselb_xdp_bytes_total Total bytes processed by XDP per verdict.")
	fmt.Fprintln(w, "# TYPE pulselb_xdp_bytes_total counter")
	for _, a := range snap.Actions {
		fmt.Fprintf(w, "pulselb_xdp_bytes_total{action=%q} %d\n", a.Action, a.Bytes)
	}
	fmt.Fprintln(w, "# HELP pulselb_backend_health Backend health status (1=healthy, 0=unhealthy).")
	fmt.Fprintln(w, "# TYPE pulselb_backend_health gauge")
	for _, b := range snap.Backends {
		v := 0
		if b.Healthy {
			v = 1
		}
		fmt.Fprintf(w, "pulselb_backend_health{backend_id=\"%d\",name=%q} %d\n", b.ID, b.Name, v)
	}
	fmt.Fprintln(w, "# HELP pulselb_conntrack_entries Active entries in conntrack_map by TCP state.")
	fmt.Fprintln(w, "# TYPE pulselb_conntrack_entries gauge")
	for _, state := range []string{"new", "established", "closing", "closed"} {
		fmt.Fprintf(w, "pulselb_conntrack_entries{state=%q} %d\n", state, snap.ConntrackByState[state])
	}
	fmt.Fprintln(w, "# HELP pulselb_maglev_active_table Active Maglev double-buffer table index (0=A, 1=B).")
	fmt.Fprintln(w, "# TYPE pulselb_maglev_active_table gauge")
	fmt.Fprintf(w, "pulselb_maglev_active_table %d\n", snap.ActiveTableIdx)
	fmt.Fprintln(w, "# HELP pulselb_obs_ringbuf_dropped_total Dropped observability RingBuffer events.")
	fmt.Fprintln(w, "# TYPE pulselb_obs_ringbuf_dropped_total counter")
	fmt.Fprintf(w, "pulselb_obs_ringbuf_dropped_total{layer=\"kernel\"} %d\n", snap.KernelDropped)
	fmt.Fprintf(w, "pulselb_obs_ringbuf_dropped_total{layer=\"userspace\"} %d\n", snap.UserspaceDropped)
	p.mu.Lock()
	retransKeys := make([]string, 0, len(p.retransByBackend))
	for k := range p.retransByBackend {
		retransKeys = append(retransKeys, k)
	}
	sort.Strings(retransKeys)
	fmt.Fprintln(w, "# HELP pulselb_tcp_retransmits_total TCP retransmissions detected via eBPF tracepoint.")
	fmt.Fprintln(w, "# TYPE pulselb_tcp_retransmits_total counter")
	for _, k := range retransKeys {
		fmt.Fprintf(w, "pulselb_tcp_retransmits_total{backend_id=%q} %d\n", k, p.retransByBackend[k])
	}
	fmt.Fprintln(w, "# HELP pulselb_tcp_handshake_latency_seconds TCP SYN_SENT to ESTABLISHED handshake latency.")
	fmt.Fprintln(w, "# TYPE pulselb_tcp_handshake_latency_seconds histogram")
	for i, bound := range handshakeBuckets {
		fmt.Fprintf(w, "pulselb_tcp_handshake_latency_seconds_bucket{le=%q} %d\n",
			strconv.FormatFloat(bound, 'f', -1, 64), p.handshakeBuckets[i])
	}
	fmt.Fprintf(w, "pulselb_tcp_handshake_latency_seconds_bucket{le=\"+Inf\"} %d\n", p.handshakeCount)
	fmt.Fprintf(w, "pulselb_tcp_handshake_latency_seconds_sum %.9f\n", p.handshakeSumSec)
	fmt.Fprintf(w, "pulselb_tcp_handshake_latency_seconds_count %d\n", p.handshakeCount)
	p.mu.Unlock()
}
