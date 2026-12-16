package main

import (
	"fmt"
	"sync"
	"time"
	"github.com/cilium/ebpf"
)

const (
	ActionPass = iota
	ActionDrop
	ActionTX
	ActionRedirect
	ActionCount
)

type packetStats struct {
	Packets uint64
	Bytes   uint64
}

type metricsSnapshot [ActionCount]packetStats

var actionNames = [ActionCount]string{
	"PASS",
	"DROP",
	"TX",
	"REDIRECT",
}

type MetricsReader struct {
	mu sync.Mutex
	statsMap *ebpf.Map
	buf []packetStats
}

func NewMetricsReader(statsMap *ebpf.Map, cpuCount int) *MetricsReader {
	return &MetricsReader{
		statsMap: statsMap,
		buf:      make([]packetStats, cpuCount),
	}
}

func (r *MetricsReader) ReadSnapshot() (metricsSnapshot, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var snapshot metricsSnapshot
	for action := 0; action < ActionCount; action++ {
		key := uint32(action)
		if err := r.statsMap.Lookup(&key, &r.buf); err != nil {
			return snapshot, fmt.Errorf("look up action %d: %w", action, err)
		}
		var total packetStats
		for _, cpu := range r.buf {
			total.Packets += cpu.Packets
			total.Bytes += cpu.Bytes
		}
		snapshot[action] = total
	}
	return snapshot, nil
}

func calculateRates(previous, current metricsSnapshot, elapsed time.Duration) {
	seconds := elapsed.Seconds()
	if seconds <= 0 {
		return
	}
	fmt.Println("ebpf_lb Metrics")
	fmt.Printf("%-12s %-14s %-14s %-14s\n", "ACTION", "TOTAL PACKETS", "PPS", "Mbps")
	for action := 0; action < ActionCount; action++ {
		old := previous[action]
		now := current[action]
		if now.Packets < old.Packets || now.Bytes < old.Bytes {
			fmt.Printf("%-12s counter reset detected\n", actionNames[action])
			continue
		}
		packetDelta := now.Packets - old.Packets
		byteDelta := now.Bytes - old.Bytes
		pps := float64(packetDelta) / seconds
		mbps := float64(byteDelta) * 8 / seconds / 1_000_000
		fmt.Printf("%-12s %-14d %-14.2f %-14.3f\n", actionNames[action], now.Packets, pps, mbps)
	}
}
