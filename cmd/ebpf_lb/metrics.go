package main

import (
    "fmt"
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

type actionTotal struct {
    Packets uint64
    Bytes   uint64
}

type metricsSnapshot [ActionCount]actionTotal

var actionNames = [ActionCount]string{
    "PASS",
    "DROP",
    "TX",
    "REDIRECT",
}

func readActionStats(
    statsMap *ebpf.Map,
    key uint32,
    cpuCount int,
) (actionTotal, error) {
    cpuValues := make([]packetStats, cpuCount)
    if err := statsMap.Lookup(&key, &cpuValues); err != nil {
        return actionTotal{}, fmt.Errorf(
            "look up action %d: %w", key, err,
        )
    }
    var total actionTotal
    for _, cpu := range cpuValues {
        total.Packets += cpu.Packets
        total.Bytes += cpu.Bytes
    }
    return total, nil
}

func readSnapshot(
    statsMap *ebpf.Map,
    cpuCount int,
) (metricsSnapshot, error) {
    var snapshot metricsSnapshot
    for action := 0; action < ActionCount; action++ {
        total, err := readActionStats(
            statsMap,
            uint32(action),
            cpuCount,
        )
        if err != nil {
            return snapshot, err
        }
        snapshot[action] = total
    }
    return snapshot, nil
}

func calculateRates(
    previous metricsSnapshot,
    current metricsSnapshot,
    elapsed time.Duration,
) {
    seconds := elapsed.Seconds()
    if seconds <= 0 {
        return
    }
    fmt.Println("PulseLB Metrics")
    fmt.Printf(
        "%-12s %-14s %-14s %-14s\n",
        "ACTION",
        "TOTAL PACKETS",
        "PPS",
        "Mbps",
    )
    for action := 0; action < ActionCount; action++ {
        old := previous[action]
        now := current[action]
        if now.Packets < old.Packets ||
            now.Bytes < old.Bytes {
            fmt.Printf(
                "%-12s counter reset detected\n",
                actionNames[action],
            )
            continue
        }
        packetDelta := now.Packets - old.Packets
        byteDelta := now.Bytes - old.Bytes
        pps := float64(packetDelta) / seconds
        mbps := float64(byteDelta) * 8 /
            seconds / 1_000_000
        fmt.Printf(
            "%-12s %-14d %-14.2f %-14.3f\n",
            actionNames[action],
            now.Packets,
            pps,
            mbps,
        )
    }
}
