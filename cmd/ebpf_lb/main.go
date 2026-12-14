package main

import (
    "context"
    "log"
	"flag"
    "net"
    "os"
    "os/signal"
    "syscall"
    "time"

    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
)

func main() {
	ifaceName := flag.String("iface", "veth-lb-c", "Network interface of XDP attachment")

	mode := flag.String("mode", "best-effort", "XDP mode: best-effort, native or generic")
    configPath := flag.String("config", "config.yaml", "Path to the config file")
    flag.Parse()
	// linux interface index for xdp attachment
    iface, err := net.InterfaceByName(*ifaceName)
    if err != nil {
        log.Fatalf("interface lookup failed: %v", err)
    }

	// Load BPF into the kernel
    objs := xdpObjects{}

    if err := loadXdpObjects(&objs, nil); err != nil {
		log.Fatalf("loading BPF: %v", err)
    }
    defer objs.Close()

    if err := loadKernelConfig(*configPath, &objs); err != nil {
        log.Fatalf("load kernel config: %v", err)
    }
    log.Println("vip and backend maps populated successfully")

    var attachFlags link.XDPAttachFlags

    switch *mode {
    case "best-effort":
        attachFlags = 0

    case "native":
        attachFlags = link.XDPDriverMode

    case "generic":
        attachFlags = link.XDPGenericMode

    default:
		log.Fatalf("invalid XDP mode: %s", *mode)
    }

	// Attach interface witrh the xdp hook
    xdpLink, err := link.AttachXDP(link.XDPOptions{
        Program:   objs.XdpLb,
        Interface: iface.Index,
        Flags:     attachFlags,
    })

    if err != nil {
		log.Fatalf("attachment failed: %v", err)
    }

    defer xdpLink.Close()

    log.Printf("PulseLB attached to %s (index %d)",iface.Name,iface.Index)

    cpuCount, err := ebpf.PossibleCPU()

    if err != nil {
        log.Fatalf("reading possible CPUs: %v", err)
    }

    log.Printf("Possible CPUs: %d", cpuCount)

    ctx, stop := signal.NotifyContext(
        context.Background(),
        os.Interrupt,
        syscall.SIGTERM,
    )

    defer stop()

    previous, err := readSnapshot(objs.ActionStats, cpuCount)

    if err != nil {
        log.Fatalf("initial metrics read failed: %v", err)
    }
    lastRead := time.Now()
    ticker := time.NewTicker(time.Second)
    defer ticker.Stop()
    log.Println("live metrics started")

    for {
        select {
        case <-ctx.Done():
            log.Println("Stopping.")
            return

        case now := <-ticker.C:
            current, err := readSnapshot(
                objs.ActionStats,
                cpuCount,
            )
            if err != nil {
                log.Printf("metrics read failed: %v", err)
                continue
            }

            elapsed := now.Sub(lastRead)
            calculateRates(
                previous,
                current,
                elapsed,
            )
            previous = current
            lastRead = now
        }
    }
}
