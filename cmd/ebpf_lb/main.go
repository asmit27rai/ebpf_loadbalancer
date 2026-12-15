package main

import (
	"context"
	"log"
	"errors"
	"flag"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/asmit27rai/ebpf_lb/pkg/controlplane"
	"github.com/asmit27rai/ebpf_lb/pkg/health"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	ifaceName := flag.String("iface", "veth-lb-c", "Network interface of XDP attachment")

	mode := flag.String("mode", "best-effort", "XDP mode: best-effort, native or generic")
	configPath := flag.String("config", "config.yaml", "Path to the config file")
	flag.Parse()
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("removing memlock rlimit failed: %v", err)
	}
	clientIface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		log.Fatalf("interface lookup failed: %v", err)
	}

	// Load BPF into the kernel
	objs := xdpObjects{}

	if err := loadXdpObjects(&objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			log.Fatalf("bpf verifier error:\n%+v", ve)
		}
		log.Fatalf("loading BPF: %v", err)
	}
	defer objs.Close()

	backendIfaces, healthTargets, err := loadKernelConfig(*configPath, &objs, clientIface)
	if err != nil {
		log.Fatalf("load kernel config: %v", err)
	}
	log.Println("vip, backend, tx_ports, maglev, and health maps fetched successfully")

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

	attachTargets := []*net.Interface{clientIface}
	for _, bIface := range backendIfaces {
		if bIface.Index != clientIface.Index {
			attachTargets = append(attachTargets, bIface)
		}
	}
	var links []link.Link
	defer func() {
		for _, l := range links {
			_ = l.Close()
		}
	}()
	for _, target := range attachTargets {
		l, err := link.AttachXDP(link.XDPOptions{
			Program:   objs.XdpLb,
			Interface: target.Index,
			Flags:     attachFlags,
		})
		if err != nil {
			log.Fatalf("XDP attach failed on %s (index %d): %v", target.Name, target.Index, err)
		}
		links = append(links, l)
		log.Printf("PulseLB XDP attached to %s (index %d, mode=%s)", target.Name, target.Index, *mode)
	}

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

	checker := health.NewChecker(healthTargets, 3, 2, 500*time.Millisecond)
	go checker.Run(ctx, time.Second, func(healthy []health.Target) {
		if err := syncBackendHealth(objs.BackendHealth, healthTargets, healthy); err != nil {
			log.Printf("sync backend_health failed: %v", err)
			return
		}
		if len(healthy) == 0 {
			log.Printf("all backends unhealthy")
			return
		}
		slotIDs, err := buildMaglevSlotIDs(healthy)
		if err != nil {
			log.Printf("rebuild Maglev failed: %v", err)
			return
		}
		if err := controlplane.PublishMaglev(objs.MaglevA, objs.MaglevB, objs.ActiveTableIdx, slotIDs); err != nil {
			log.Printf("atomic maglev swap failed: %v", err)
			return
		}
		log.Printf("atomic Maglev swap complete -> active backends is [%s]", health.FormatNames(healthy))
	})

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
			log.Println("Stopping and detaching.")
			return

		case now := <-ticker.C:
			current, err := readSnapshot(objs.ActionStats, cpuCount)
			if err != nil {
				log.Printf("metrics read failed: %v", err)
				continue
			}

			elapsed := now.Sub(lastRead)
			calculateRates(previous, current, elapsed)
			previous = current
			lastRead = now
		}
	}
}
