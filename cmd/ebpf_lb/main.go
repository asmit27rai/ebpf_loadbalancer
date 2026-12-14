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
	"github.com/cilium/ebpf/link"
)

func main() {
	ifaceName := flag.String("iface", "veth-lb-c", "Network interface of XDP attachment")

	mode := flag.String("mode", "best-effort", "XDP mode: best-effort, native or generic")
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

	log.Printf("Sucess")
	log.Printf("Interface: %s", iface.Name)
	log.Printf("Mode: %s", *mode)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	var key uint32 = 0

	for {
		select {
		case <-ctx.Done():
			log.Println("shut down")
			return
		case <-ticker.C:
			var packets uint64
			err := objs.PacketCount.Lookup(&key, &packets)
			if err != nil {
				log.Printf("map lookup failed: %v", err)
				continue
			}
			log.Printf(
				"total packets received: %d",
				packets,
			)
		}
	}
}