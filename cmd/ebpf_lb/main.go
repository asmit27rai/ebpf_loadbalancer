package main

import (
	"context"
	"log"
	"errors"
	"flag"
	"net"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"syscall"
	"time"
	"github.com/asmit27rai/ebpf_lb/pkg/health"
	"github.com/asmit27rai/ebpf_lb/pkg/metrics"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	ifaceName := flag.String("iface", "veth-lb-c", "Network interface of XDP attachment")

	mode := flag.String("mode", "best-effort", "XDP mode: best-effort, native or generic")
	lbModeFlag := flag.String("lb-mode", "nat", "Load balancing mode: nat or dsr")
	configPath := flag.String("config", "config.yaml", "Path to the config file")
	adminAddr := flag.String("admin-addr", ":9090", "admin HTTP API listen address keep empty to disable")
	enableObs := flag.Bool("obs", true, "Enable eBPF TCP tracepoint observability RingBuffer")
	obsJSON := flag.Bool("obs-json", true, "Print live RingBuffer observability events as JSON")
	pprofAddr := flag.String("pprof-addr", "", "optional pprof address http")
	flag.Parse()
	var lbMode uint32
	switch *lbModeFlag {
	case "nat":
		lbMode = lbModeNAT
	case "dsr":
		lbMode = lbModeDSR
	default:
		log.Fatalf("invalid lb-mode: %s (expected nat or dsr)", *lbModeFlag)
	}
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

	cfg, backendIfaces, healthTargets, err := loadKernelConfig(*configPath, &objs, clientIface, lbMode)
	if err != nil {
		log.Fatalf("load kernel config: %v", err)
	}
	log.Printf("maps populated successfully (lb-mode=%s)", *lbModeFlag)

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
	if lbMode == lbModeNAT {
		for _, bIface := range backendIfaces {
			if bIface.Index != clientIface.Index {
				attachTargets = append(attachTargets, bIface)
			}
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
		log.Printf("ebpf_lb XDP attached to %s (index %d, mode=%s)", target.Name, target.Index, *mode)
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

	prom := metrics.NewPromCollector()
	var obs *metrics.Observer
	if *enableObs {
		backendByIP := make(map[string]int, len(cfg.Backends))
		for _, b := range cfg.Backends {
			backendByIP[b.IP] = int(b.ID)
		}
		var err error
		obs, err = metrics.StartObserver(backendByIP)
		if err != nil {
			log.Printf("start eBPF tracepoint observer: %v", err)
		} else {
			defer obs.Close()
			log.Println("eBPF TCP tracepoints and ringbuffer event stream active")
			go obs.Run(ctx, func(ev metrics.NetEvent) {
				prom.RecordEvent(ev)
				if *obsJSON {
					metrics.PrintJSON(ev)
				}
			})
		}
	}
	metricsReader := NewMetricsReader(objs.ActionStats, cpuCount)

	checker := health.NewChecker(healthTargets, 3, 2, 500*time.Millisecond)
	admin := NewAdminServer(&objs, checker, cfg, *configPath, *lbModeFlag, metricsReader, prom, obs)
	go checker.Run(ctx, time.Second, admin.OnHealthChange)
	if *pprofAddr != "" {
		pprofSrv := &http.Server{
			Addr: *pprofAddr,
			Handler: http.DefaultServeMux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			log.Printf("listening on http://%s/debug/pprof/", *pprofAddr)
			if err := pprofSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("server error: %v", err)
			}
		}()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = pprofSrv.Shutdown(shutCtx)
		}()
	}
	if *adminAddr != "" {
		srv := &http.Server{
			Addr:              *adminAddr,
			Handler:           admin.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("server error: %v", err)
			}
		}()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
		}()
	}
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighup:
				if err := admin.Reload(); err != nil {
					log.Printf("signup reload failed: %v", err)
				}
			}
		}
	}()

	previous, err := metricsReader.ReadSnapshot()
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
			current, err := metricsReader.ReadSnapshot()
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
