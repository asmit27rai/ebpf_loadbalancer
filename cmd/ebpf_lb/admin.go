package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"github.com/asmit27rai/ebpf_lb/pkg/controlplane"
	"github.com/asmit27rai/ebpf_lb/pkg/health"
	"github.com/asmit27rai/ebpf_lb/pkg/metrics"
	"github.com/cilium/ebpf"
)

type AdminServer struct {
	mu sync.Mutex
	objs *xdpObjects
	checker *health.Checker
	cfg *Config
	configPath string
	lbMode string
	metricsReader *MetricsReader
	prom *metrics.PromCollector
	obs *metrics.Observer
}

func NewAdminServer(objs *xdpObjects,checker *health.Checker,cfg *Config,configPath, lbMode string,metricsReader *MetricsReader, prom *metrics.PromCollector, obs *metrics.Observer) *AdminServer {
	return &AdminServer{
		objs: objs,
		checker: checker,
		cfg: cfg,
		configPath: configPath,
		lbMode: lbMode,
		metricsReader: metricsReader,
		prom: prom,
		obs: obs,
	}
}

func (a *AdminServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", a.handleMetrics)
	mux.HandleFunc("GET /v1/health", a.handleHealth)
	mux.HandleFunc("GET /v1/vips", a.handleListVIPs)
	mux.HandleFunc("POST /v1/vips", a.handleUpsertVIP)
	mux.HandleFunc("DELETE /v1/vips", a.handleDeleteVIP)
	mux.HandleFunc("GET /v1/backends", a.handleListBackends)
	mux.HandleFunc("POST /v1/backends", a.handleUpsertBackend)
	mux.HandleFunc("GET /v1/conntrack/stats", a.handleConntrackStats)
	mux.HandleFunc("POST /v1/reload", a.handleReload)
	return mux
}

func (a *AdminServer) OnHealthChange(healthy []health.Target) {
	a.mu.Lock()
	defer a.mu.Unlock()
	all := a.checker.Targets()
	if err := syncBackendHealth(a.objs.BackendHealth, all, healthy); err != nil {
		log.Printf("backend_health failed: %v", err)
		return
	}
	if len(healthy) == 0 {
		log.Printf("all backends unhealthy")
		return
	}
	slotIDs, err := buildMaglevSlotIDs(healthy)
	if err != nil {
		log.Printf("rebuild maglev failed: %v", err)
		return
	}
	if err := controlplane.PublishMaglev(a.objs.MaglevA, a.objs.MaglevB, a.objs.ActiveTableIdx, slotIDs); err != nil {
		log.Printf("atomic maglev swap failed: %v", err)
		return
	}
	log.Printf("atomic maglev swap complete and active: [%s]", health.FormatNames(healthy))
}

func (a *AdminServer) Reload() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	cfg, err := loadConfig(a.configPath)
	if err != nil {
		return err
	}
	if _, err := populateBackendMap(a.objs.BackendMap, a.objs.TxPorts, cfg.Backends); err != nil {
		return err
	}
	if err := populateVIPMap(a.objs.VipMap, cfg.VIPs); err != nil {
		return err
	}
	targets := targetsFromBackends(cfg.Backends)
	a.checker.UpdateTargets(targets)
	if err := syncBackendHealth(a.objs.BackendHealth, targets, targets); err != nil {
		return err
	}
	slotIDs, err := buildMaglevSlotIDs(targets)
	if err != nil {
		return err
	}
	if err := controlplane.PublishMaglev(a.objs.MaglevA, a.objs.MaglevB, a.objs.ActiveTableIdx, slotIDs); err != nil {
		return err
	}
	a.cfg = cfg
	log.Printf("hot reloaded %s (%d backends, %d vips)", a.configPath, len(cfg.Backends), len(cfg.VIPs))
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *AdminServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	var activeIdx uint32
	zero := uint32(0)
	_ = a.objs.ActiveTableIdx.Lookup(&zero, &activeIdx)
	tableName := "A"
	if activeIdx == 1 {
		tableName = "B"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lb_mode":      a.lbMode,
		"maglev_table": tableName,
		"backends":     a.checker.Snapshot(),
	})
}

func (a *AdminServer) handleListVIPs(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	vips := append([]VIPConfig(nil), a.cfg.VIPs...)
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, vips)
}

func (a *AdminServer) handleUpsertVIP(w http.ResponseWriter, r *http.Request) {
	var vip VIPConfig
	if err := json.NewDecoder(r.Body).Decode(&vip); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := populateVIPMap(a.objs.VipMap, []VIPConfig{vip}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	updated := false
	for i, existing := range a.cfg.VIPs {
		if existing.IP == vip.IP && existing.Port == vip.Port && existing.Protocol == vip.Protocol {
			a.cfg.VIPs[i] = vip
			updated = true
			break
		}
	}
	if !updated {
		a.cfg.VIPs = append(a.cfg.VIPs, vip)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "vip": vip})
}

func (a *AdminServer) handleDeleteVIP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP string `json:"ip"`
		Port uint16 `json:"port"`
		Protocol string `json:"protocol"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ipVal, err := ipv4ToUint32(net.ParseIP(req.IP))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	proto, err := protocolNumber(req.Protocol)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	key := vipKey{VIPIP: ipVal, VIPPort: portToNetworkOrder(req.Port), Proto: proto}
	if err := a.objs.VipMap.Delete(&key); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	filtered := a.cfg.VIPs[:0]
	for _, v := range a.cfg.VIPs {
		if !(v.IP == req.IP && v.Port == req.Port && v.Protocol == req.Protocol) {
			filtered = append(filtered, v)
		}
	}
	a.cfg.VIPs = filtered
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (a *AdminServer) handleListBackends(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	backends := append([]BackendConfig(nil), a.cfg.Backends...)
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"backends": backends,
		"health":   a.checker.Snapshot(),
	})
}

func (a *AdminServer) handleUpsertBackend(w http.ResponseWriter, r *http.Request) {
	var b BackendConfig
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := populateBackendMap(a.objs.BackendMap, a.objs.TxPorts, []BackendConfig{b}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	updated := false
	for i, existing := range a.cfg.Backends {
		if existing.ID == b.ID {
			a.cfg.Backends[i] = b
			updated = true
			break
		}
	}
	if !updated {
		a.cfg.Backends = append(a.cfg.Backends, b)
	}
	targets := targetsFromBackends(a.cfg.Backends)
	a.checker.UpdateTargets(targets)
	if err := syncBackendHealth(a.objs.BackendHealth, targets, targets); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	slotIDs, err := buildMaglevSlotIDs(targets)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := controlplane.PublishMaglev(a.objs.MaglevA, a.objs.MaglevB, a.objs.ActiveTableIdx, slotIDs); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "backend": b})
}

func (a *AdminServer) handleConntrackStats(w http.ResponseWriter, _ *http.Request) {
	var key conntrackKey
	var val conntrackValue
	states := map[string]int{"new": 0, "established": 0, "closing": 0, "closed": 0}
	total := 0
	iter := a.objs.ConntrackMap.Iterate()
	for iter.Next(&key, &val) {
		total++
		switch val.TCPState {
		case 0:
			states["new"]++
		case 1:
			states["established"]++
		case 2:
			states["closing"]++
		case 3:
			states["closed"]++
		}
	}
	if err := iter.Err(); err != nil && err != ebpf.ErrKeyNotExist {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("iterate conntrack: %v", err)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total_entries": total,
		"by_tcp_state":  states,
	})
}

func (a *AdminServer) handleReload(w http.ResponseWriter, _ *http.Request) {
	if err := a.Reload(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}

func (a *AdminServer) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	snap := metrics.ScrapeSnapshot{
		ConntrackByState: map[string]int{"new": 0, "established": 0, "closing": 0, "closed": 0},
	}
	if xdpSnap, err := a.metricsReader.ReadSnapshot(); err == nil {
		for i := 0; i < ActionCount; i++ {
			snap.Actions = append(snap.Actions, metrics.ActionStat{
				Action: actionNames[i],
				Packets: xdpSnap[i].Packets,
				Bytes: xdpSnap[i].Bytes,
			})
		}
	}
	for _, st := range a.checker.Snapshot() {
		snap.Backends = append(snap.Backends, metrics.BackendHealthStat{
			ID: st.Target.ID,
			Name: st.Target.Name,
			Healthy: st.Healthy,
		})
	}
	var ctKey conntrackKey
	var ctVal conntrackValue
	iter := a.objs.ConntrackMap.Iterate()
	for iter.Next(&ctKey, &ctVal) {
		switch ctVal.TCPState {
		case 0:
			snap.ConntrackByState["new"]++
		case 1:
			snap.ConntrackByState["established"]++
		case 2:
			snap.ConntrackByState["closing"]++
		case 3:
			snap.ConntrackByState["closed"]++
		}
	}
	zero := uint32(0)
	_ = a.objs.ActiveTableIdx.Lookup(&zero, &snap.ActiveTableIdx)
	if a.obs != nil {
		snap.KernelDropped = a.obs.KernelDropped()
		snap.UserspaceDropped = a.obs.UserspaceDropped()
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	a.prom.WritePrometheus(w, snap)
}