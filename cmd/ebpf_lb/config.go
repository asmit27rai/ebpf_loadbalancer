package main

import (
	"net"
	"os"
	"fmt"

	"github.com/asmit27rai/ebpf_lb/pkg/controlplane"
	"github.com/asmit27rai/ebpf_lb/pkg/health"
	"github.com/asmit27rai/ebpf_lb/pkg/maglev"
	"github.com/cilium/ebpf"
	"gopkg.in/yaml.v3"
)

type BackendConfig struct {
	ID        uint32 `yaml:"id"`
	IP        string `yaml:"ip"`
	Port      uint16 `yaml:"port"`
	MAC       string `yaml:"mac"`
	Interface string `yaml:"interface"`
}

type VIPConfig struct {
	IP           string `yaml:"ip"`
	Port         uint16 `yaml:"port"`
	Protocol     string `yaml:"protocol"`
	BackendStart uint32 `yaml:"backend_start"`
	BackendCount uint32 `yaml:"backend_count"`
}

type Config struct {
	Backends []BackendConfig `yaml:"backends"`
	VIPs     []VIPConfig     `yaml:"vips"`
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the config error: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("error in parsing config: %w", err)
	}
	return &cfg, nil
}

func protocolNumber(protocol string) (uint8, error) {
	switch protocol {
	case "tcp":
		return 6, nil
	case "udp":
		return 17, nil
	default:
		return 0, fmt.Errorf("unsupported protocol: %s", protocol)
	}
}

func interfaceIPv4(iface *net.Interface) (uint32, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return 0, err
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				return ipv4ToUint32(ip4)
			}
		}
	}
	return 0, fmt.Errorf("interface %s has no IPv4 address", iface.Name)
}

func populateBackendMap(backendMap *ebpf.Map,txPorts *ebpf.Map,backends []BackendConfig,) ([]*net.Interface, error) {
	seenIfaces := make(map[string]bool)
	var backendIfaces []*net.Interface
	for _, backend := range backends {
		if backend.ID >= maxBackends {
			return nil, fmt.Errorf("backend ID %d passed map capacity (%d)", backend.ID, maxBackends)
		}
		ip := net.ParseIP(backend.IP)
		ipValue, err := ipv4ToUint32(ip)
		if err != nil {
			return nil, fmt.Errorf("backend %d IP: %w", backend.ID, err)
		}
		mac, err := net.ParseMAC(backend.MAC)
		if err != nil || len(mac) != 6 {
			return nil, fmt.Errorf("backend %d has invalid MAC", backend.ID)
		}
		if backend.Port == 0 {
			return nil, fmt.Errorf("backend %d has invalid port", backend.ID)
		}
		iface, err := net.InterfaceByName(backend.Interface)
		if err != nil {
			return nil, fmt.Errorf("backend %d interface %s: %w", backend.ID, backend.Interface, err)
		}
		if len(iface.HardwareAddr) != 6 {
			return nil, fmt.Errorf("backend %d interface %s has invalid MAC length %d", backend.ID, backend.Interface, len(iface.HardwareAddr))
		}
		lbIP, err := interfaceIPv4(iface)
		if err != nil {
			return nil, fmt.Errorf("backend %d LB IP: %w", backend.ID, err)
		}
		value := backendValue{
			IP:      ipValue,
			Port:    portToNetworkOrder(backend.Port),
			Ifindex: uint32(iface.Index),
			LBIP:    lbIP,
		}
		copy(value.MAC[:], mac)
		copy(value.LBMAC[:], iface.HardwareAddr)
		key := backend.ID
		if err := backendMap.Update(&key, &value, ebpf.UpdateAny); err != nil {
			return nil, fmt.Errorf("update backend %d: %w", backend.ID, err)
		}
		ifindex := uint32(iface.Index)
		if err := txPorts.Update(&key, &ifindex, ebpf.UpdateAny); err != nil {
			return nil, fmt.Errorf("update tx_ports for backend %d (%s): %w", backend.ID, iface.Name, err)
		}
		if !seenIfaces[iface.Name] {
			seenIfaces[iface.Name] = true
			backendIfaces = append(backendIfaces, iface)
		}
	}
	return backendIfaces, nil
}

func populateVIPMap(m *ebpf.Map, vips []VIPConfig) error {
	for _, vip := range vips {
		ipValue, err := ipv4ToUint32(net.ParseIP(vip.IP))
		if err != nil {
			return fmt.Errorf("vip IP: %w", err)
		}
		proto, err := protocolNumber(vip.Protocol)
		if err != nil {
			return err
		}
		if vip.Port == 0 || vip.BackendCount == 0 {
			return fmt.Errorf("vip %s has invalid count", vip.IP)
		}
		if vip.BackendStart+vip.BackendCount > maxBackends {
			return fmt.Errorf("vip %s backend range [%d, %d) exceeds max capacity %d",
				vip.IP, vip.BackendStart, vip.BackendStart+vip.BackendCount, maxBackends)
		}
		key := vipKey{
			VIPIP:    ipValue,
			VIPPort:  portToNetworkOrder(vip.Port),
			Proto:    proto,
			Reserved: 0,
		}
		value := vipMeta{
			BackendStart: vip.BackendStart,
			BackendCount: vip.BackendCount,
		}
		if err := m.Update(&key, &value, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update VIP %s: %w", vip.IP, err)
		}
	}
	return nil
}

func populateClientReturnConfig(objs *xdpObjects, clientIface *net.Interface) error {
	if len(clientIface.HardwareAddr) != 6 {
		return fmt.Errorf("client interface %s has invalid MAC length %d", clientIface.Name, len(clientIface.HardwareAddr))
	}
	var lbMAC macValue
	copy(lbMAC.Bytes[:], clientIface.HardwareAddr)
	zero := uint32(0)
	if err := objs.LbClientMacMap.Update(&zero, &lbMAC, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update lb_client_mac_map: %w", err)
	}
	clientSlot := uint32(clientTxSlot)
	clientIfindex := uint32(clientIface.Index)
	if err := objs.TxPorts.Update(&clientSlot, &clientIfindex, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update tx_ports client slot %d: %w", clientSlot, err)
	}
	return nil
}

func buildMaglevSlotIDs(targets []health.Target) ([]uint32, error) {
	names := make([]string, 0, len(targets))
	nameToID := make(map[string]uint32, len(targets))
	for _, t := range targets {
		names = append(names, t.Name)
		nameToID[t.Name] = t.ID
	}
	table, err := maglev.New(names, controlplane.MaglevSize)
	if err != nil {
		return nil, err
	}
	slots := table.Slots()
	slotIDs := make([]uint32, len(slots))
	for i, name := range slots {
		slotIDs[i] = nameToID[name]
	}
	return slotIDs, nil
}

func syncBackendHealth(healthMap *ebpf.Map, all, healthy []health.Target) error {
	isUp := make(map[uint32]bool, len(healthy))
	for _, t := range healthy {
		isUp[t.ID] = true
	}
	for _, t := range all {
		key := t.ID
		val := uint32(0)
		if isUp[t.ID] {
			val = 1
		}
		if err := healthMap.Update(&key, &val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update backend_health[%d]: %w", t.ID, err)
		}
	}
	return nil
}

func targetsFromBackends(backends []BackendConfig) []health.Target {
	targets := make([]health.Target, 0, len(backends))
	for _, b := range backends {
		targets = append(targets, health.Target{
			ID:   b.ID,
			Name: fmt.Sprintf("backend-%d-%s:%d", b.ID, b.IP, b.Port),
			URL:  fmt.Sprintf("http://%s:%d/health", b.IP, b.Port),
		})
	}
	return targets
}

func loadKernelConfig(path string, objs *xdpObjects, clientIface *net.Interface, lbMode uint32) (*Config, []*net.Interface, []health.Target, error) {
	if err := validateMapStructLayouts(); err != nil {
		return nil, nil, nil, err
	}
	zero := uint32(0)
	if err := objs.LbModeMap.Update(&zero, &lbMode, ebpf.UpdateAny); err != nil {
		return nil, nil, nil, fmt.Errorf("update lb_mode_map: %w", err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, nil, nil, err
	}
	backendIfaces, err := populateBackendMap(objs.BackendMap, objs.TxPorts, cfg.Backends)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := populateVIPMap(objs.VipMap, cfg.VIPs); err != nil {
		return nil, nil, nil, err
	}
	if err := populateClientReturnConfig(objs, clientIface); err != nil {
		return nil, nil, nil, err
	}

	targets := targetsFromBackends(cfg.Backends)
	if err := syncBackendHealth(objs.BackendHealth, targets, targets); err != nil {
		return nil, nil, nil, err
	}
	slotIDs, err := buildMaglevSlotIDs(targets)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("build Maglev table: %w", err)
	}
	if err := controlplane.InitializeMaglev(objs.MaglevA, objs.ActiveTableIdx, slotIDs); err != nil {
		return nil, nil, nil, fmt.Errorf("initialize Maglev kernel maps: %w", err)
	}

	return cfg, backendIfaces, targets, nil
}