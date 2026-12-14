package main

import (
	"net"
	"testing"
	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)
const xdpPass uint32 = 2

func buildTCPPacket(t *testing.T) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.ParseIP("10.10.1.2").To4(),
		DstIP:    net.ParseIP("10.10.11.2").To4(),
	}
	tcp := &layers.TCP{
		SrcPort: 12345,
		DstPort: 8080,
		Seq:     1,
		SYN:     true,
		Window:  65535,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buffer := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(
		buffer,
		gopacket.SerializeOptions{
			FixLengths:       true,
			ComputeChecksums: true,
		},
		eth,
		ip,
		tcp,
		gopacket.Payload([]byte("hello")),
	)
	if err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func loadTestObjects(t *testing.T) *xdpObjects {
	t.Helper()
	var objs xdpObjects
	if err := loadXdpObjects(&objs, nil); err != nil {
		t.Fatalf("loading XDP objects: %v", err)
	}
	t.Cleanup(func() {
		objs.Close()
	})
	return &objs
}

func runXDP(t *testing.T, prog *ebpf.Program, packet []byte) uint32 {
	t.Helper()
	ret, _, err := prog.Test(packet)
	if err != nil {
		t.Fatalf("XDP test run failed: %v", err)
	}
	return ret
}

func TestXDPValidIPv4TCP(t *testing.T) {
	objs := loadTestObjects(t)
	packet := buildTCPPacket(t)
	ret := runXDP(t, objs.XdpLb, packet)
	if ret != xdpPass {
		t.Fatalf("expected XDP_PASS (%d), got %d", xdpPass, ret)
	}
}

func TestXDPTruncatedPackets(t *testing.T) {
	objs := loadTestObjects(t)
	packet := buildTCPPacket(t)
	tests := []struct {
		name string
		size int
	}{
		{"ethernet_only", 14},
		{"truncated_ipv4", 24},
		{"truncated_tcp", 39},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			truncated := packet[:tc.size]
			ret := runXDP(t, objs.XdpLb, truncated)
			if ret != xdpPass {
				t.Fatalf(
					"expected XDP_PASS for malformed packet, got %d",
					ret,
				)
			}
		})
	}
}

func TestXDPInvalidIPv4IHL(t *testing.T) {
	objs := loadTestObjects(t)
	packet := buildTCPPacket(t)
	packet[14] = 0x44
	ret := runXDP(t, objs.XdpLb, packet)
	if ret != xdpPass {
		t.Fatalf("expected XDP_PASS for invalid IHL, got %d", ret)
	}
}