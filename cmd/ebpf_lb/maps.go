package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"unsafe"
)

const (
	maxBackends  = 255
	clientTxSlot = 255
	lbModeNAT uint32 = 0
	lbModeDSR uint32 = 1
)

type vipKey struct {
	VIPIP uint32
	VIPPort uint16
	Proto uint8
	Reserved uint8
}

type vipMeta struct {
	BackendStart uint32
	BackendCount uint32
}

type backendValue struct {
	IP uint32
	Port uint16
	MAC [6]byte
	Ifindex uint32
	LBMAC [6]byte
	Reserved uint16
	LBIP uint32
}

type macValue struct {
	Bytes [6]byte
}

type conntrackKey struct {
	SrcIP   uint32
	DstIP   uint32
	SrcPort uint16
	DstPort uint16
	Proto   uint8
	Pad     [3]byte
}

type conntrackValue struct {
	LastSeenNS uint64
	BackendID  uint32
	TCPState   uint8
	Pad        [3]byte
}

func validateMapStructLayouts() error {
	if unsafe.Sizeof(vipKey{}) != 8 {
		return fmt.Errorf("vipKey size mismatch: got %d, want 8", unsafe.Sizeof(vipKey{}))
	}
	if unsafe.Sizeof(vipMeta{}) != 8 {
		return fmt.Errorf("vipMeta size mismatch: got %d, want 8", unsafe.Sizeof(vipMeta{}))
	}
	if unsafe.Sizeof(backendValue{}) != 28 {
		return fmt.Errorf("backendValue size mismatch: got %d, want 28", unsafe.Sizeof(backendValue{}))
	}
	if unsafe.Offsetof(backendValue{}.Ifindex) != 12 {
		return fmt.Errorf("backendValue.Ifindex offset mismatch: got %d, want 12", unsafe.Offsetof(backendValue{}.Ifindex))
	}
	if unsafe.Offsetof(backendValue{}.LBMAC) != 16 {
		return fmt.Errorf("backendValue.LBMAC offset mismatch: got %d, want 16", unsafe.Offsetof(backendValue{}.LBMAC))
	}
	if unsafe.Offsetof(backendValue{}.LBIP) != 24 {
		return fmt.Errorf("backendValue.LBIP offset mismatch: got %d, want 24", unsafe.Offsetof(backendValue{}.LBIP))
	}
	if unsafe.Sizeof(macValue{}) != 6 {
		return fmt.Errorf("macValue size mismatch: got %d, want 6", unsafe.Sizeof(macValue{}))
	}
	if unsafe.Sizeof(conntrackKey{}) != 16 {
		return fmt.Errorf("conntrackKey size mismatch: got %d, want 16", unsafe.Sizeof(conntrackKey{}))
	}
	if unsafe.Sizeof(conntrackValue{}) != 16 {
		return fmt.Errorf("conntrackValue size mismatch: got %d, want 16", unsafe.Sizeof(conntrackValue{}))
	}
	return nil
}

func ipv4ToUint32(ip net.IP) (uint32, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, fmt.Errorf("%s is not IPv4", ip)
	}
	return binary.NativeEndian.Uint32(ip4), nil
}

func portToNetworkOrder(port uint16) uint16 {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], port)
	return binary.NativeEndian.Uint16(buf[:])
}
