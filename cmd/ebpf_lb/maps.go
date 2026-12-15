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
}

type macValue struct {
	Bytes [6]byte
}

func validateMapStructLayouts() error {
	if unsafe.Sizeof(vipKey{}) != 8 {
		return fmt.Errorf("vipKey size mismatch: got %d, want 8", unsafe.Sizeof(vipKey{}))
	}
	if unsafe.Sizeof(vipMeta{}) != 8 {
		return fmt.Errorf("vipMeta size mismatch: got %d, want 8", unsafe.Sizeof(vipMeta{}))
	}
	if unsafe.Sizeof(backendValue{}) != 24 {
		return fmt.Errorf("backendValue size mismatch: got %d, want 24", unsafe.Sizeof(backendValue{}))
	}
	if unsafe.Offsetof(backendValue{}.Ifindex) != 12 {
		return fmt.Errorf("backendValue.Ifindex offset mismatch: got %d, want 12", unsafe.Offsetof(backendValue{}.Ifindex))
	}
	if unsafe.Offsetof(backendValue{}.LBMAC) != 16 {
		return fmt.Errorf("backendValue.LBMAC offset mismatch: got %d, want 16", unsafe.Offsetof(backendValue{}.LBMAC))
	}
	if unsafe.Sizeof(macValue{}) != 6 {
		return fmt.Errorf("macValue size mismatch: got %d, want 6", unsafe.Sizeof(macValue{}))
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
