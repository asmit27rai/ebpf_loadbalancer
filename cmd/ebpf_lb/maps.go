package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"unsafe"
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
}

func validateMapStructLayouts() error {
	if unsafe.Sizeof(vipKey{}) != 8 {
		return fmt.Errorf("vipKey size wrong")
	}
	if unsafe.Sizeof(vipMeta{}) != 8 {
		return fmt.Errorf("vipMeta size wrong")
	}
	if unsafe.Sizeof(backendValue{}) != 16 {
		return fmt.Errorf("backendValue size wrong")
	}
	if unsafe.Offsetof(backendValue{}.Ifindex) != 12 {
		return fmt.Errorf("backendValue.Ifindex offset wrong")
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
