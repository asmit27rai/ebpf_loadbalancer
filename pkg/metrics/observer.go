package metrics

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"sync"
	"sync/atomic"
	"unsafe"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

const (
	EventTCPRetransmit uint8 = 1
	EventTCPHandshake  uint8 = 2
	EventTCPState      uint8 = 3
)

type rawNetEvent struct {
	TimestampNS uint64
	LatencyNS uint64
	SrcIP uint32
	DstIP uint32
	BackendID uint32
	SrcPort uint16
	DstPort uint16
	EventType uint8
	OldState uint8
	NewState uint8
	Pad uint8
	Err int32
}

type NetEvent struct {
	TimestampNS uint64 `json:"timestamp_ns"`
	EventType string `json:"event_type"`
	SrcIP string `json:"src_ip"`
	SrcPort uint16 `json:"src_port"`
	DstIP string `json:"dst_ip"`
	DstPort uint16 `json:"dst_port"`
	LatencyNS uint64 `json:"latency_ns,omitempty"`
	OldState string `json:"old_state,omitempty"`
	NewState string `json:"new_state,omitempty"`
	BackendID int `json:"backend_id"`
	Err int32 `json:"err,omitempty"`
}

type Observer struct {
	objs obsObjects
	links []link.Link
	reader *ringbuf.Reader
	backendByIP map[string]int
	dropMu sync.Mutex
	dropBuf []uint64
	userspaceDropped atomic.Uint64
}

func StartObserver(backendByIP map[string]int) (*Observer, error) {
	if unsafe.Sizeof(rawNetEvent{}) != 40 {
		return nil, fmt.Errorf("rawNetEvent size mismatch: got %d, want 40", unsafe.Sizeof(rawNetEvent{}))
	}
	var objs obsObjects
	if err := loadObsObjects(&objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("obs BPF verifier error:\n%+v", ve)
		}
		return nil, fmt.Errorf("load obs BPF objects: %w", err)
	}
	tpRetrans, err := link.Tracepoint("tcp", "tcp_retransmit_skb", objs.TraceTcpRetransmit, nil)
	if err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("attach tracepoint tcp/tcp_retransmit_skb: %w", err)
	}
	tpState, err := link.Tracepoint("sock", "inet_sock_set_state", objs.TraceInetSockSetState, nil)
	if err != nil {
		_ = tpRetrans.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("attach tracepoint sock/inet_sock_set_state: %w", err)
	}
	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		_ = tpState.Close()
		_ = tpRetrans.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		cpus = 1
	}
	return &Observer{
		objs:        objs,
		links:       []link.Link{tpRetrans, tpState},
		reader:      rd,
		backendByIP: backendByIP,
		dropBuf:     make([]uint64, cpus),
	}, nil
}

func (o *Observer) Run(ctx context.Context, handler func(NetEvent)) {
	queue := make(chan NetEvent, 1024)
	go func() {
		<-ctx.Done()
		_ = o.reader.Close()
	}()
	go func() {
		for ev := range queue {
			if handler != nil {
				handler(ev)
			}
		}
	}()
	defer close(queue)
	var rec ringbuf.Record
	const minSampleLen = int(unsafe.Sizeof(rawNetEvent{}))

	for {
		if err := o.reader.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return
			}
			log.Printf("ringbuf read error: %v", err)
			continue
		}
		if len(rec.RawSample) < minSampleLen {
			continue
		}
		raw := (*rawNetEvent)(unsafe.Pointer(&rec.RawSample[0]))
		ev := o.decode(raw)
		select {
		case queue <- ev:
		default:
			o.userspaceDropped.Add(1)
		}
	}
}

func (o *Observer) UserspaceDropped() uint64 {
	return o.userspaceDropped.Load()
}

func (o *Observer) KernelDropped() uint64 {
	o.dropMu.Lock()
	defer o.dropMu.Unlock()
	zero := uint32(0)
	if err := o.objs.ObsDropped.Lookup(&zero, &o.dropBuf); err != nil {
		return 0
	}
	var total uint64
	for _, v := range o.dropBuf {
		total += v
	}
	return total
}

func (o *Observer) Close() error {
	var firstErr error
	if o.reader != nil {
		if err := o.reader.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
			firstErr = err
		}
	}
	for _, l := range o.links {
		if err := l.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := o.objs.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func (o *Observer) decode(raw *rawNetEvent) NetEvent {
	srcIP := u32ToIPv4(raw.SrcIP)
	dstIP := u32ToIPv4(raw.DstIP)
	backendID := -1
	if id, ok := o.backendByIP[dstIP]; ok {
		backendID = id
	} else if id, ok := o.backendByIP[srcIP]; ok {
		backendID = id
	}
	return NetEvent{
		TimestampNS: raw.TimestampNS,
		EventType:   eventTypeName(raw.EventType),
		SrcIP:       srcIP,
		SrcPort:     raw.SrcPort,
		DstIP:       dstIP,
		DstPort:     raw.DstPort,
		LatencyNS:   raw.LatencyNS,
		OldState:    tcpStateName(raw.OldState),
		NewState:    tcpStateName(raw.NewState),
		BackendID:   backendID,
		Err:         raw.Err,
	}
}

func PrintJSON(ev NetEvent) {
	b, err := json.Marshal(ev)
	if err == nil {
		fmt.Println(string(b))
	}
}

func u32ToIPv4(v uint32) string {
	var buf [4]byte
	binary.NativeEndian.PutUint32(buf[:], v)
	return netip.AddrFrom4(buf).String()
}

func eventTypeName(t uint8) string {
	switch t {
	case EventTCPRetransmit:
		return "tcp_retransmit"
	case EventTCPHandshake:
		return "tcp_handshake"
	case EventTCPState:
		return "tcp_state"
	default:
		return "unknown"
	}
}

func tcpStateName(s uint8) string {
	names := [...]string{
		"", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1",
		"FIN_WAIT2", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK",
		"LISTEN", "CLOSING", "NEW_SYN_RECV",
	}
	if int(s) < len(names) && names[s] != "" {
		return names[s]
	}
	return fmt.Sprintf("STATE_%d", s)
}
