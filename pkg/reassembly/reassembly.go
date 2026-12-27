// Package reassembly implements IP fragment reassembly.
//
// It aggregates IP fragments by (src, dst, id, proto) and produces
// reassembled packets once all fragments arrive or a timeout expires.
package reassembly

import (
	"net"
	"slices"
	"sync"
	"time"

	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
)

const (
	maxPayload       = 65535 - 20 // synthetic IPv4 header
	defaultTimeout   = 30 * time.Second
	defaultMaxGroups = 1024
)

// fragKey identifies a fragment group.
type fragKey struct {
	src   [4]byte
	dst   [4]byte
	id    uint16
	proto uint8
}

type fragGroup struct {
	data     []byte
	coverage []byte // covered prefix length of each aligned 8-byte block
	received int
	hasLast  bool
	lastSeen time.Time
}

// Fragment offsets are multiples of eight, so every write to a block
// starts at its first byte. Count only newly covered bytes on overlap.
func (g *fragGroup) add(start int, payload []byte) {
	end := start + len(payload)
	if end > len(g.data) {
		if end > cap(g.data) {
			buf := make([]byte, end, min(maxPayload, max(end, 2*cap(g.data))))
			copy(buf, g.data)
			g.data = buf
		} else {
			g.data = g.data[:end]
		}
		blocks := (end + 7) / 8
		g.coverage = slices.Grow(g.coverage, blocks-len(g.coverage))[:blocks]
	}
	copy(g.data[start:], payload)
	for i := start; i < end; i += 8 {
		n := byte(min(8, end-i))
		if old := g.coverage[i/8]; n > old {
			g.received += int(n - old)
			g.coverage[i/8] = n
		}
	}
}

// Reassembler reassembles IP fragments into complete packets.
type Reassembler struct {
	mu        sync.Mutex
	groups    map[fragKey]*fragGroup
	timeout   time.Duration
	maxGroups int
	registry  *packet.Registry
	stopGC    chan struct{}
	closeOnce sync.Once
	gcDone    chan struct{}
}

// Option configures a Reassembler.
type Option func(*Reassembler)

// WithTimeout sets the fragment group expiration timeout. Non-positive durations are ignored.
func WithTimeout(d time.Duration) Option {
	return func(r *Reassembler) {
		if d > 0 {
			r.timeout = d
		}
	}
}

// WithMaxGroups sets the maximum number of concurrent fragment groups (DoS protection).
func WithMaxGroups(n int) Option {
	return func(r *Reassembler) { r.maxGroups = n }
}

// WithRegistry selects the packet registry used to dissect reassembled
// payloads. A nil registry uses packet.DefaultRegistry.
func WithRegistry(registry *packet.Registry) Option {
	return func(r *Reassembler) { r.registry = registry }
}

// New creates a Reassembler with the given options.
// Call Close() to stop the background GC goroutine.
func New(opts ...Option) *Reassembler {
	r := &Reassembler{
		groups:    make(map[fragKey]*fragGroup),
		timeout:   defaultTimeout,
		maxGroups: defaultMaxGroups,
		stopGC:    make(chan struct{}),
		gcDone:    make(chan struct{}),
	}
	for _, o := range opts {
		o(r)
	}
	go r.gc()
	return r
}

// Close stops the background garbage collector.
func (r *Reassembler) Close() {
	r.closeOnce.Do(func() { close(r.stopGC) })
	<-r.gcDone
}

func copyIPv4(dst *[4]byte, value any) bool {
	var ip net.IP
	switch v := value.(type) {
	case string:
		ip = net.ParseIP(v)
	case net.IP:
		ip = v
	}
	return copy(dst[:], ip.To4()) == 4
}

// Submit processes an IP packet. If the packet is not fragmented, it is
// returned as-is. If it completes a fragment group, the reassembled packet
// is returned. Otherwise nil is returned (fragment stored, waiting for more).
func (r *Reassembler) Submit(pkt *packet.Packet) *packet.Packet {
	if pkt == nil {
		return nil
	}
	ipLayer := pkt.GetLayer("IP")
	if ipLayer == nil {
		return pkt
	}

	fragVal, _ := ipLayer.Get("frag")
	frag, _ := fragVal.(uint16)

	moreFragments := (layers.IPFlags(frag) & 0x01) != 0
	offset := layers.IPFragOffset(frag)

	// Not fragmented: return as-is.
	if !moreFragments && offset == 0 {
		return pkt
	}

	// Extract key fields.
	srcVal, _ := ipLayer.Get("src")
	dstVal, _ := ipLayer.Get("dst")
	idVal, _ := ipLayer.Get("id")
	protoVal, _ := ipLayer.Get("proto")

	var key fragKey
	// The IP build hook defaults an unset source to 0.0.0.0.
	if v, ok := srcVal.(net.IP); srcVal == nil || ok && len(v) == 0 {
		srcVal = net.IPv4zero
	}
	if !copyIPv4(&key.src, srcVal) || !copyIPv4(&key.dst, dstVal) {
		return nil
	}
	key.id, _ = idVal.(uint16)
	key.proto, _ = protoVal.(uint8)

	// Fragment creates IP/Raw, optionally preceded by link headers.
	stack := pkt.Layers()
	first := slices.Index(stack, ipLayer) + 1
	if first >= len(stack) {
		return nil
	}
	var payload []byte
	if first == len(stack)-1 && stack[first].Proto() == "Raw" {
		v, _ := stack[first].Get("load")
		payload, _ = v.([]byte)
	}
	if payload == nil {
		var err error
		payload, err = pkt.BuildFrom(first)
		if err != nil {
			return nil
		}
	}
	if len(payload) == 0 {
		return nil
	}
	start := int(offset) * 8
	end := start + len(payload)
	r.mu.Lock()
	group := r.groups[key]
	// Once the final fragment arrives, the buffer length is fixed.
	if end > maxPayload || group != nil && (group.hasLast && end > len(group.data) ||
		!moreFragments && end < len(group.data)) {
		delete(r.groups, key)
		r.mu.Unlock()
		return nil
	}
	if group == nil {
		if len(r.groups) >= r.maxGroups {
			r.mu.Unlock()
			return nil
		}
		group = &fragGroup{}
		r.groups[key] = group
	}
	group.add(start, payload)
	group.lastSeen = time.Now()
	group.hasLast = group.hasLast || !moreFragments
	if !group.hasLast || group.received != len(group.data) {
		r.mu.Unlock()
		return nil
	}
	delete(r.groups, key)
	r.mu.Unlock()
	return r.buildReassembled(key, group.data)
}

func (r *Reassembler) buildReassembled(key fragKey, payload []byte) *packet.Packet {
	// Build a synthetic IP header for the reassembled packet.
	ip := layers.NewIP()
	_ = ip.Set("src", net.IP(key.src[:]).To4())
	_ = ip.Set("dst", net.IP(key.dst[:]).To4())
	_ = ip.Set("id", key.id)
	_ = ip.Set("proto", key.proto)
	_ = ip.Set("frag", uint16(0))
	_ = ip.Set("len", uint16(20+len(payload)))

	proto := "Raw"
	switch key.proto {
	case layers.IPProtoTCP:
		proto = "TCP"
	case layers.IPProtoUDP:
		proto = "UDP"
	case layers.IPProtoICMP:
		proto = "ICMP"
	}
	registry := r.registry
	if registry == nil {
		registry = packet.DefaultRegistry()
	}
	upper, err := registry.DissectByProto(payload, proto)
	if err != nil {
		return registry.NewFrom(ip, layers.NewRawWith(payload))
	}
	return upper.Insert(ip)
}

// gc periodically removes expired fragment groups.
func (r *Reassembler) gc() {
	defer close(r.gcDone)
	ticker := time.NewTicker(max(time.Nanosecond, r.timeout/2))
	defer ticker.Stop()

	for {
		select {
		case <-r.stopGC:
			return
		case <-ticker.C:
			r.sweep()
		}
	}
}

func (r *Reassembler) sweep() {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	for key, group := range r.groups {
		if now.Sub(group.lastSeen) > r.timeout {
			delete(r.groups, key)
		}
	}
}

// Stats returns the current number of active fragment groups.
func (r *Reassembler) Stats() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.groups)
}
