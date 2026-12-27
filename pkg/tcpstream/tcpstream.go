// Package tcpstream implements TCP stream reassembly.
//
// It tracks TCP sessions by (src_ip, src_port, dst_ip, dst_port), reassembles
// segments in sequence-number order, handles overlaps and retransmissions,
// and exposes bidirectional byte streams for application-layer analysis.
package tcpstream

import (
	"bytes"

	"net"
	"slices"
	"sync"
	"time"

	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
)

const (
	defaultStreamTimeout = 120 * time.Second
	defaultMaxStreams    = 4096
	maxStreamBytes       = 16 * 1024 * 1024 // 16 MB per direction
)

// StreamKey identifies one half of a TCP conversation (one direction).
type StreamKey struct {
	SrcIP   [16]byte // supports both IPv4 (first 4 bytes) and IPv6
	DstIP   [16]byte
	SrcPort uint16
	DstPort uint16
}

// StreamID identifies a full TCP conversation (both directions).
// The canonical form has the smaller (IP, port) tuple first.
type StreamID struct {
	A, B StreamKey
}

func (k StreamKey) reverse() StreamKey {
	return StreamKey{SrcIP: k.DstIP, DstIP: k.SrcIP, SrcPort: k.DstPort, DstPort: k.SrcPort}
}

func (k StreamKey) id() StreamID {
	reverse := k.reverse()
	if c := bytes.Compare(k.SrcIP[:], k.DstIP[:]); c < 0 || c == 0 && k.SrcPort < k.DstPort {
		return StreamID{k, reverse}
	}
	return StreamID{reverse, k}
}

func makeKey(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) StreamKey {
	k := StreamKey{SrcPort: srcPort, DstPort: dstPort}
	ip4 := srcIP.To4()
	if ip4 != nil {
		copy(k.SrcIP[:], ip4)
	} else {
		copy(k.SrcIP[:], srcIP.To16())
	}
	ip4 = dstIP.To4()
	if ip4 != nil {
		copy(k.DstIP[:], ip4)
	} else {
		copy(k.DstIP[:], dstIP.To16())
	}
	return k
}

// Direction indicates which half of the conversation.
type Direction int

const (
	DirUnknown Direction = iota
	DirClientToServer
	DirServerToClient
)

// Allocate only blocks containing out-of-order bytes. Duplicate and
// overlapping segments share storage, even for one-byte retransmissions.
const blockSize = 1024

type block struct {
	data    [blockSize]byte
	present [blockSize / 8]byte
	end     int
}

func (b *block) has(i int) bool { return b.present[i/8]&(1<<(i%8)) != 0 }

type halfStream struct {
	base    uint32
	started bool
	buf     bytes.Buffer
	pending map[int]*block
}

type tcpStream struct {
	clientKey      StreamKey
	client, server halfStream
	lastSeen       time.Time
}

// TCPStream is the public view of a reassembled TCP stream.
type TCPStream struct {
	ID          StreamID
	ClientBytes []byte    // client → server bytes
	ServerBytes []byte    // server → client bytes
	Direction   Direction // packet direction for Submit, DirUnknown for ReadStream
}

// Reassembler reassembles TCP segments into ordered byte streams.
type Reassembler struct {
	mu         sync.Mutex
	streams    map[StreamID]*tcpStream
	timeout    time.Duration
	maxStreams int
	stopGC     chan struct{}
	closeOnce  sync.Once
	gcDone     chan struct{}
}

// Option configures a Reassembler.
type Option func(*Reassembler)

// WithStreamTimeout sets the stream expiration timeout (default 120s). Non-positive values are ignored.
func WithStreamTimeout(d time.Duration) Option {
	return func(r *Reassembler) {
		if d > 0 {
			r.timeout = d
		}
	}
}

// WithMaxStreams sets the maximum concurrent streams (DoS protection).
func WithMaxStreams(n int) Option {
	return func(r *Reassembler) { r.maxStreams = n }
}

// New creates a TCP stream Reassembler with the given options.
// Call Close() to stop the background GC goroutine.
func New(opts ...Option) *Reassembler {
	r := &Reassembler{
		streams:    make(map[StreamID]*tcpStream),
		timeout:    defaultStreamTimeout,
		maxStreams: defaultMaxStreams,
		stopGC:     make(chan struct{}),
		gcDone:     make(chan struct{}),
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

// Submit processes a TCP packet and returns an independent snapshot for
// data (including retransmissions and gaps) or FIN. Other packets return nil.
func (r *Reassembler) Submit(pkt *packet.Packet) *TCPStream {
	return r.submit(pkt, true).clone()
}

// Add processes a packet without copying the accumulated stream. For offline
// analysis, call Add for each packet, then use StreamIDs and ReadStream.
func (r *Reassembler) Add(pkt *packet.Packet) { r.submit(pkt, false) }

func (r *Reassembler) submit(pkt *packet.Packet, snapshot bool) *TCPStream {
	if pkt == nil {
		return nil
	}
	tcp := pkt.GetLayer("TCP")
	if tcp == nil {
		return nil
	}
	ip := pkt.GetLayer("IP")
	if ip == nil {
		ip = pkt.GetLayer("IPv6")
	}
	if ip == nil {
		return nil
	}
	flagsVal, _ := tcp.Get("flags")
	flags, _ := flagsVal.(uint8)
	syn, rst := flags&layers.TCPSyn != 0, flags&layers.TCPRst != 0
	var data []byte
	if !rst {
		data = extractTCPPayload(pkt, tcp)
		if len(data) == 0 && !syn && flags&layers.TCPFin == 0 {
			return nil
		}
	}
	src, dst := extractIP(ip, "src"), extractIP(ip, "dst")
	if src.To16() == nil || dst.To16() == nil {
		return nil
	}
	sportVal, _ := tcp.Get("sport")
	dportVal, _ := tcp.Get("dport")
	seqVal, _ := tcp.Get("seq")
	sport, _ := sportVal.(uint16)
	dport, _ := dportVal.(uint16)
	seq, _ := seqVal.(uint32)
	key := makeKey(src, sport, dst, dport)
	id := key.id()

	r.mu.Lock()
	defer r.mu.Unlock()
	if rst {
		delete(r.streams, id)
		return nil
	}
	s := r.streams[id]
	if s == nil {
		if len(r.streams) >= r.maxStreams {
			return nil
		}
		s = &tcpStream{clientKey: key}
		// A capture may start at the second packet of the handshake.
		if syn && flags&layers.TCPAck != 0 {
			s.clientKey = key.reverse()
		}
		r.streams[id] = s
	}
	s.lastSeen = time.Now()
	h := &s.client
	direction := DirClientToServer
	if key != s.clientKey {
		h = &s.server
		direction = DirServerToClient
	}
	if syn {
		seq++ // SYN occupies one sequence number even when carrying data.
	}
	if !h.started {
		h.base = seq
		h.started = true
	}
	if len(data) > 0 && !h.insert(seq, data) {
		delete(r.streams, id)
		return nil
	}
	if !snapshot || len(data) == 0 && flags&layers.TCPFin == 0 {
		return nil
	}
	return s.view(id, direction)
}

// Use signed relative offsets so sequence wraparound preserves byte order.
func (h *halfStream) insert(seq uint32, data []byte) bool {
	off := int(int32(seq - h.base))
	start := h.buf.Len()
	if len(data) > maxStreamBytes {
		return false
	}
	if off > maxStreamBytes-len(data) {
		// Ignore distant gaps. Drop a stream that grows past the limit.
		return off > start
	}
	if off+len(data) <= start {
		return true
	}
	if off > start {
		h.queue(off, data)
		return true
	}
	h.buf.Write(data[start-off:])
	if len(h.pending) != 0 {
		h.drain(start)
	}
	return true
}

// Keep the first queued copy of each byte. Data arriving at the current
// stream position takes priority over queued bytes it covers.
func (h *halfStream) queue(off int, data []byte) {
	if h.pending == nil {
		h.pending = make(map[int]*block)
	}
	for len(data) > 0 {
		index, pos := off/blockSize, off%blockSize
		b := h.pending[index]
		if b == nil {
			b = &block{}
			h.pending[index] = b
		}
		n := min(len(data), blockSize-pos)
		for i, c := range data[:n] {
			j := pos + i
			if !b.has(j) {
				b.data[j] = c
				b.present[j/8] |= 1 << (j % 8)
			}
		}
		b.end = max(b.end, pos+n)
		off += n
		data = data[n:]
	}
}

// Drop blocks covered by the new segment, then consume the contiguous prefix.
func (h *halfStream) drain(start int) {
	for i := start / blockSize; i < h.buf.Len()/blockSize; i++ {
		delete(h.pending, i)
	}
	for len(h.pending) > 0 {
		index, pos := h.buf.Len()/blockSize, h.buf.Len()%blockSize
		b := h.pending[index]
		if b == nil {
			return
		}
		end := pos
		for end < b.end && b.has(end) {
			end++
		}
		h.buf.Write(b.data[pos:end])
		if end < b.end {
			return
		}
		delete(h.pending, index)
	}
	h.pending = nil
}

// Capture slice headers under the lock. Both buffers are append-only, so
// cloning these prefixes after unlocking does not stall unrelated streams.
func (s *tcpStream) view(id StreamID, d Direction) *TCPStream {
	return &TCPStream{ID: id, Direction: d, ClientBytes: s.client.buf.Bytes(), ServerBytes: s.server.buf.Bytes()}
}

func (v *TCPStream) clone() *TCPStream {
	if v != nil {
		v.ClientBytes = bytes.Clone(v.ClientBytes)
		v.ServerBytes = bytes.Clone(v.ServerBytes)
	}
	return v
}

// ReadStream returns an independent snapshot, or nil for an unknown ID.
func (r *Reassembler) ReadStream(id StreamID) *TCPStream {
	r.mu.Lock()
	var v *TCPStream
	if s := r.streams[id]; s != nil {
		v = s.view(id, DirUnknown)
	}
	r.mu.Unlock()
	return v.clone()
}

// StreamIDs returns all active stream IDs.
func (r *Reassembler) StreamIDs() []StreamID {
	r.mu.Lock()
	defer r.mu.Unlock()

	ids := make([]StreamID, 0, len(r.streams))
	for id := range r.streams {
		ids = append(ids, id)
	}
	return ids
}

// RemoveStream removes a stream from the reassembler.
func (r *Reassembler) RemoveStream(id StreamID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.streams, id)
}

// Stats returns the number of active streams.
func (r *Reassembler) Stats() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.streams)
}

// gc periodically removes expired streams.
func (r *Reassembler) gc() {
	defer close(r.gcDone)
	ticker := time.NewTicker(max(time.Nanosecond, r.timeout/4))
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
	for id, s := range r.streams {
		if now.Sub(s.lastSeen) > r.timeout {
			delete(r.streams, id)
		}
	}
}

// extractIP extracts an IP address from a layer field.
func extractIP(layer *packet.Layer, field string) net.IP {
	v, err := layer.Get(field)
	if err != nil {
		return nil
	}
	switch ip := v.(type) {
	case net.IP:
		return ip
	case string:
		return net.ParseIP(ip)
	}
	return nil
}

// Build only layers after TCP. Link and extension headers are not payload.
func extractTCPPayload(pkt *packet.Packet, tcp *packet.Layer) []byte {
	stack := pkt.Layers()
	first := slices.Index(stack, tcp) + 1
	if first == len(stack) {
		return nil
	}
	if first == len(stack)-1 && stack[first].Proto() == "Raw" {
		v, _ := stack[first].Get("load")
		switch data := v.(type) {
		case []byte:
			return data
		case string:
			return []byte(data)
		}
	}
	payload, _ := pkt.BuildFrom(first)
	return payload
}
