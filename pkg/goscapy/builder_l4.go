package goscapy

import (
	"github.com/smallnest/goscapy/pkg/layers"
)

// TCPBuilder builds TCP header layers.
type TCPBuilder struct{ stackBuilder }

// NewTCP creates a TCP header builder with sensible defaults.
func NewTCP() *TCPBuilder {
	return &TCPBuilder{stackBuilder{layers.NewTCP()}}
}

// SrcPort sets the source port.
func (b *TCPBuilder) SrcPort(p uint16) *TCPBuilder {
	_ = b.layer.SetUint("sport", uint64(p))
	return b
}

// DstPort sets the destination port.
func (b *TCPBuilder) DstPort(p uint16) *TCPBuilder {
	_ = b.layer.SetUint("dport", uint64(p))
	return b
}

// Flags sets the TCP flags byte (e.g. layers.TCPSyn | layers.TCPAck).
func (b *TCPBuilder) Flags(f uint8) *TCPBuilder {
	_ = b.layer.Set("flags", f)
	return b
}

// Seq sets the sequence number.
func (b *TCPBuilder) Seq(s uint32) *TCPBuilder {
	_ = b.layer.SetUint("seq", uint64(s))
	return b
}

// Ack sets the acknowledgment number.
func (b *TCPBuilder) Ack(a uint32) *TCPBuilder {
	_ = b.layer.SetUint("ack", uint64(a))
	return b
}

// Window sets the window size.
func (b *TCPBuilder) Window(w uint16) *TCPBuilder {
	_ = b.layer.SetUint("window", uint64(w))
	return b
}

// Options sets TCP options. Serialization pads them to a 4-byte boundary.
func (b *TCPBuilder) Options(opts ...layers.TCPOption) *TCPBuilder {
	_ = b.layer.Set("options", opts)
	return b
}

// UDPBuilder builds UDP header layers.
type UDPBuilder struct{ stackBuilder }

// NewUDP creates a UDP header builder with sensible defaults.
func NewUDP() *UDPBuilder {
	return &UDPBuilder{stackBuilder{layers.NewUDP()}}
}

// SrcPort sets the source port.
func (b *UDPBuilder) SrcPort(p uint16) *UDPBuilder {
	_ = b.layer.SetUint("sport", uint64(p))
	return b
}

// DstPort sets the destination port.
func (b *UDPBuilder) DstPort(p uint16) *UDPBuilder {
	_ = b.layer.SetUint("dport", uint64(p))
	return b
}
