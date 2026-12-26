package layers

import (
	"fmt"
	"net"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
)

// ICMPv6 type constants.
const (
	ICMPv6DestUnreach  uint8 = 1
	ICMPv6PacketTooBig uint8 = 2
	ICMPv6TimeExceed   uint8 = 3
	ICMPv6ParamProblem uint8 = 4
	ICMPv6EchoRequest  uint8 = 128
	ICMPv6EchoReply    uint8 = 129
)

// NewICMPv6 creates a 4-byte ICMPv6 base header (type, code, checksum).
// Sub-type layers (Echo, NDP, etc.) stack above this header.
func NewICMPv6() *packet.Layer {
	return packet.NewLayer("ICMPv6", []fields.Field{
		fields.NewByteField("type", ICMPv6EchoRequest),
		fields.NewByteField("code", 0),
		fields.NewShortField("chksum", 0), // auto-computed during Build
	})
}

// NewICMPv6Echo creates an ICMPv6 Echo body layer (id, seq, data).
// Use with IPv6/ICMPv6: NewIPv6().Over(NewICMPv6(), NewICMPv6Echo(id, seq))
func NewICMPv6Echo(id, seq uint16) *packet.Layer {
	return packet.NewLayer("ICMPv6 Echo", []fields.Field{
		fields.NewShortField("id", id),
		fields.NewShortField("seq", seq),
		fields.NewStrField("data", ""),
	})
}

// NewICMPv6EchoReply creates an ICMPv6 Echo Reply body layer.
func NewICMPv6EchoReply(id, seq uint16) *packet.Layer {
	return packet.NewLayer("ICMPv6 Echo Reply", []fields.Field{
		fields.NewShortField("id", id),
		fields.NewShortField("seq", seq),
		fields.NewStrField("data", ""),
	})
}

// Factory wrappers for layer registration.
func newICMPv6EchoLayer() *packet.Layer      { return NewICMPv6Echo(0, 0) }
func newICMPv6EchoReplyLayer() *packet.Layer { return NewICMPv6EchoReply(0, 0) }

// icmpv6BuildHook is called during Packet.Build() for ICMPv6 layers.
// It auto-computes the ICMPv6 checksum using the IPv6 pseudo-header,
// writing directly into buf.
func icmpv6BuildHook(pkt *packet.Packet, layerIdx int, upperBytes []byte, buf []byte) (int, error) {
	layer := pkt.Layers()[layerIdx]

	// Find IPv6 layer below for src/dst addresses.
	srcIP, dstIP, err := findIPv6Addresses(pkt, layerIdx)
	if err != nil {
		return 0, err
	}

	// Serialize header with zero checksum into buf.
	_ = layer.SetUint("chksum", 0)
	n, err := layer.SerializeInto(buf)
	if err != nil {
		return 0, err
	}

	csum := checksumIPv6Pseudo(srcIP[:], dstIP[:], IPv6NextHdrICMP, buf[:n], upperBytes)
	_ = layer.SetUint("chksum", uint64(csum))
	buf[2] = byte(csum >> 8)
	buf[3] = byte(csum)
	return n, nil
}

// findIPv6Addresses searches downward from layerIdx to find the nearest IPv6 layer
// and returns its src and dst IP addresses as 16-byte arrays.
func findIPv6Addresses(pkt *packet.Packet, layerIdx int) (srcIP, dstIP [net.IPv6len]byte, err error) {
	layers := pkt.Layers()
	for i := layerIdx - 1; i >= 0; i-- {
		if layers[i].Proto() == "IPv6" {
			ipLayer := layers[i]
			src, _ := ipLayer.Get("src")
			dst, _ := ipLayer.Get("dst")

			if !readIPBytes(&srcIP, src, net.IPv6len) || !readIPBytes(&dstIP, dst, net.IPv6len) {
				return srcIP, dstIP, fmt.Errorf("layers: IPv6 addresses not set for ICMPv6 checksum")
			}
			return srcIP, dstIP, nil
		}
	}
	return srcIP, dstIP, fmt.Errorf("layers: no IPv6 layer found below layer %d for ICMPv6 checksum", layerIdx)
}
