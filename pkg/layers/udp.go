package layers

import (
	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
)

// NewUDP creates a UDP header layer with sensible defaults.
// Defaults: len=8 (header only, no payload), checksum=0 (auto-computed during Build).
func NewUDP() *packet.Layer {
	return makeUDPLayer()
}

var makeUDPLayer = packet.NewLayerFactory("UDP", func() []fields.Field {
	return []fields.Field{
		fields.NewShortField("sport", 0),  // source port
		fields.NewShortField("dport", 0),  // destination port
		fields.NewShortField("len", 8),    // length (header + payload), updated during Build
		fields.NewShortField("chksum", 0), // auto-computed during Build
	}
})

// NewUDPWith creates a UDP header with the given source and destination ports.
func NewUDPWith(sport, dport uint16) *packet.Layer {
	l := NewUDP()
	_ = l.SetUint("sport", uint64(sport))
	_ = l.SetUint("dport", uint64(dport))
	return l
}

func udpBuildHook(pkt *packet.Packet, layerIdx int, upperBytes []byte, buf []byte) (int, error) {
	layer := pkt.Layers()[layerIdx]

	// Compute total length: header (8) + upper payload.
	totalLen := uint16(8 + len(upperBytes))
	_ = layer.SetUint("len", uint64(totalLen))

	return encodeChecksum(pkt, layerIdx, upperBytes, buf)
}

func finalizeUDP(pkt *packet.Packet, layerIdx int, upperBytes, buf []byte) error {
	layer := pkt.Layers()[layerIdx]

	// Compute checksum without concatenation.
	addr, err := findIPAddressesAny(pkt, layerIdx)
	if err != nil {
		return err
	}

	var csum uint16
	if addr.isV6 {
		csum = checksumIPv6Pseudo(addr.src[:addr.size], addr.dst[:addr.size], IPv6NextHdrUDP, buf, upperBytes)
	} else {
		csum = checksumIPv4Pseudo(addr.src[:addr.size], addr.dst[:addr.size], 17, buf, upperBytes)
	}
	if csum == 0 {
		csum = 0xFFFF // RFC 768: 0 means "no checksum", use 0xFFFF instead
	}
	_ = layer.SetUint("chksum", uint64(csum))
	buf[6] = byte(csum >> 8)
	buf[7] = byte(csum)
	return nil
}
