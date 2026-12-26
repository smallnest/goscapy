package layers

import (
	"net"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
)

// IP protocol numbers as assigned by IANA.
const (
	IPProtoICMP uint8 = 1
	IPProtoTCP  uint8 = 6
	IPProtoUDP  uint8 = 17
)

// NewIP creates an IPv4 header layer with sensible defaults.
// Defaults: version/ihl=0x45 (v4, 5 words), ttl=64, checksum=0 (auto-computed during Build).
func NewIP() *packet.Layer {
	return makeIPLayer()
}

var makeIPLayer = packet.NewLayerFactory("IP", func() []fields.Field {
	return []fields.Field{
		fields.NewByteField("verihl", 0x45), // version=4, ihl=5
		fields.NewByteField("tos", 0),
		fields.NewShortField("len", 20), // total length, updated during Build
		fields.NewShortField("id", 0),
		fields.NewShortField("frag", 0), // flags (3 bits) + fragment offset (13 bits)
		fields.NewByteField("ttl", 64),
		fields.NewByteField("proto", 0),
		fields.NewShortField("chksum", 0), // auto-computed during Build
		fields.NewIPField("src", nil),
		fields.NewIPField("dst", nil),
	}
})

// IPVersion extracts the version field from the verihl byte.
func IPVersion(verihl uint8) uint8 { return verihl >> 4 }

// IPIHL extracts the IHL field (in 32-bit words) from the verihl byte.
func IPIHL(verihl uint8) uint8 { return verihl & 0x0F }

// IPFlags extracts the 3-bit flags field from the frag short.
func IPFlags(frag uint16) uint8 { return uint8(frag >> 13) }

// IPFragOffset extracts the 13-bit fragment offset from the frag short.
func IPFragOffset(frag uint16) uint16 { return frag & 0x1FFF }

// ipBuildHook is called during Packet.Build() for IP layers.
// It auto-computes the total length and header checksum, writing directly into buf.
func ipBuildHook(pkt *packet.Packet, layerIdx int, upperBytes []byte, buf []byte) (int, error) {
	layer := pkt.Layers()[layerIdx]

	// Default src to 0.0.0.0 if unset so the kernel fills in the real source.
	if v, _ := layer.Get("src"); v == nil {
		_ = layer.Set("src", "0.0.0.0")
	} else if ip, ok := v.(net.IP); ok && len(ip) == 0 {
		_ = layer.Set("src", "0.0.0.0")
	}

	// Compute total length: header size + upper layer bytes.
	verihl, _ := layer.Get("verihl")
	headerSize := int(verihl.(uint8)&0x0F) * 4
	if headerSize < 20 {
		headerSize = 20
	}
	totalLen := uint16(headerSize + len(upperBytes))
	_ = layer.SetUint("len", uint64(totalLen))

	// Serialize with zero checksum into buf.
	_ = layer.SetUint("chksum", 0)
	n, err := layer.SerializeInto(buf)
	if err != nil {
		return 0, err
	}

	csum := IPChecksum(buf[:n])
	_ = layer.SetUint("chksum", uint64(csum))
	buf[10] = byte(csum >> 8)
	buf[11] = byte(csum)
	return n, nil
}
