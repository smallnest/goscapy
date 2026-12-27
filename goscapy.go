package goscapy

import (
	builder "github.com/smallnest/goscapy/pkg/goscapy"
	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
)

// Packet is the layered network packet returned by [New] and [Parse].
type Packet = packet.Packet

// Layer is implemented by protocol builders and raw layers accepted by [New].
type Layer = builder.LayerBuilder

// New stacks layers from outermost to innermost and applies field bindings.
// Pass at least one layer. New retains the supplied layers without copying
// them; use fresh builders or layers for independent packets.
func New(first Layer, rest ...Layer) *Packet {
	size := 1 + len(rest)
	var pkt *Packet
	var stack []*packet.Layer
	if size <= 4 {
		frame := new(struct {
			Packet
			layers [4]*packet.Layer
		})
		pkt = &frame.Packet
		stack = frame.layers[:size:size]
	} else {
		pkt = new(Packet)
		stack = make([]*packet.Layer, size)
	}
	stack[0] = first.Layer()
	for index, layer := range rest {
		stack[index+1] = layer.Layer()
	}
	*pkt = *packet.NewFrom(stack...)
	pkt.Sync()
	return pkt
}

// Parse dissects an Ethernet frame into a layered packet.
func Parse(raw []byte) (*Packet, error) {
	return ParseAs(raw, "Ethernet")
}

// ParseAs dissects raw starting at a registered protocol, such as "Ethernet",
// "IP", or "IPv6". Protocol names are case-sensitive.
func ParseAs(raw []byte, protocol string) (*Packet, error) {
	return packet.DissectByProto(raw, protocol)
}

// Field returns the named field from the first layer matching protocol.
// It returns false when pkt or layer is nil, the field is missing, or its value
// is not type T. A valid zero value returns true.
func Field[T any](pkt *Packet, protocol, name string) (T, bool) {
	var zero T
	if pkt == nil {
		return zero, false
	}
	return packet.Field[T](pkt.GetLayer(protocol), name)
}

// Ethernet creates an Ethernet builder with source and destination MAC
// addresses set.
func Ethernet(src, dst string) *builder.EthernetBuilder {
	return builder.NewEthernet().SrcMAC(src).DstMAC(dst)
}

// IP creates an IPv4 builder with source and destination addresses set.
func IP(src, dst string) *builder.IPBuilder {
	return builder.NewIP().SrcIP(src).DstIP(dst)
}

// IPv6 creates an IPv6 builder with source and destination addresses set.
func IPv6(src, dst string) *builder.IPv6Builder {
	return builder.NewIPv6().SrcIP(src).DstIP(dst)
}

// UDP creates a UDP builder with source and destination ports set.
func UDP(src, dst uint16) *builder.UDPBuilder {
	return builder.NewUDP().SrcPort(src).DstPort(dst)
}

// TCP creates a TCP builder with source and destination ports set.
func TCP(src, dst uint16) *builder.TCPBuilder {
	return builder.NewTCP().SrcPort(src).DstPort(dst)
}

// ICMP creates an ICMP builder with type and code set.
func ICMP(typ, code uint8) *builder.ICMPBuilder {
	return builder.NewICMP().Type(typ).Code(code)
}

// ICMPv6 creates an ICMPv6 base-header builder with type and code set.
func ICMPv6(typ, code uint8) *builder.ICMPv6Builder {
	return builder.NewICMPv6().Type(typ).Code(code)
}

// ICMPv6Echo creates an ICMPv6 Echo body layer (identifier and sequence).
func ICMPv6Echo(id, seq uint16) *packet.Layer {
	return layers.NewICMPv6Echo(id, seq)
}

// Raw wraps payload bytes as a Raw layer.
func Raw(data []byte) *packet.Layer {
	return layers.NewRawWith(data)
}
