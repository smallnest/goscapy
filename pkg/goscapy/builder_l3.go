package goscapy

import (
	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
)

// IPBuilder builds IPv4 header layers.
type IPBuilder struct{ stackBuilder }

// NewIP creates an IPv4 header builder with sensible defaults (v4, ttl=64).
func NewIP() *IPBuilder {
	return &IPBuilder{stackBuilder{layers.NewIP()}}
}

// SrcIP sets the source IP address (e.g. "192.168.1.1").
func (b *IPBuilder) SrcIP(ip string) *IPBuilder {
	_ = b.layer.Set("src", ip)
	return b
}

// DstIP sets the destination IP address.
func (b *IPBuilder) DstIP(ip string) *IPBuilder {
	_ = b.layer.Set("dst", ip)
	return b
}

// TTL sets the time-to-live field.
func (b *IPBuilder) TTL(ttl uint8) *IPBuilder {
	_ = b.layer.Set("ttl", ttl)
	return b
}

// Proto sets the protocol field (e.g. layers.IPProtoTCP).
func (b *IPBuilder) Proto(p uint8) *IPBuilder {
	_ = b.layer.Set("proto", p)
	return b
}

// ID sets the identification field.
func (b *IPBuilder) ID(id uint16) *IPBuilder {
	_ = b.layer.Set("id", id)
	return b
}

// Frag sets the IPv4 flags and fragment offset field.
func (b *IPBuilder) Frag(f uint16) *IPBuilder {
	_ = b.layer.SetUint("frag", uint64(f))
	return b
}

// ICMPBuilder builds ICMP message layers.
type ICMPBuilder struct {
	layer *packet.Layer
}

// NewICMP creates an ICMP message builder (default: Echo Request, type=8).
func NewICMP() *ICMPBuilder {
	return &ICMPBuilder{layer: layers.NewICMP()}
}

func (b *ICMPBuilder) Layer() *packet.Layer { return b.layer }

// Type sets the ICMP type field.
func (b *ICMPBuilder) Type(t uint8) *ICMPBuilder {
	_ = b.layer.Set("type", t)
	return b
}

// Code sets the ICMP code field.
func (b *ICMPBuilder) Code(c uint8) *ICMPBuilder {
	_ = b.layer.Set("code", c)
	return b
}

// ID sets the ICMP identifier field.
func (b *ICMPBuilder) ID(id uint16) *ICMPBuilder {
	_ = b.layer.Set("id", id)
	return b
}

// Seq sets the ICMP sequence number field.
func (b *ICMPBuilder) Seq(seq uint16) *ICMPBuilder {
	_ = b.layer.Set("seq", seq)
	return b
}

// ARPBuilder builds ARP message layers.
type ARPBuilder struct{ stackBuilder }

// NewARP creates an ARP message builder with sensible defaults for Ethernet+IPv4.
func NewARP() *ARPBuilder {
	return &ARPBuilder{stackBuilder{layers.NewARP()}}
}

// Op sets the ARP operation (layers.ARPWhoHas or layers.ARPIsAt).
func (b *ARPBuilder) Op(op uint16) *ARPBuilder {
	_ = b.layer.Set("op", op)
	return b
}

// SrcMAC sets the sender hardware address.
func (b *ARPBuilder) SrcMAC(mac string) *ARPBuilder {
	_ = b.layer.Set("hwsrc", mac)
	return b
}

// SrcIP sets the sender protocol address.
func (b *ARPBuilder) SrcIP(ip string) *ARPBuilder {
	_ = b.layer.Set("psrc", ip)
	return b
}

// DstMAC sets the target hardware address.
func (b *ARPBuilder) DstMAC(mac string) *ARPBuilder {
	_ = b.layer.Set("hwdst", mac)
	return b
}

// DstIP sets the target protocol address.
func (b *ARPBuilder) DstIP(ip string) *ARPBuilder {
	_ = b.layer.Set("pdst", ip)
	return b
}

// IPv6Builder builds IPv6 header layers.
type IPv6Builder struct{ stackBuilder }

// NewIPv6 creates an IPv6 header builder with defaults (v6, hop limit=64).
func NewIPv6() *IPv6Builder {
	return &IPv6Builder{stackBuilder{layers.NewIPv6()}}
}

// SrcIP sets the source IPv6 address.
func (b *IPv6Builder) SrcIP(ip string) *IPv6Builder {
	_ = b.layer.Set("src", ip)
	return b
}

// DstIP sets the destination IPv6 address.
func (b *IPv6Builder) DstIP(ip string) *IPv6Builder {
	_ = b.layer.Set("dst", ip)
	return b
}

// NH sets the next header field.
func (b *IPv6Builder) NH(nh uint8) *IPv6Builder {
	_ = b.layer.Set("nh", nh)
	return b
}

// HLim sets the hop limit field.
func (b *IPv6Builder) HLim(hlim uint8) *IPv6Builder {
	_ = b.layer.Set("hlim", hlim)
	return b
}

// TC sets the traffic class field (updates the combined ver_tc_fl field).
func (b *IPv6Builder) TC(tc uint8) *IPv6Builder {
	v, _ := b.layer.Get("ver_tc_fl")
	fl := layers.IPv6FlowLabel(v.(uint32))
	_ = b.layer.Set("ver_tc_fl", layers.MakeIPv6VerTCFL(tc, fl))
	return b
}

// FL sets the flow label field (updates the combined ver_tc_fl field).
func (b *IPv6Builder) FL(fl uint32) *IPv6Builder {
	v, _ := b.layer.Get("ver_tc_fl")
	tc := layers.IPv6TrafficClass(v.(uint32))
	_ = b.layer.Set("ver_tc_fl", layers.MakeIPv6VerTCFL(tc, fl))
	return b
}

// ICMPv6Builder builds ICMPv6 base header layers.
type ICMPv6Builder struct{ stackBuilder }

// NewICMPv6 creates an ICMPv6 base header builder (default: Echo Request, type=128).
func NewICMPv6() *ICMPv6Builder {
	return &ICMPv6Builder{stackBuilder{layers.NewICMPv6()}}
}

// Type sets the ICMPv6 type field.
func (b *ICMPv6Builder) Type(t uint8) *ICMPv6Builder {
	_ = b.layer.Set("type", t)
	return b
}

// Code sets the ICMPv6 code field.
func (b *ICMPv6Builder) Code(c uint8) *ICMPv6Builder {
	_ = b.layer.Set("code", c)
	return b
}
