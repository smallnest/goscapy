package layers

import (
	"fmt"
	"slices"

	"github.com/smallnest/goscapy/pkg/packet"
)

// DefaultFragSize is the default payload size per fragment used by Fragment
// when no explicit size is given. 1480 = 1500 (typical Ethernet MTU) - 20
// (IPv4 header), and is a multiple of 8 as required for fragment offsets.
const DefaultFragSize = 1480

// Fragment splits an IPv4 packet into a list of fragment packets, each
// carrying at most fragSize bytes of the original L4 payload. It mirrors
// Scapy's fragment(pkt, fragsize).
//
// The input packet must contain an IP layer. Everything above the IP header
// (TCP/UDP/ICMP/Raw/...) is treated as the fragmentable payload: it is built
// once, then sliced into fragSize-byte chunks. Each returned packet has its
// own IP header copied from the original with the fragment offset and MF
// (More Fragments) flag set appropriately; lower layers (e.g. Ethernet) are
// preserved on every fragment.
//
// fragSize is rounded down to the nearest multiple of 8 (the fragment-offset
// granularity). If fragSize <= 0, DefaultFragSize is used. If the payload
// already fits in a single fragment, a one-element slice containing a copy of
// the packet is returned.
func Fragment(pkt *packet.Packet, fragSize int) ([]*packet.Packet, error) {
	return fragment(pkt, fragSize, "IP", 0)
}

// Fragment6 splits an IPv6 packet into fragments using an IPv6 Fragment
// extension header (RFC 8200), mirroring Scapy's fragment6(). It inserts a
// Fragment header between the IPv6 header and the payload, slicing the
// per-fragment payload to at most fragSize bytes (rounded down to a multiple
// of 8). The id field of every fragment is set to fragID so a receiver can
// reassemble the group.
//
// The input packet must contain an IPv6 layer. If fragSize <= 0,
// DefaultFragSize is used. If the payload already fits, a one-element slice
// containing a copy of the packet is returned.
func Fragment6(pkt *packet.Packet, fragSize int, fragID uint32) ([]*packet.Packet, error) {
	return fragment(pkt, fragSize, "IPv6", fragID)
}

func fragment(pkt *packet.Packet, size int, proto string, id uint32) ([]*packet.Packet, error) {
	ip := pkt.GetLayer(proto)
	if ip == nil {
		if proto == "IP" {
			return nil, fmt.Errorf("layers: Fragment: packet has no IP layer")
		}
		return nil, fmt.Errorf("layers: Fragment6: packet has no IPv6 layer")
	}
	first := slices.Index(pkt.Layers(), ip) + 1
	if first == pkt.Len() {
		return []*packet.Packet{pkt.Copy()}, nil
	}
	payload, err := pkt.BuildFrom(first)
	if err != nil {
		return nil, err
	}
	limit := 65535
	if proto == "IP" {
		limit -= 20
	}
	if len(payload) > limit {
		return nil, fmt.Errorf("layers: %s payload exceeds %d bytes", proto, limit)
	}
	if size <= 0 {
		size = DefaultFragSize
	}
	size = max(8, size-size%8)
	if len(payload) <= size {
		return []*packet.Packet{pkt.Copy()}, nil
	}

	if proto == "IPv6" {
		// The 8-byte extension header counts toward the IPv6 payload limit.
		size = min(size, (65535-8)&^7)
	}
	result := make([]*packet.Packet, 0, (len(payload)+size-1)/size)
	for off := 0; off < len(payload); off += size {
		end := min(off+size, len(payload))
		f := packet.New()
		for _, l := range pkt.Layers()[:first] {
			f.Push(l.Copy())
		}
		header := f.Last()
		more := end < len(payload)
		if proto == "IP" {
			v, _ := ip.Get("frag")
			flags, _ := v.(uint16)
			field := flags&0x4000 | uint16(off/8) // preserve DF
			if more {
				field |= 0x2000
			}
			_ = header.Set("frag", field)
		} else {
			nh, _ := ip.Get("nh")
			_ = header.Set("nh", IPv6ExtHdrFragment)
			ext := NewIPv6Fragment()
			_ = ext.Set("nh", nh)
			field := uint16(off) // aligned byte offset leaves three low bits free
			if more {
				field |= 1
			}
			_ = ext.Set("frag", field)
			_ = ext.Set("id", id)
			f.Push(ext)
		}
		result = append(result, f.Push(NewRawWith(payload[off:end:end])))
	}
	return result, nil
}
