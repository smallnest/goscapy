package packetlist

import (
	"bytes"
	"net"
	"slices"
	"strconv"

	"github.com/smallnest/goscapy/pkg/packet"
)

// SessionKey identifies a conversation. For IP-based traffic it is the
// canonicalized 5-tuple (protocol + unordered endpoint pair) so that both
// directions of a flow map to the same key. For non-IP traffic it falls back
// to a protocol-stack string.
type SessionKey string

// Sessions groups the list's packets into conversations, mirroring Scapy's
// pl.sessions(). Packets belonging to the same bidirectional flow (TCP/UDP
// 5-tuple, ICMP by host pair, or otherwise by stack signature) are collected
// into their own PacketList, preserving capture order within each session.
//
// The returned map is keyed by SessionKey; use SessionKeys for a stable,
// sorted ordering.
func (pl *PacketList) Sessions() map[SessionKey]*PacketList {
	sessions := make(map[SessionKey]*PacketList)
	for _, e := range pl.entries {
		key := sessionKey(e.Packet)
		s, ok := sessions[key]
		if !ok {
			s = &PacketList{name: string(key)}
			sessions[key] = s
		}
		s.entries = append(s.entries, e)
	}
	return sessions
}

// SessionKeys returns the keys of Sessions() in a stable, sorted order.
func (pl *PacketList) SessionKeys() []SessionKey {
	seen := make(map[SessionKey]struct{})
	for _, e := range pl.entries {
		seen[sessionKey(e.Packet)] = struct{}{}
	}
	keys := make([]SessionKey, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// sessionKey computes the canonical conversation key for a packet.
func sessionKey(pkt *packet.Packet) SessionKey {
	ip := pkt.GetLayer("IP")
	if ip == nil {
		ip = pkt.GetLayer("IPv6")
	}
	if ip == nil {
		return SessionKey(pkt.String())
	}

	// Preserve transport priority even for nested packets.
	proto := "IP"
	var transport *packet.Layer
	for _, name := range [...]string{"TCP", "UDP", "SCTP"} {
		if transport = pkt.GetLayer(name); transport != nil {
			proto = name
			break
		}
	}
	var src, dst [64]byte
	a := endpoint(src[:0], ip, "src", transport, "sport")
	b := endpoint(dst[:0], ip, "dst", transport, "dport")
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	return SessionKey(proto + " " + string(a) + " <> " + string(b))
}

// Format in caller-owned scratch space so only the final key escapes.
func endpoint(buf []byte, ip *packet.Layer, addr string, transport *packet.Layer, port string) []byte {
	v, _ := ip.Get(addr)
	var address net.IP
	switch t := v.(type) {
	case net.IP:
		address = t
	case string:
		address = net.ParseIP(t)
	case []byte:
		address = t
	}
	if len(address) == net.IPv4len || len(address) == net.IPv6len {
		buf, _ = address.AppendText(buf)
	} else {
		buf = append(buf, address.String()...)
	}
	if transport == nil {
		return buf
	}
	value, _ := transport.Get(port)
	n, _ := value.(uint16)
	return strconv.AppendUint(append(buf, ':'), uint64(n), 10)
}
