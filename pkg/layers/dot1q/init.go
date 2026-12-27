package dot1q

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("Dot1Q", NewDot1QLayer)
	r.RegisterHeuristic("Ethernet", "type", TPID8021Q, "Dot1Q")
	r.RegisterHeuristic("Ethernet", "type", TPID8021AD, "Dot1Q")
	r.RegisterBinding("Dot1Q", "Ethernet", "type", TPID8021Q)

	// Dot1Q uses "type" field to determine the next upper-layer protocol.
	r.RegisterKeyField("Dot1Q", "type")

	// Dot1Q "type" → upper protocol.
	r.RegisterNextLayer("Dot1Q", uint64(0x0800), "IP")
	r.RegisterNextLayer("Dot1Q", uint64(0x0806), "ARP")
	r.RegisterNextLayer("Dot1Q", uint64(0x86DD), "IPv6")
	r.RegisterBinding("IP", "Dot1Q", "type", uint16(0x0800))
	r.RegisterBinding("ARP", "Dot1Q", "type", uint16(0x0806))
	r.RegisterBinding("IPv6", "Dot1Q", "type", uint16(0x86DD))
	// QinQ: inner tag is another Dot1Q.
	r.RegisterNextLayer("Dot1Q", uint64(TPID8021Q), "Dot1Q")
	r.RegisterNextLayer("Dot1Q", uint64(TPID8021AD), "Dot1Q")
	return nil
}
