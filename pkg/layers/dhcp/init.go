package dhcp

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("DHCP", NewDHCP)
	r.RegisterHeuristic("UDP", "dport", uint16(67), "DHCP")
	r.RegisterHeuristic("UDP", "sport", uint16(67), "DHCP")
	r.RegisterHeuristic("UDP", "dport", uint16(68), "DHCP")
	r.RegisterHeuristic("UDP", "sport", uint16(68), "DHCP")
	return nil
}
