package radius

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("RADIUS", NewRADIUS)
	r.RegisterHeuristic("UDP", "dport", uint16(1812), "RADIUS")
	r.RegisterHeuristic("UDP", "sport", uint16(1812), "RADIUS")
	r.RegisterHeuristic("UDP", "dport", uint16(1813), "RADIUS")
	r.RegisterHeuristic("UDP", "sport", uint16(1813), "RADIUS")
	return nil
}
