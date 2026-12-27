package bgp

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("BGP", NewBGP)
	r.RegisterHeuristic("TCP", "dport", uint16(179), "BGP")
	r.RegisterHeuristic("TCP", "sport", uint16(179), "BGP")
	return nil
}
