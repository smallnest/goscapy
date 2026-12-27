package vxlan

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("VXLAN", NewVXLANLayer)
	r.RegisterHeuristic("UDP", "dport", uint16(4789), "VXLAN")
	r.RegisterTunnelPayload("VXLAN", "Ethernet")
	return nil
}
