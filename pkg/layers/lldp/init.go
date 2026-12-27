package lldp

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("LLDP", NewLLDP)
	r.RegisterHeuristic("Ethernet", "type", uint16(0x88CC), "LLDP")
	r.RegisterBinding("LLDP", "Ethernet", "type", uint16(0x88CC))
	return nil
}
