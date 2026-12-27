package ospf

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("OSPF", NewOSPF)
	r.RegisterHeuristic("IP", "proto", uint8(89), "OSPF")
	r.RegisterBinding("OSPF", "IP", "proto", uint8(89))
	return nil
}
