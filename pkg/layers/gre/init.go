package gre

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("GRE", NewGRELayer)
	r.RegisterKeyField("GRE", "proto")
	r.RegisterNextLayer("GRE", uint64(ProtoIP), "IP")
	r.RegisterNextLayer("GRE", uint64(ProtoEthernet), "Ethernet")
	r.RegisterHeuristic("IP", "proto", uint8(47), "GRE")
	r.RegisterBinding("GRE", "IP", "proto", uint8(47))
	return nil
}
