package erspan

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("ERSPAN", NewERSPAN)
	r.RegisterHeuristic("GRE", "proto", uint16(0x88BE), "ERSPAN")
	r.RegisterBinding("ERSPAN", "GRE", "proto", uint16(0x88BE))
	return nil
}
