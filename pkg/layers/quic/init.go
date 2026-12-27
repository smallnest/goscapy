package quic

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("QUIC", NewQUICLongHeader)
	r.RegisterHeuristic("UDP", "dport", uint16(443), "QUIC")
	r.RegisterHeuristic("UDP", "sport", uint16(443), "QUIC")
	return nil
}
