package voip

import (
	"github.com/smallnest/goscapy/pkg/packet"
)

func Register(r *packet.Registry) error {
	// Register layer factories.
	r.RegisterLayer("RTP", NewRTP)
	r.RegisterLayer("RTCP", NewRTCP)
	r.RegisterLayer("SIP", NewSIP)

	// Heuristics: SIP on UDP/TCP port 5060.
	r.RegisterHeuristic("UDP", "dport", uint16(5060), "SIP")
	r.RegisterHeuristic("UDP", "sport", uint16(5060), "SIP")
	r.RegisterHeuristic("TCP", "dport", uint16(5060), "SIP")
	r.RegisterHeuristic("TCP", "sport", uint16(5060), "SIP")

	// RTP/RTCP: dynamic ports, usually detected by payload heuristics or
	// SDP negotiation. Register common range 5004 as a hint.
	r.RegisterHeuristic("UDP", "dport", uint16(5004), "RTP")
	r.RegisterHeuristic("UDP", "sport", uint16(5004), "RTP")
	r.RegisterHeuristic("UDP", "dport", uint16(5005), "RTCP")
	r.RegisterHeuristic("UDP", "sport", uint16(5005), "RTCP")

	// Header size funcs.
	r.RegisterHeaderSizeFunc("RTP", func(layer *packet.Layer) int {
		return RTPHeaderLen // minimum; actual size varies with CSRC + extension
	})
	r.RegisterHeaderSizeFunc("RTCP", func(layer *packet.Layer) int {
		return RTCPHeaderLen
	})
	return nil
}
