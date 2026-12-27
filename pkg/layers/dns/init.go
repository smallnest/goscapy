package dns

import "github.com/smallnest/goscapy/pkg/packet"

func Register(r *packet.Registry) error {
	r.RegisterLayer("DNS", NewDNS)
	r.RegisterPayloadMatcher("DNS", func(data []byte) bool { return len(data) >= 12 })
	r.RegisterHeuristic("UDP", "dport", uint16(53), "DNS")
	r.RegisterHeuristic("UDP", "sport", uint16(53), "DNS")
	return nil
}
