package dns

import "github.com/smallnest/goscapy/pkg/packet"

func init() {
	packet.RegisterLayer("DNS", NewDNS)
	packet.RegisterPayloadMatcher("DNS", func(data []byte) bool { return len(data) >= 12 })
}
