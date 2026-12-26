package goscapy_test

import (
	"testing"

	g "github.com/smallnest/goscapy/pkg/goscapy"
)

// Keep the promoted methods usable by callers outside the builder package.
func TestBuilderStacking(t *testing.T) {
	builders := []interface {
		g.LayerBuilder
		Over(g.LayerBuilder) *g.PacketBuilder
	}{
		g.NewAH(), g.NewARP(), g.NewATT(), g.NewBGP(),
		g.NewDHCP(), g.NewDNS(), g.NewDot11(), g.NewDot1Q(),
		g.NewEAP(), g.NewEAPOL(), g.NewESP(), g.NewEthernet(),
		g.NewGRE(), g.NewGTP(), g.NewHCI(), g.NewHSRP(),
		g.NewHTTP(), g.NewICMPv6(), g.NewIGMP(), g.NewIP(),
		g.NewIPFIX(), g.NewIPv6(), g.NewKerberos(), g.NewL2CAP(),
		g.NewLDAP(), g.NewMPLS(), g.NewNTP(), g.NewNetflowV5(),
		g.NewNetflowV9(), g.NewOSPF(), g.NewPPP(), g.NewPPPoE(),
		g.NewQUIC(), g.NewRADIUS(), g.NewRTCP(), g.NewRTP(),
		g.NewRadioTap(), g.NewSCTP(), g.NewSIP(), g.NewSTP(),
		g.NewTCP(), g.NewTLS(), g.NewUDP(), g.NewVRRP(),
		g.NewVXLAN(), g.NewZigbeeAPS(), g.NewZigbeeCluster(), g.NewZigbeeNWK(),
	}
	for _, b := range builders {
		upper := g.NewUDP()
		pkt := b.Over(upper).Packet()
		if pkt.Len() != 2 || pkt.First() != b.Layer() || pkt.Last() != upper.Layer() {
			t.Errorf("%T: unexpected stack %v", b, pkt)
		}
	}
}
