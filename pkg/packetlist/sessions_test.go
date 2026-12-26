package packetlist_test

import (
	"slices"
	"testing"

	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/packetlist"
)

func newTestIP(src, dst any) *packet.Layer {
	l := layers.NewIP()
	_ = l.Set("src", src)
	_ = l.Set("dst", dst)
	return l
}

func newTestIPv6(src, dst any) *packet.Layer {
	l := layers.NewIPv6()
	_ = l.Set("src", src)
	_ = l.Set("dst", dst)
	return l
}

func newTestTransport(proto string, srcPort, dstPort uint16) *packet.Layer {
	var l *packet.Layer
	switch proto {
	case "TCP":
		l = layers.NewTCP()
	case "UDP":
		l = layers.NewUDP()
	case "SCTP":
		l = layers.NewSCTP()
	default:
		panic("unsupported test transport: " + proto)
	}
	_ = l.Set("sport", srcPort)
	_ = l.Set("dport", dstPort)
	return l
}

func TestSessionKeysGolden(t *testing.T) {
	pl := packetlist.FromPackets(
		packet.NewFrom(
			newTestIP("10.0.0.1", "10.0.0.2"),
			newTestTransport("TCP", 12345, 443),
		),
		packet.NewFrom(
			newTestIP("10.0.0.2", "10.0.0.1"),
			newTestTransport("TCP", 443, 12345),
		),
		packet.NewFrom(
			newTestIPv6("2001:db8::1", "2001:db8::2"),
			newTestTransport("UDP", 53, 5353),
		),
		packet.NewFrom(
			newTestIP("172.16.0.1", "172.16.0.2"),
			newTestTransport("SCTP", 5060, 5061),
		),
		packet.NewFrom(
			newTestIP("192.0.2.1", "198.51.100.1"),
		),
		// Transport priority is TCP, then UDP, then SCTP, regardless of
		// whether the layers appear in stack order or wire order.
		packet.NewFrom(
			newTestIP("198.51.100.20", "192.0.2.20"),
			newTestTransport("UDP", 9, 8),
			newTestTransport("TCP", 4321, 1234),
			newTestTransport("SCTP", 7, 6),
		),
		packet.NewFrom(
			newTestIP("203.0.113.2", "203.0.113.1"),
			newTestTransport("SCTP", 6, 7),
			newTestTransport("UDP", 8, 9),
		),
		// Non-IP packets retain the packet stack string as their key.
		packet.NewFrom(newTestTransport("TCP", 12345, 443)),
		packet.New(),
	)

	want := []packetlist.SessionKey{
		"",
		"IP 192.0.2.1 <> 198.51.100.1",
		"SCTP 172.16.0.1:5060 <> 172.16.0.2:5061",
		"TCP",
		"TCP 10.0.0.1:12345 <> 10.0.0.2:443",
		"TCP 192.0.2.20:1234 <> 198.51.100.20:4321",
		"UDP 203.0.113.1:9 <> 203.0.113.2:8",
		"UDP 2001:db8::1:53 <> 2001:db8::2:5353",
	}
	slices.Sort(want)

	got := pl.SessionKeys()
	if !slices.Equal(got, want) {
		t.Fatalf("SessionKeys() = %q, want %q", got, want)
	}
}

func newSessionBenchmarkPacketList() *packetlist.PacketList {
	packets := make([]*packet.Packet, 10_000)
	for i := range packets {
		switch i % 4 {
		case 0:
			packets[i] = packet.NewFrom(
				newTestIP("10.0.0.1", "10.0.0.2"),
				newTestTransport("TCP", 12345, 443),
			)
		case 1:
			packets[i] = packet.NewFrom(
				newTestIP("10.0.0.2", "10.0.0.1"),
				newTestTransport("TCP", 443, 12345),
			)
		case 2:
			packets[i] = packet.NewFrom(
				newTestIPv6("2001:db8::1", "2001:db8::2"),
				newTestTransport("UDP", 53, 5353),
			)
		default:
			packets[i] = packet.NewFrom(
				newTestIP("192.0.2.1", "198.51.100.1"),
			)
		}
	}
	return packetlist.FromPackets(packets...)
}

func TestSessionKeysBenchmarkFixture(t *testing.T) {
	pl := newSessionBenchmarkPacketList()
	want := []packetlist.SessionKey{
		"IP 192.0.2.1 <> 198.51.100.1",
		"TCP 10.0.0.1:12345 <> 10.0.0.2:443",
		"UDP 2001:db8::1:53 <> 2001:db8::2:5353",
	}
	wantCounts := map[packetlist.SessionKey]int{
		"IP 192.0.2.1 <> 198.51.100.1":           2_500,
		"TCP 10.0.0.1:12345 <> 10.0.0.2:443":     5_000,
		"UDP 2001:db8::1:53 <> 2001:db8::2:5353": 2_500,
	}
	got := pl.SessionKeys()
	if !slices.Equal(got, want) {
		t.Fatalf("SessionKeys() = %q, want %q", got, want)
	}

	sessions := pl.Sessions()
	if len(sessions) != len(want) {
		t.Fatalf("Sessions() has %d entries, want %d", len(sessions), len(want))
	}
	for _, key := range want {
		if sessions[key].Len() != wantCounts[key] {
			t.Errorf("session %q has %d packets, want %d", key, sessions[key].Len(), wantCounts[key])
		}
	}
}

var sessionKeysBenchmarkSink []packetlist.SessionKey

func BenchmarkSessionKeys(b *testing.B) {
	pl := newSessionBenchmarkPacketList()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sessionKeysBenchmarkSink = pl.SessionKeys()
	}
}
