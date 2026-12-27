package goscapy_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/smallnest/goscapy"
	builder "github.com/smallnest/goscapy/pkg/goscapy"
	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/sendrecv"
)

func TestField(t *testing.T) {
	pkt := goscapy.New(
		goscapy.IP("192.0.2.1", "192.0.2.2").TTL(42),
		goscapy.IP("192.0.2.3", "192.0.2.4").TTL(7),
		goscapy.UDP(12345, 0),
	)
	if ttl, ok := goscapy.Field[uint8](pkt, "IP", "ttl"); !ok || ttl != 42 {
		t.Fatalf("outer TTL = %d, %v", ttl, ok)
	}
	if port, ok := goscapy.Field[uint16](pkt, "UDP", "dport"); !ok || port != 0 {
		t.Fatalf("zero port = %d, %v", port, ok)
	}
	for _, test := range []struct {
		pkt      *goscapy.Packet
		protocol string
		name     string
	}{
		{nil, "IP", "ttl"},
		{pkt, "TCP", "flags"},
		{pkt, "IP", "missing"},
		{pkt, "UDP", "sport"},
	} {
		if value, ok := goscapy.Field[uint8](test.pkt, test.protocol, test.name); ok || value != 0 {
			t.Errorf("%s.%s = %d, %v; want 0, false", test.protocol, test.name, value, ok)
		}
	}
}

func TestFieldAllocations(t *testing.T) {
	pkt := goscapy.New(goscapy.UDP(12345, 9000))
	allocs := testing.AllocsPerRun(100, func() {
		if port, ok := goscapy.Field[uint16](pkt, "UDP", "dport"); !ok || port != 9000 {
			t.Fatal(port, ok)
		}
	})
	if allocs != 0 {
		t.Fatalf("UDP port read allocated %g times per call", allocs)
	}
}

func TestNewStackSizes(t *testing.T) {
	for size := 1; size <= 6; size++ {
		stack := make([]goscapy.Layer, size)
		for index := range stack {
			stack[index] = goscapy.Raw([]byte{byte(index)})
		}
		pkt := goscapy.New(stack[0], stack[1:]...)
		pkt.Push(goscapy.Raw(nil))
		if len(pkt.Layers()) != size+1 {
			t.Fatalf("unexpected stack size: %d", len(pkt.Layers()))
		}
		for index, layer := range stack {
			if pkt.Layers()[index] != layer.Layer() {
				t.Fatalf("stack size %d: changed layer %d", size, index)
			}
		}
	}
}

func TestValidateAddresses(t *testing.T) {
	for _, test := range []struct {
		layer goscapy.Layer
		field string
	}{
		{goscapy.Ethernet("bad", "02:00:00:00:00:02"), "Ethernet field src"},
		{goscapy.IP("192.0.2.1", "bad"), "IP field dst"},
		{goscapy.IPv6("bad", "2001:db8::2"), "IPv6 field src"},
	} {
		pkt := goscapy.New(test.layer)
		if err := pkt.Validate(); err == nil || !strings.Contains(err.Error(), test.field) {
			t.Errorf("Validate %s: %v", test.field, err)
		}
	}
	ip := goscapy.IP("192.0.2.1", "bad")
	pkt := goscapy.New(ip, goscapy.UDP(12345, 9000))
	if err := pkt.Validate(); err == nil {
		t.Fatal("invalid destination accepted")
	}
	ip.DstIP("192.0.2.2")
	if err := pkt.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateAddressAllocations(t *testing.T) {
	for _, network := range []goscapy.Layer{
		goscapy.IP("192.0.2.1", "192.0.2.2"),
		goscapy.IPv6("2001:db8::1", "2001:db8::2"),
	} {
		pkt := goscapy.New(
			goscapy.Ethernet("02:00:00:00:00:01", "02:00:00:00:00:02"),
			network, goscapy.UDP(12345, 9000),
		)
		allocs := testing.AllocsPerRun(100, func() {
			if err := pkt.Validate(); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Errorf("%s: Validate allocated %g times per call", pkt, allocs)
		}
	}
}

func TestFrame(t *testing.T) {
	const srcMAC, dstMAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
	const src, dst = "192.0.2.1", "192.0.2.2"
	pkt := goscapy.New(
		goscapy.Ethernet(srcMAC, dstMAC),
		goscapy.IP(src, dst),
		goscapy.UDP(12345, 9000),
	)
	if proto, err := pkt.GetLayer("IP").Get("proto"); err != nil || proto != uint8(17) {
		t.Fatalf("IP protocol before Build = %v (%v)", proto, err)
	}
	raw, err := pkt.Build()
	if err != nil {
		t.Fatal(err)
	}
	want, err := builder.EtherIPUDP(srcMAC, dstMAC, src, dst, 12345, 9000)
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("New = %x, EtherIPUDP = %x (%v)", raw, want, err)
	}
	decoded, err := goscapy.Parse(raw)
	if err != nil || decoded.String() != "Ethernet / IP / UDP" {
		t.Fatalf("Parse = %v (%v)", decoded, err)
	}
	if port, ok := goscapy.Field[uint16](decoded, "UDP", "dport"); !ok || port != 9000 {
		t.Fatalf("parsed destination port = %d, %v", port, ok)
	}
}

func TestRootPacketDefaultMatch(t *testing.T) {
	pkt := goscapy.New(
		goscapy.Ethernet("02:00:00:00:00:01", "02:00:00:00:00:02"),
		goscapy.IP("192.0.2.1", "192.0.2.2"),
		goscapy.ICMP(8, 0).ID(7).Seq(1),
	)

	match := sendrecv.DefaultMatch(pkt)
	reply := goscapy.New(
		goscapy.IP("192.0.2.2", "192.0.2.1"),
		goscapy.ICMP(0, 0).ID(7).Seq(1),
	)
	if !match(pkt, reply) {
		t.Fatal("DefaultMatch rejected a matching ICMP echo reply")
	}
	wrongSource := goscapy.New(
		goscapy.IP("192.0.2.3", "192.0.2.1"),
		goscapy.ICMP(0, 0).ID(7).Seq(1),
	)
	if match(pkt, wrongSource) {
		t.Fatal("DefaultMatch accepted an ICMP echo reply from the wrong source")
	}
}

func TestRootICMPv6Echo(t *testing.T) {
	pkt := goscapy.New(
		goscapy.IPv6("2001:db8::1", "2001:db8::2"),
		goscapy.ICMPv6(layers.ICMPv6EchoRequest, 0),
		goscapy.ICMPv6Echo(0x1234, 7),
	)
	if nh, ok := goscapy.Field[uint8](pkt, "IPv6", "nh"); !ok || nh != layers.IPv6NextHdrICMP {
		t.Fatalf("IPv6 next header = %d, %v", nh, ok)
	}

	raw, err := pkt.Build()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := goscapy.ParseAs(raw, "IPv6")
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := goscapy.Field[uint16](decoded, "ICMPv6 Echo", "id"); !ok || id != 0x1234 {
		t.Fatalf("ICMPv6 Echo id = %d, %v", id, ok)
	}
	if seq, ok := goscapy.Field[uint16](decoded, "ICMPv6 Echo", "seq"); !ok || seq != 7 {
		t.Fatalf("ICMPv6 Echo seq = %d, %v", seq, ok)
	}
}

func TestIPFrag(t *testing.T) {
	pkt := goscapy.New(
		goscapy.IP("192.0.2.1", "192.0.2.2").Frag(0x4000),
		goscapy.UDP(12345, 9000),
	)
	if frag, ok := goscapy.Field[uint16](pkt, "IP", "frag"); !ok || frag != 0x4000 {
		t.Fatalf("IP frag = %#x, %v", frag, ok)
	}
}

func TestRootPacketDefaultMatchICMPv6(t *testing.T) {
	pkt := goscapy.New(
		goscapy.IPv6("2001:db8::1", "2001:db8::2"),
		goscapy.ICMPv6(layers.ICMPv6EchoRequest, 0),
		goscapy.ICMPv6Echo(7, 1),
	)
	reply := goscapy.New(
		goscapy.IPv6("2001:db8::2", "2001:db8::1"),
		goscapy.ICMPv6(layers.ICMPv6EchoReply, 0),
		layers.NewICMPv6EchoReply(7, 1),
	)

	match := sendrecv.DefaultMatch(pkt)
	if !match(pkt, reply) {
		t.Fatal("DefaultMatch rejected a matching ICMPv6 echo reply")
	}
	wrongSource := goscapy.New(
		goscapy.IPv6("2001:db8::3", "2001:db8::1"),
		goscapy.ICMPv6(layers.ICMPv6EchoReply, 0),
		layers.NewICMPv6EchoReply(7, 1),
	)
	if match(pkt, wrongSource) {
		t.Fatal("DefaultMatch accepted an ICMPv6 echo reply from the wrong source")
	}
}

func TestMixedLayers(t *testing.T) {
	payload := []byte("hello")
	pkt := goscapy.New(goscapy.IP("192.0.2.1", "192.0.2.2").TTL(42),
		builder.NewUDP().SrcPort(12345).DstPort(9000), layers.NewRawWith(payload))
	raw, err := pkt.Build()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(raw, payload) || raw[8] != 42 {
		t.Fatalf("unexpected IPv4 payload or TTL: %x", raw)
	}
	decoded, err := goscapy.ParseAs(raw, "IP")
	if err != nil || !decoded.HasLayer("UDP") {
		t.Fatalf("ParseAs = %v (%v)", decoded, err)
	}
	if _, err := goscapy.ParseAs(raw, "unknown"); err == nil {
		t.Fatal("expected unknown protocol error")
	}
	if _, err := goscapy.Parse(nil); err == nil {
		t.Fatal("expected empty frame error")
	}
}
