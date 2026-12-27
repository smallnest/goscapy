package layers

import (
	"bytes"
	"testing"

	"github.com/smallnest/goscapy/pkg/packet"
)

func BenchmarkPipeline(b *testing.B) {
	ip := NewIP()
	_ = ip.Set("src", "192.0.2.1")
	_ = ip.Set("dst", "192.0.2.2")
	tcp := NewTCPWith(12345, 54321, TCPAck)
	_ = tcp.Set("options", []TCPOption{TCPOptNOPVal(), TCPOptNOPVal(), TCPOptTimestampVal(1, 2)})
	p := packet.NewFrom(NewEthernetWith("00:11:22:33:44:55", "66:77:88:99:aa:bb", 0), ip, tcp, NewRawWith(bytes.Repeat([]byte{42}, 1434)))
	wire, err := p.Build()
	if err != nil || len(wire) != 1500 {
		b.Fatal(len(wire), err)
	}
	b.Run("RoundTrip", func(b *testing.B) {
		for b.Loop() {
			decoded, err := packet.DissectByProto(wire, "Ethernet")
			if err != nil {
				b.Fatal(err)
			}
			got, err := decoded.Build()
			if err != nil || !bytes.Equal(wire, got) {
				b.Fatal("wire mismatch", err)
			}
		}
	})
	b.Run("BuildInto", func(b *testing.B) {
		buf := make([]byte, len(wire))
		for b.Loop() {
			got, err := p.BuildInto(buf)
			if err != nil || !bytes.Equal(wire, got) {
				b.Fatal("wire mismatch", err)
			}
		}
	})
	b.Run("Checksum", func(b *testing.B) {
		for b.Loop() {
			if TCPChecksum(wire[26:30], wire[30:34], wire[34:]) != 0 {
				b.Fatal("invalid checksum")
			}
		}
	})
	b.Run("Hexdump", func(b *testing.B) {
		want := packet.Hexdump(wire)
		for b.Loop() {
			if packet.Hexdump(wire) != want {
				b.Fatal("dump mismatch")
			}
		}
	})
}

func TestChecksumLongAndUnaligned(t *testing.T) {
	data := bytes.Repeat([]byte{255, 255, 255, 254, 255}, 60000)
	for _, n := range []int{0, 1, 3, 7, 8, 9, 19, 20, 63, 64, 65, 65535, 262144, 299997} {
		var sum uint64
		for i, v := range data[1 : 1+n] {
			sum += uint64(v) << (8 * (1 - i%2))
		}
		for sum > 65535 {
			sum = (sum & 65535) + (sum >> 16)
		}
		if got := Checksum(data[1 : 1+n]); got != ^uint16(sum) {
			t.Fatalf("size %d got %x want %x", n, got, ^uint16(sum))
		}
	}
}

func TestPseudoChecksumMappedIPv4(t *testing.T) {
	src, dst := []byte{192, 0, 2, 1}, []byte{192, 0, 2, 2}
	mapped := func(ip []byte) []byte { return append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255}, ip...) }
	data := []byte("abcde")
	if TCPChecksum(mapped(src), mapped(dst), data) != TCPChecksum(src, dst, data) {
		t.Fatal("mapped IPv4 addresses yielded different checksum")
	}
}

func TestPortHints(t *testing.T) {
	for _, tc := range []struct {
		proto    string
		src, dst uint16
		data     []byte
		want     string
	}{
		{"TCP", 12345, 80, []byte("GET / HTTP/1.1\r\n\r\n"), "HTTP"},
		{"TCP", 80, 12345, []byte("HTTP/1.1 200 OK\r\n\r\n"), "HTTP"},
		{"TCP", 12345, 80, []byte("hello"), "Raw"},
		{"UDP", 12345, 53, make([]byte, 12), "DNS"},
		{"UDP", 53, 12345, make([]byte, 12), "DNS"},
		{"UDP", 12345, 53, []byte("test"), "Raw"},
	} {
		ip := NewIP()
		_ = ip.Set("src", "192.0.2.1")
		_ = ip.Set("dst", "192.0.2.2")
		l := NewUDPWith(tc.src, tc.dst)
		if tc.proto == "TCP" {
			l = NewTCPWith(tc.src, tc.dst, TCPAck)
		}
		wire, err := packet.NewFrom(ip, l, NewRawWith(tc.data)).Build()
		if err != nil {
			t.Fatal(err)
		}
		p, err := packet.DissectByProto(wire, "IP")
		if err != nil || !p.HasLayer(tc.want) {
			t.Errorf("%s %d -> %d: want %s, got %v, %v", tc.proto, tc.src, tc.dst, tc.want, p, err)
		}
	}
}

func TestOversizedTCPOptions(t *testing.T) {
	ip := NewIP()
	_ = ip.Set("dst", "192.0.2.2")
	tcp := NewTCP()
	_ = tcp.Set("options", make([]TCPOption, 41))
	if _, err := packet.NewFrom(ip, tcp).Build(); err == nil {
		t.Fatal("TCP data offset overflow")
	}
}

func TestInvalidHeaderOffsets(t *testing.T) {
	for _, tc := range []struct {
		proto string
		idx   int
	}{{"IP", 0}, {"TCP", 12}} {
		for _, words := range []byte{0, 1, 4, 6} {
			raw := make([]byte, 20)
			if tc.proto == "IP" {
				raw[0] = 0x40 | words
			} else {
				raw[tc.idx] = words << 4
			}
			if _, err := packet.DissectByProto(raw, tc.proto); err == nil {
				t.Fatalf("accepted %s header of %d words", tc.proto, words)
			}
		}
	}
}

func TestNestedUDPChecksum(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		outer, offset := NewIP(), 20
		src, dst := "192.0.2.1", "192.0.2.2"
		if v6 {
			outer, offset = NewIPv6(), 40
			src, dst = "2001:db8::1", "2001:db8::2"
		}
		_ = outer.Set("src", src)
		_ = outer.Set("dst", dst)
		inner := NewIP()
		_ = inner.Set("dst", "10.0.0.2")
		p := packet.NewFrom(outer, NewUDPWith(2152, 2152), NewGTPWith(GTPMsgGPDU, 1), inner, NewICMPEcho(42, 3), NewRawWith([]byte("odd")))
		for _, fill := range []byte{0, 0x5a} {
			b, err := p.BuildInto(bytes.Repeat([]byte{fill}, 128))
			if err != nil {
				t.Fatal(err)
			}
			if len(b) != offset+47 || IPChecksum(b[offset+16:offset+36]) != 0 || ICMPChecksum(b[offset+36:]) != 0 {
				t.Fatalf("invalid inner packet %x", b)
			}
			var residual uint16
			if v6 {
				residual = IPv6PseudoHeaderChecksum(b[8:24], b[24:40], 17, b[offset:])
			} else {
				residual = UDPChecksum(b[12:16], b[16:20], b[offset:])
			}
			if residual != 0 {
				t.Errorf("IPv6=%v fill=%x UDP residual=%04x, want 0", v6, fill, residual)
			}
		}
	}
}

func TestBuildDefaultGroupAddress(t *testing.T) {
	b, err := packet.NewFrom(NewIGMP()).Build()
	if err != nil || len(b) != 8 || !bytes.Equal(b[4:], []byte{0, 0, 0, 0}) || Checksum(b) != 0 {
		t.Fatalf("IGMP query %x: %v", b, err)
	}
}
