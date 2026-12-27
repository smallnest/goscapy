package sendrecv

import (
	"net"
	"testing"

	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/layers/dhcp"
	"github.com/smallnest/goscapy/pkg/layers/dns"
	"github.com/smallnest/goscapy/pkg/packet"
)

// Helper: build an IP/ICMP packet with the given dst, id, and seq.
func buildICMPPacket(dst string, id, seq uint16) *packet.Packet {
	ip := layers.NewIP()
	_ = ip.Set("dst", net.ParseIP(dst))
	_ = ip.Set("src", net.ParseIP("10.0.0.1"))
	icmp := layers.NewICMPEcho(id, seq)
	return ip.Over(icmp)
}

func buildICMPv6Packet(src, dst string, id, seq uint16) *packet.Packet {
	ipv6 := layers.NewIPv6()
	_ = ipv6.Set("src", net.ParseIP(src))
	_ = ipv6.Set("dst", net.ParseIP(dst))
	base := layers.NewICMPv6()
	_ = base.Set("type", layers.ICMPv6EchoRequest)
	echo := layers.NewICMPv6Echo(id, seq)
	return packet.NewFrom(ipv6, base, echo)
}

func buildICMPv6ReplyPacket(src, dst string, id, seq uint16) *packet.Packet {
	ipv6 := layers.NewIPv6()
	_ = ipv6.Set("src", net.ParseIP(src))
	_ = ipv6.Set("dst", net.ParseIP(dst))
	base := layers.NewICMPv6()
	_ = base.Set("type", layers.ICMPv6EchoReply)
	echo := layers.NewICMPv6EchoReply(id, seq)
	return packet.NewFrom(ipv6, base, echo)
}

// Helper: build an IP/TCP packet with the given addresses, ports, seq, and flags.
func buildTCPPacket(src, dst string, sport, dport uint16, seq uint32, flags uint8) *packet.Packet {
	ip := layers.NewIP()
	_ = ip.Set("src", net.ParseIP(src))
	_ = ip.Set("dst", net.ParseIP(dst))
	tcp := layers.NewTCPWith(sport, dport, flags)
	_ = tcp.Set("seq", seq)
	return ip.Over(tcp)
}

// Helper: build an IP/UDP packet with the given addresses and ports.
func buildUDPPacket(src, dst string, sport, dport uint16) *packet.Packet {
	ip := layers.NewIP()
	_ = ip.Set("src", net.ParseIP(src))
	_ = ip.Set("dst", net.ParseIP(dst))
	udp := layers.NewUDPWith(sport, dport)
	return ip.Over(udp)
}

// Helper: build an IP/UDP/DNS packet with the given transaction ID.
func buildDNSPacket(src, dst string, id uint16) *packet.Packet {
	ip := layers.NewIP()
	_ = ip.Set("src", net.ParseIP(src))
	_ = ip.Set("dst", net.ParseIP(dst))
	udp := layers.NewUDPWith(53, 53)
	dnsLayer := dns.NewDNS()
	_ = dnsLayer.Set("id", id)
	return packet.NewFrom(ip, udp, dnsLayer)
}

func TestDefaultMatchICMPMatch(t *testing.T) {
	sent := buildICMPPacket("8.8.8.8", 0x1234, 1)
	// Build a matching reply: src == sent's dst, type=EchoReply, same id.
	replyIP := layers.NewIP()
	_ = replyIP.Set("src", net.ParseIP("8.8.8.8"))
	_ = replyIP.Set("dst", net.ParseIP("10.0.0.1"))
	replyICMP := layers.NewICMP()
	_ = replyICMP.Set("type", uint8(0)) // Echo Reply
	_ = replyICMP.Set("id", uint16(0x1234))
	_ = replyICMP.Set("seq", uint16(1))
	reply := packet.NewFrom(replyIP, replyICMP)

	match := DefaultMatch(sent)
	if !match(sent, reply) {
		t.Fatal("expected match for correct ICMP Echo Reply")
	}
}

func TestDefaultMatchICMPWrongID(t *testing.T) {
	sent := buildICMPPacket("8.8.8.8", 0x1234, 1)
	replyIP := layers.NewIP()
	_ = replyIP.Set("src", net.ParseIP("8.8.8.8"))
	replyICMP := layers.NewICMP()
	_ = replyICMP.Set("type", uint8(0))
	_ = replyICMP.Set("id", uint16(0x5678)) // different id
	reply := packet.NewFrom(replyIP, replyICMP)

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for ICMP reply with wrong id")
	}
}

func TestDefaultMatchICMPWrongSrc(t *testing.T) {
	sent := buildICMPPacket("8.8.8.8", 0x1234, 1)
	replyIP := layers.NewIP()
	_ = replyIP.Set("src", net.ParseIP("1.1.1.1")) // not the sent dst
	replyICMP := layers.NewICMP()
	_ = replyICMP.Set("type", uint8(0))
	_ = replyICMP.Set("id", uint16(0x1234))
	reply := packet.NewFrom(replyIP, replyICMP)

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for ICMP reply from wrong source")
	}
}

func TestDefaultMatchStringAddresses(t *testing.T) {
	sentIP := layers.NewIP()
	_ = sentIP.Set("src", "10.0.0.1")
	_ = sentIP.Set("dst", "8.8.8.8")
	sent := sentIP.Over(layers.NewICMPEcho(0x1234, 1))

	replyIP := layers.NewIP()
	_ = replyIP.Set("src", "8.8.8.8")
	replyICMP := layers.NewICMP()
	_ = replyICMP.Set("type", uint8(0))
	_ = replyICMP.Set("id", uint16(0x1234))
	reply := packet.NewFrom(replyIP, replyICMP)

	if !DefaultMatch(sent)(sent, reply) {
		t.Fatal("expected match for ICMP reply with string IP addresses")
	}
	_ = replyIP.Set("src", "1.1.1.1")
	if DefaultMatch(sent)(sent, reply) {
		t.Fatal("expected no match for ICMP reply from wrong string IP address")
	}

	sentARPLayer := layers.NewARP()
	_ = sentARPLayer.Set("op", layers.ARPWhoHas)
	_ = sentARPLayer.Set("psrc", "10.0.0.1")
	_ = sentARPLayer.Set("pdst", "10.0.0.2")
	sentARP := packet.NewFrom(sentARPLayer)
	replyARPLayer := layers.NewARP()
	_ = replyARPLayer.Set("op", layers.ARPIsAt)
	_ = replyARPLayer.Set("psrc", "10.0.0.3")
	_ = replyARPLayer.Set("pdst", "10.0.0.1")
	replyARP := packet.NewFrom(replyARPLayer)
	if DefaultMatch(sentARP)(sentARP, replyARP) {
		t.Fatal("expected no ARP match with wrong string IP address")
	}
	_ = replyARPLayer.Set("psrc", "10.0.0.2")
	if !DefaultMatch(sentARP)(sentARP, replyARP) {
		t.Fatal("expected ARP match with string IP addresses")
	}
}

func TestDefaultMatchICMPNotEchoReply(t *testing.T) {
	sent := buildICMPPacket("8.8.8.8", 0x1234, 1)
	replyIP := layers.NewIP()
	_ = replyIP.Set("src", net.ParseIP("8.8.8.8"))
	replyICMP := layers.NewICMP()
	_ = replyICMP.Set("type", uint8(13)) // Timestamp, neither Echo Reply nor error
	_ = replyICMP.Set("id", uint16(0x1234))
	reply := packet.NewFrom(replyIP, replyICMP)

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for non-Echo-Reply, non-error ICMP type")
	}
}

func TestDefaultMatchTCPMatch(t *testing.T) {
	sent := buildTCPPacket("10.0.0.1", "10.0.0.2", 12345, 80, 1000, 0x02)  // SYN
	reply := buildTCPPacket("10.0.0.2", "10.0.0.1", 80, 12345, 5000, 0x12) // SYN-ACK, ack=1001
	_ = reply.GetLayer("TCP").Set("ack", uint32(1001))

	match := DefaultMatch(sent)
	if !match(sent, reply) {
		t.Fatal("expected match for correct TCP SYN-ACK")
	}
}

func TestDefaultMatchTCPWrongAck(t *testing.T) {
	sent := buildTCPPacket("10.0.0.1", "10.0.0.2", 12345, 80, 1000, 0x02)
	reply := buildTCPPacket("10.0.0.2", "10.0.0.1", 80, 12345, 5000, 0x12)
	_ = reply.GetLayer("TCP").Set("ack", uint32(999)) // wrong ack

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for TCP SYN-ACK with wrong ack")
	}
}

func TestDefaultMatchTCPNonResponseFlags(t *testing.T) {
	sent := buildTCPPacket("10.0.0.1", "10.0.0.2", 12345, 80, 1000, 0x02)
	reply := buildTCPPacket("10.0.0.2", "10.0.0.1", 80, 12345, 5000, 0x10) // ACK only
	_ = reply.GetLayer("TCP").Set("ack", uint32(1001))

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for non-response TCP flags")
	}
}

func TestDefaultMatchTCPRst(t *testing.T) {
	sent := buildTCPPacket("10.0.0.1", "10.0.0.2", 12345, 80, 1000, 0x02)
	reply := buildTCPPacket("10.0.0.2", "10.0.0.1", 80, 12345, 0, 0x04) // RST

	match := DefaultMatch(sent)
	if !match(sent, reply) {
		t.Fatal("expected match for TCP RST response to SYN")
	}
}

func TestDefaultMatchUDPMatch(t *testing.T) {
	sent := buildUDPPacket("10.0.0.1", "10.0.0.2", 12345, 53)
	reply := buildUDPPacket("10.0.0.2", "10.0.0.1", 53, 12345)

	match := DefaultMatch(sent)
	if !match(sent, reply) {
		t.Fatal("expected match for correct UDP reply with swapped ports")
	}
}

func TestDefaultMatchUDPWrongPorts(t *testing.T) {
	sent := buildUDPPacket("10.0.0.1", "10.0.0.2", 12345, 53)
	reply := buildUDPPacket("10.0.0.2", "10.0.0.1", 9999, 12345)

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for UDP reply with wrong source port")
	}
}

func TestDefaultMatchDNSMatch(t *testing.T) {
	sent := buildDNSPacket("10.0.0.1", "8.8.8.8", 0xABCD)
	reply := buildDNSPacket("8.8.8.8", "10.0.0.1", 0xABCD)

	match := DefaultMatch(sent)
	if !match(sent, reply) {
		t.Fatal("expected match for DNS reply with same transaction ID")
	}
}

func TestDefaultMatchDNSWrongID(t *testing.T) {
	sent := buildDNSPacket("10.0.0.1", "8.8.8.8", 0xABCD)
	reply := buildDNSPacket("8.8.8.8", "10.0.0.1", 0x1234)

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for DNS reply with different transaction ID")
	}
}

// ---- ARP tests ----

func buildARPPacket(op uint16, psrc, pdst string) *packet.Packet {
	arp := layers.NewARP()
	_ = arp.Set("op", op)
	_ = arp.Set("psrc", net.ParseIP(psrc))
	_ = arp.Set("pdst", net.ParseIP(pdst))
	return packet.NewFrom(arp)
}

func TestDefaultMatchARPMatch(t *testing.T) {
	sent := buildARPPacket(1, "10.0.0.1", "10.0.0.2")  // who-has 10.0.0.2
	reply := buildARPPacket(2, "10.0.0.2", "10.0.0.1") // is-at, psrc=10.0.0.2, pdst=10.0.0.1

	match := DefaultMatch(sent)
	if !match(sent, reply) {
		t.Fatal("expected match for correct ARP reply")
	}
}

func TestDefaultMatchARPWrongOp(t *testing.T) {
	sent := buildARPPacket(1, "10.0.0.1", "10.0.0.2")
	reply := buildARPPacket(1, "10.0.0.2", "10.0.0.1") // also who-has, not is-at

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for ARP request as reply to ARP request")
	}
}

func TestDefaultMatchARPWrongIP(t *testing.T) {
	sent := buildARPPacket(1, "10.0.0.1", "10.0.0.2")  // asking for 10.0.0.2
	reply := buildARPPacket(2, "10.0.0.3", "10.0.0.1") // replying from 10.0.0.3

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for ARP reply from wrong IP")
	}
}

// ---- DHCP tests ----

func buildDHCPPacket(op uint8, xid uint32) *packet.Packet {
	dhcpLayer := dhcp.NewDHCP()
	_ = dhcpLayer.Set("op", op)
	_ = dhcpLayer.Set("xid", xid)
	return packet.NewFrom(dhcpLayer)
}

func buildDHCPWirePacket(op uint8, xid uint32, src, dst string, sport, dport uint16) *packet.Packet {
	ip := layers.NewIP()
	_ = ip.Set("src", net.ParseIP(src))
	_ = ip.Set("dst", net.ParseIP(dst))
	udp := layers.NewUDPWith(sport, dport)
	dhcpLayer := dhcp.NewDHCP()
	_ = dhcpLayer.Set("op", op)
	_ = dhcpLayer.Set("xid", xid)
	return packet.NewFrom(ip, udp, dhcpLayer)
}

func TestDefaultMatchDHCPMatch(t *testing.T) {
	sent := buildDHCPPacket(1, 0xDEADBEEF)  // BOOTREQUEST
	reply := buildDHCPPacket(2, 0xDEADBEEF) // BOOTREPLY, same xid

	match := DefaultMatch(sent)
	if !match(sent, reply) {
		t.Fatal("expected match for DHCP reply with same xid")
	}
}

func TestDefaultMatchDHCPWrongXid(t *testing.T) {
	sent := buildDHCPPacket(1, 0xDEADBEEF)
	reply := buildDHCPPacket(2, 0xCAFEBABE) // different xid

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for DHCP reply with different xid")
	}
}

func TestDefaultMatchDHCPWrongOp(t *testing.T) {
	sent := buildDHCPPacket(1, 0xDEADBEEF)
	reply := buildDHCPPacket(1, 0xDEADBEEF) // also BOOTREQUEST

	match := DefaultMatch(sent)
	if match(sent, reply) {
		t.Fatal("expected no match for BOOTREQUEST as reply to BOOTREQUEST")
	}
}

func TestDefaultMatchDHCPBroadcast(t *testing.T) {
	sent := buildDHCPWirePacket(1, 0xDEADBEEF, "0.0.0.0", "255.255.255.255", 68, 67)
	reply := buildDHCPWirePacket(2, 0xDEADBEEF, "192.168.1.1", "255.255.255.255", 67, 68)

	if !DefaultMatch(sent)(sent, reply) {
		t.Fatal("expected DHCP broadcast reply to match by transaction ID")
	}
}

// ---- ICMP error tests ----

func TestDefaultMatchICMPDestUnreach(t *testing.T) {
	// ICMP Dest Unreachable (type=3) is a valid response to an Echo Request.
	sent := buildICMPPacket("8.8.8.8", 0x1234, 1)
	replyIP := layers.NewIP()
	_ = replyIP.Set("src", net.ParseIP("8.8.8.8"))
	replyICMP := layers.NewICMP()
	_ = replyICMP.Set("type", uint8(3)) // Dest Unreachable
	reply := packet.NewFrom(replyIP, replyICMP)

	match := DefaultMatch(sent)
	if !match(sent, reply) {
		t.Fatal("expected match for ICMP Dest Unreachable as response to Echo Request")
	}
}

func TestDefaultMatchICMPTimeExceeded(t *testing.T) {
	// ICMP Time Exceeded (type=11) is a valid response to an Echo Request.
	sent := buildICMPPacket("8.8.8.8", 0x1234, 1)
	replyIP := layers.NewIP()
	_ = replyIP.Set("src", net.ParseIP("8.8.8.8")) // from target or router on path
	replyICMP := layers.NewICMP()
	_ = replyICMP.Set("type", uint8(11)) // Time Exceeded
	reply := packet.NewFrom(replyIP, replyICMP)

	match := DefaultMatch(sent)
	if !match(sent, reply) {
		t.Fatal("expected match for ICMP Time Exceeded as response to Echo Request")
	}
}

// ---- ICMPv6 tests ----

func TestDefaultMatchICMPv6Match(t *testing.T) {
	sent := buildICMPv6Packet("2001:db8::1", "2001:db8::2", 0x1234, 7)
	reply := buildICMPv6ReplyPacket("2001:db8::2", "2001:db8::1", 0x1234, 7)

	if !DefaultMatch(sent)(sent, reply) {
		t.Fatal("expected match for correct ICMPv6 Echo Reply")
	}
}

func TestDefaultMatchICMPv6WrongSource(t *testing.T) {
	sent := buildICMPv6Packet("2001:db8::1", "2001:db8::2", 0x1234, 7)
	reply := buildICMPv6ReplyPacket("2001:db8::3", "2001:db8::1", 0x1234, 7)

	if DefaultMatch(sent)(sent, reply) {
		t.Fatal("expected no match for ICMPv6 reply from wrong source")
	}
}

func TestDefaultMatchICMPv6WrongEcho(t *testing.T) {
	sent := buildICMPv6Packet("2001:db8::1", "2001:db8::2", 0x1234, 7)

	wrongID := buildICMPv6ReplyPacket("2001:db8::2", "2001:db8::1", 0x5678, 7)
	if DefaultMatch(sent)(sent, wrongID) {
		t.Fatal("expected no match for ICMPv6 reply with wrong id")
	}

	wrongSeq := buildICMPv6ReplyPacket("2001:db8::2", "2001:db8::1", 0x1234, 8)
	if DefaultMatch(sent)(sent, wrongSeq) {
		t.Fatal("expected no match for ICMPv6 reply with wrong seq")
	}
}
