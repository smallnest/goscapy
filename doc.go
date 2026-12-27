// Package goscapy builds, serializes, parses, and inspects network packets.
// It is the recommended entry point for common protocol stacks.
//
// # Building packets
//
// Pass layers from outermost to innermost. Address setters take source before
// destination. New applies bindings between adjacent layers.
//
//	pkt := goscapy.New(
//	    goscapy.Ethernet("02:00:00:00:00:01", "02:00:00:00:00:02"),
//	    goscapy.IP("192.0.2.1", "192.0.2.2").TTL(42),
//	    goscapy.UDP(12345, 9000),
//	    goscapy.Raw([]byte("hello")),
//	)
//	raw, err := pkt.Build()
//
// For IPv6 Echo exchanges, compose [IPv6], [ICMPv6], and [ICMPv6Echo] with
// the same API.
//
// New uses the supplied layers without copying them. Create fresh layers for
// independent packets. Call pkt.Validate() to check required conditional fields
// and MAC, IPv4, and IPv6 encoding before serialization.
//
// # Parsing and inspecting packets
//
// [Parse] starts at Ethernet; [ParseAs] starts at a named registered protocol.
// [Field] reads a typed value from the first matching layer without a type
// assertion.
//
//	decoded, err := goscapy.Parse(raw)
//	port, ok := goscapy.Field[uint16](decoded, "UDP", "dport")
//
// # Advanced APIs
//
// The pkg/goscapy package contains additional protocol builders and one-line
// shortcuts. Protocol layers live in pkg/layers. Send and receive packets with
// pkg/sendrecv. Its DefaultMatch function matches IPv4 and IPv6 replies,
// including ICMP and ICMPv6 Echo, and accepts TCP SYN-ACK or RST for a SYN
// probe. Capture live traffic or replay pcap/pcapng files with pkg/sniff.
package goscapy
