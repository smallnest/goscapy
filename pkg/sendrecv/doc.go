// Package sendrecv sends and receives packets through raw sockets.
//
// For request/response exchanges, configure [SendRecvConfig] with an interface
// and positive timeout, then call [SendRecvConfig.FirstResponse] for one reply
// or [SendRecvConfig.Responses] for all matching replies:
//
//	cfg := sendrecv.SendRecvConfig{
//	    Interface: "eth0",
//	    Timeout:   3 * time.Second,
//	    Match:     sendrecv.DefaultMatch(pkt),
//	}
//	reply, err := cfg.FirstResponse(ctx, pkt)
//
// Both methods send pkt and close the receiver before returning. A nil Match
// accepts every received packet. [DefaultMatch] matches IPv4 and IPv6 replies,
// including ICMP and ICMPv6 Echo, and accepts TCP SYN-ACK or RST for a SYN
// probe. Set L2 for a complete Ethernet frame; the default sends at L3 and lets
// the operating system add the link-layer header. [SendRecvWithConfig] exposes
// the sent packet and collected responses directly.
//
// For one-way traffic, use [Send] (L3) or [Sendp] (L2). [Recv] reads one packet.
// The SendRecv, Sr, and Srp function families remain as convenience wrappers.
//
// Raw socket operations require root or administrator privileges on most
// operating systems.
package sendrecv
