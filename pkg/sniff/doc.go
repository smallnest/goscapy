// Package sniff captures live packets and reads packets from pcap/pcapng
// files, with optional BPF filtering.
//
// # Range over packets
//
// [SniffConfig.Packets] captures live traffic and [OfflineConfig.Packets]
// reads a capture file. Both return synchronous iterators:
//
//	cfg := sniff.SniffConfig{Iface: "eth0", Filter: "icmp", Count: 5}
//	for pkt, err := range cfg.Packets(ctx) {
//	    if err != nil {
//	        return err
//	    }
//	    fmt.Println(pkt.Summary())
//	}
//
// For files, use the same loop with an [OfflineConfig] and its Path field.
// [OfflineConfig.PacketsFrom] reads from an io.Reader without closing it.
// The loop is synchronous and breaking closes the receiver or file. Unless the
// loop exits early, capture failures and context cancellation yield one final
// (nil, err). Offline captures skip undissectable records.
//
// # Callback, channel, and asynchronous APIs
//
// [Sniff] and [SniffContext] deliver packets to a callback. [Start] and
// [StartOffline] return a [Capture] with a packet channel. Drain the channel
// before calling Wait, or call Stop if the consumer exits early. Wait reports
// I/O failures after cleanup. The older [SniffChan] and [SniffOfflineChan]
// APIs cannot distinguish failures from normal completion.
//
// # BPF Filters
//
// Filters can be provided either as raw BPF instructions (zero dependencies)
// or as filter strings compiled at runtime via CompileFilter. CompileFilter
// first tries the built-in pure-Go BPF assembler (pkg/bpf), which covers the
// common filters (ip/ip6/arp, tcp/udp/icmp, host, port, src/dst, and/or/not)
// with no external dependencies, and only falls back to tcpdump (must be on
// PATH; may require root on macOS) for expressions outside that subset.
//
//	// Using a filter string with [SniffConfig.Packets]:
//	cfg := SniffConfig{Iface: "eth0", Filter: "tcp port 80"}
//
//	// Using pre-compiled instructions (no dependencies):
//	instructions := []sendrecv.BPFInstruction{
//	    {Op: 0x06, Jt: 0, Jf: 0, K: 0x0000FFFF}, // accept all
//	}
//	cfg.Instructions = instructions
//
// Live capture may require elevated privileges. Offline files do not.
package sniff
