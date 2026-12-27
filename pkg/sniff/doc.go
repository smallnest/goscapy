// Package sniff provides high-level packet capture (sniffing) with BPF filter support.
//
// Use [SniffContext] for synchronous live capture or [Start] to receive
// packets on a channel. [StartOffline] exposes the same [Capture] interface
// for files. Drain the output before calling Wait, or call Stop if the
// consumer exits early. Stop requests cancellation and Wait reports I/O
// failures after cleanup. The older [SniffChan] and [SniffOfflineChan] APIs
// cannot distinguish failures from normal completion.
//
//	c, err := sniff.Start(ctx, sniff.SniffConfig{Iface: "eth0", Count: 5})
//	if err != nil {
//	    return err
//	}
//	for pkt := range c.Packets() {
//	    fmt.Println(pkt.Summary())
//	}
//	return c.Wait()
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
//	// Using a filter string (built-in assembler, no dependency for common cases):
//	Sniff(SniffConfig{Iface: "eth0", Filter: "tcp port 80"}, handler)
//
//	// Using pre-compiled instructions (no dependencies):
//	instructions := []sendrecv.BPFInstruction{
//	    {Op: 0x06, Jt: 0, Jf: 0, K: 0x0000FFFF}, // accept all
//	}
//	Sniff(SniffConfig{Iface: "eth0", Instructions: instructions}, handler)
//
// Live capture may require elevated privileges. Offline files do not.
package sniff
