package sniff

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/smallnest/goscapy/pkg/bpf"
	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/pcap"
)

// OfflineConfig configures offline sniffing from a pcap/pcapng file.
type OfflineConfig struct {
	// Path is the capture file to read (used by SniffOffline). Ignored when an
	// io.Reader is passed directly to SniffOfflineReader.
	Path string

	// Count is the maximum number of packets to process (0 = unlimited).
	Count int

	// Filter is an optional packet-level predicate. Unlike live sniffing,
	// offline filtering is applied in Go (no BPF/tcpdump dependency): a packet
	// is delivered to the handler only if Filter returns true. If nil, all
	// packets pass.
	Filter func(pkt *packet.Packet) bool

	// FilterExpr is an optional BPF filter string applied to the raw bytes of
	// each Ethernet-framed packet using the built-in pure-Go BPF assembler
	// (pkg/bpf). It is combined with Filter (both must pass). Unsupported
	// expressions cause SniffOffline to return an error. Leave empty to skip.
	FilterExpr string

	// Registry dissects captured packets. Nil uses packet.DefaultRegistry.
	Registry *packet.Registry
}

// SniffOffline reads packets from a pcap or pcapng file and invokes handler
// for each one, mirroring Scapy's sniff(offline=...). It dissects each record
// using the file's link-layer type, applies the optional Go-level Filter, and
// stops when the handler returns false, the count limit is reached, or EOF.
//
// Records that fail to dissect are skipped (offline captures often contain
// truncated or unsupported frames); dissection errors are not fatal.
func SniffOffline(cfg OfflineConfig, handler SniffHandler) error {
	return SniffOfflineContext(context.Background(), cfg, handler)
}

// SniffOfflineContext checks cancellation between capture records.
func SniffOfflineContext(ctx context.Context, cfg OfflineConfig, handler SniffHandler) error {
	if ctx == nil {
		return fmt.Errorf("sniff: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if cfg.Path == "" {
		return fmt.Errorf("sniff: offline path is required")
	}
	f, err := os.Open(cfg.Path)
	if err != nil {
		return fmt.Errorf("sniff: open %q: %w", cfg.Path, err)
	}
	defer func() { _ = f.Close() }()
	return SniffOfflineReaderContext(ctx, f, cfg, handler)
}

// SniffOfflineReader is like SniffOffline but reads from an arbitrary
// io.Reader (e.g. a network stream or embedded capture). The cfg.Path field
// is ignored.
func SniffOfflineReader(r io.Reader, cfg OfflineConfig, handler SniffHandler) error {
	return SniffOfflineReaderContext(context.Background(), r, cfg, handler)
}

// SniffOfflineReaderContext leaves r open. Cancellation cannot interrupt a
// blocking Read or a user callback.
func SniffOfflineReaderContext(ctx context.Context, r io.Reader, cfg OfflineConfig, handler SniffHandler) error {
	if ctx == nil {
		return fmt.Errorf("sniff: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if handler == nil {
		return fmt.Errorf("sniff: handler is required")
	}
	rd, err := pcap.NewReader(r)
	if err != nil {
		return fmt.Errorf("sniff: open capture: %w", err)
	}

	// Compile the optional BPF filter expression up front.
	var bpfPred func([]byte) bool
	if cfg.FilterExpr != "" {
		bpfPred, err = bpf.MatchFunc(cfg.FilterExpr)
		if err != nil {
			return fmt.Errorf("sniff: compile filter %q: %w", cfg.FilterExpr, err)
		}
	}

	var rec pcap.PacketRecord
	done := ctx.Done()
	processed := 0
	for cfg.Count <= 0 || processed < cfg.Count {
		select {
		case <-done:
			return ctx.Err()
		default:
		}
		if err := rd.ReadPacketInto(&rec); err != nil {
			if err == io.EOF {
				break
			}
			return fmt.Errorf("sniff: read packet: %w", err)
		}

		if bpfPred != nil && !bpfPred(rec.Data) {
			continue
		}

		// Rejected BPF records can reuse their buffer. Once parsing starts,
		// a Raw layer or a custom decoder may retain a slice of the record.
		rec.Data = rec.Data[:len(rec.Data):len(rec.Data)]
		pkt, err := rec.PacketWithRegistry(cfg.Registry)
		rec.Data = nil
		if err != nil {
			continue // skip undissectable records
		}
		if cfg.Filter != nil && !cfg.Filter(pkt) {
			continue
		}

		if err := ctx.Err(); err != nil {
			return err
		}
		processed++
		if !handler(pkt) {
			return ctx.Err()
		}
	}
	return nil
}

// StartOffline runs file capture asynchronously. Wait reports open and read errors.
func StartOffline(ctx context.Context, cfg OfflineConfig) *Capture {
	return startCapture(ctx, 0, func(ctx context.Context, h SniffHandler) error { return SniffOfflineContext(ctx, cfg, h) })
}

// SniffOfflineChan retains the channel API. Use StartOffline to observe errors.
func SniffOfflineChan(cfg OfflineConfig) (<-chan *packet.Packet, func()) {
	c := StartOffline(context.Background(), cfg)
	return c.Packets(), func() { _ = c.Stop() }
}
