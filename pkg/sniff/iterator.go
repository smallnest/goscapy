package sniff

import (
	"context"
	"io"
	"iter"

	"github.com/smallnest/goscapy/pkg/packet"
)

// Packets returns a synchronous iterator over live captured packets.
// The receiver is opened when iteration starts and closed when the loop ends.
// Break exits without waiting for a separate stop call. Unless the loop exits
// early, a capture failure or context cancellation yields one final (nil, err).
func (cfg SniffConfig) Packets(ctx context.Context) iter.Seq2[*packet.Packet, error] {
	return packetSequence(func(handler SniffHandler) error {
		return SniffContext(ctx, cfg, handler)
	})
}

// Packets returns a synchronous iterator over packets read from [OfflineConfig.Path].
// It has the same early-exit and final-error behavior as [SniffConfig.Packets].
// Undissectable records and records rejected by the filters are skipped.
func (cfg OfflineConfig) Packets(ctx context.Context) iter.Seq2[*packet.Packet, error] {
	return packetSequence(func(handler SniffHandler) error {
		return SniffOfflineContext(ctx, cfg, handler)
	})
}

// PacketsFrom returns a synchronous iterator over packets read from reader.
// It does not close reader. It has the same filtering and error behavior as
// [OfflineConfig.Packets].
func (cfg OfflineConfig) PacketsFrom(ctx context.Context, reader io.Reader) iter.Seq2[*packet.Packet, error] {
	return packetSequence(func(handler SniffHandler) error {
		return SniffOfflineReaderContext(ctx, reader, cfg, handler)
	})
}

func packetSequence(run func(SniffHandler) error) iter.Seq2[*packet.Packet, error] {
	return func(yield func(*packet.Packet, error) bool) {
		stopped := false
		err := run(func(pkt *packet.Packet) bool {
			stopped = !yield(pkt, nil)
			return !stopped
		})
		if err != nil && !stopped {
			yield(nil, err)
		}
	}
}
