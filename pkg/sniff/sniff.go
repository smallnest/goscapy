package sniff

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/sendrecv"
)

// SniffConfig holds sniffing configuration.
type SniffConfig struct {
	// Iface is the network interface to sniff on (required).
	Iface string

	// Filter is a BPF filter expression such as "tcp port 80" (optional).
	// Compiled by CompileFilter, which may fall back to tcpdump.
	// If both Filter and Instructions are set, Instructions takes precedence.
	Filter string

	// Instructions are pre-compiled BPF instructions (optional).
	// Takes precedence over Filter if both are set.
	Instructions []sendrecv.BPFInstruction

	// Count is the maximum number of packets to capture (0 = unlimited).
	Count int

	// Timeout is the total sniffing duration (0 = no timeout).
	Timeout time.Duration

	// Registry dissects captured packets. Nil uses packet.DefaultRegistry.
	Registry *packet.Registry
}

// SniffHandler is called for each captured packet.
// Return true to continue sniffing, false to stop.
type SniffHandler func(pkt *packet.Packet) bool

// Sniff captures packets from the given interface using a callback handler.
// It blocks until the count limit is reached, the timeout expires, or the
// handler returns false.
func Sniff(cfg SniffConfig, handler SniffHandler) error {
	return SniffContext(context.Background(), cfg, handler)
}

// SniffContext returns ctx.Err() on cancellation. Reaching cfg.Timeout or
// cfg.Count is a normal completion. Handlers run synchronously.
func SniffContext(ctx context.Context, cfg SniffConfig, handler SniffHandler) error {
	if ctx == nil {
		return fmt.Errorf("sniff: nil context")
	}
	if handler == nil {
		return fmt.Errorf("sniff: handler is required")
	}
	rx, err := openLive(ctx, cfg)
	if err != nil {
		return err
	}
	return withDuration(ctx, cfg.Timeout, func(ctx context.Context) error { return sniffLive(ctx, rx, cfg, handler) })
}

func openLive(ctx context.Context, cfg SniffConfig) (sendrecv.Receiver, error) {
	if ctx == nil {
		return nil, fmt.Errorf("sniff: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.Iface == "" {
		return nil, fmt.Errorf("sniff: interface is required")
	}
	instructions, err := resolveFilter(cfg)
	if err != nil {
		return nil, err
	}
	rx, err := sendrecv.OpenFilteredReceiverWithRegistry(cfg.Iface, instructions, cfg.Registry)
	if err != nil {
		return nil, fmt.Errorf("sniff: open receiver: %w", err)
	}
	return rx, nil
}

var errCaptureTimeout = errors.New("capture duration reached")

func sniffLive(ctx context.Context, rx sendrecv.Receiver, cfg SniffConfig, handler SniffHandler) (err error) {
	defer func() {
		if closeErr := rx.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	for n := 0; cfg.Count <= 0 || n < cfg.Count; n++ {
		pkt, err := sendrecv.RecvContext(ctx, rx, 0)
		if err != nil {
			if ctx.Err() == err {
				return captureResult(ctx)
			}
			return fmt.Errorf("sniff: recv: %w", err)
		}
		if !handler(pkt) {
			return captureResult(ctx)
		}
	}
	return nil
}

func captureResult(ctx context.Context) error {
	switch context.Cause(ctx) {
	case errStopped, errCaptureTimeout:
		return nil
	}
	return ctx.Err()
}

func withDuration(ctx context.Context, d time.Duration, run func(context.Context) error) error {
	if d > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeoutCause(ctx, d, errCaptureTimeout)
		defer cancel()
	}
	return run(ctx)
}

// Start opens a receiver synchronously. Wait reports subsequent failures.
func Start(ctx context.Context, cfg SniffConfig) (*Capture, error) {
	rx, err := openLive(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return startLive(ctx, rx, cfg), nil
}

func startLive(ctx context.Context, rx sendrecv.Receiver, cfg SniffConfig) *Capture {
	return startCapture(ctx, cfg.Timeout, func(ctx context.Context, h SniffHandler) error { return sniffLive(ctx, rx, cfg, h) })
}

// SniffChan retains the original channel API. Use Start to observe errors.
func SniffChan(cfg SniffConfig) (<-chan *packet.Packet, func()) {
	c := startCapture(context.Background(), cfg.Timeout, func(ctx context.Context, h SniffHandler) error {
		rx, err := openLive(ctx, cfg)
		if err != nil {
			return err
		}
		return sniffLive(ctx, rx, cfg, h)
	})
	return c.Packets(), func() { _ = c.Stop() }
}

// resolveFilter resolves the filter configuration to BPF instructions.
// Pre-compiled instructions take precedence over filter strings.
func resolveFilter(cfg SniffConfig) ([]sendrecv.BPFInstruction, error) {
	if len(cfg.Instructions) > 0 {
		return cfg.Instructions, nil
	}
	if cfg.Filter == "" {
		return nil, nil // no filter
	}
	return CompileFilter(cfg.Filter)
}
