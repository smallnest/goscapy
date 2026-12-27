package sniff

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/smallnest/goscapy/pkg/packet"
)

// Capture owns an asynchronous capture and its output channel.
type Capture struct {
	packets chan *packet.Packet
	done    chan struct{}
	cancel  context.CancelCauseFunc
	err     error
}

var errStopped = errors.New("capture stopped")

// Packets closes on completion. Drain it or call Stop before waiting.
func (c *Capture) Packets() <-chan *packet.Packet { return c.packets }

// Stop requests normal completion without waiting for callbacks to return.
// Calling Stop concurrently or repeatedly is safe.
func (c *Capture) Stop() error {
	c.cancel(errStopped)
	return nil
}

// Wait waits for cleanup and returns the terminal error, if any.
func (c *Capture) Wait() error {
	<-c.done
	return c.err
}

func failedCapture(err error) *Capture {
	_, cancel := context.WithCancelCause(context.Background())
	c := &Capture{
		packets: make(chan *packet.Packet),
		done:    make(chan struct{}),
		cancel:  cancel,
		err:     err,
	}
	close(c.packets)
	close(c.done)
	return c
}

func startCapture(parent context.Context, d time.Duration, run func(context.Context, SniffHandler) error) *Capture {
	if parent == nil {
		return failedCapture(fmt.Errorf("sniff: nil context"))
	}
	ctx, cancel := context.WithCancelCause(parent)
	c := &Capture{packets: make(chan *packet.Packet, 64), done: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(c.done)
		defer close(c.packets)
		defer cancel(nil)
		c.err = withDuration(ctx, d, func(ctx context.Context) error {
			return run(ctx, func(p *packet.Packet) bool {
				if ctx.Err() != nil {
					return false
				}
				select {
				case <-ctx.Done():
					return false
				case c.packets <- p:
					return true
				}
			})
		})
		if context.Cause(ctx) == errStopped && c.err == context.Canceled {
			c.err = nil
		}
	}()
	return c
}
