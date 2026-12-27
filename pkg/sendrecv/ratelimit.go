package sendrecv

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/smallnest/goscapy/pkg/packet"
)

// RateLimiter controls the rate of packet transmission.
type RateLimiter interface {
	// Wait blocks until the caller is allowed to send the next packet,
	// or returns an error if ctx is canceled.
	Wait(ctx context.Context) error
}

// TokenBucketLimiter implements RateLimiter using the token bucket algorithm.
// It allows bursts up to the configured burst size while maintaining an
// average rate of pps packets per second.
type TokenBucketLimiter struct {
	mu          sync.Mutex
	tokens      float64
	maxBurst    float64
	rate        float64 // tokens per nanosecond
	last        time.Time
	reservation uint64
}

// NewTokenBucketLimiter creates a rate limiter that allows pps packets per
// second with the given burst size. If burst <= 0, it defaults to
// max(1, min(pps/10, 100)). Wait rejects non-positive rates.
func NewTokenBucketLimiter(pps int, burst int) *TokenBucketLimiter {
	if burst <= 0 {
		burst = max(1, min(pps/10, 100))
	}
	return &TokenBucketLimiter{
		tokens:   float64(burst),
		maxBurst: float64(burst),
		rate:     float64(pps) / 1e9, // tokens per nanosecond
		last:     time.Now(),
	}
}

// Wait blocks until a token is available or ctx is done.
func (l *TokenBucketLimiter) Wait(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("sendrecv: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.rate <= 0 {
		return fmt.Errorf("sendrecv: packet rate must be positive")
	}
	l.mu.Lock()
	now := time.Now()
	wait := l.reserve(now)
	l.reservation++
	ticket := l.reservation
	l.mu.Unlock()
	if wait == 0 {
		return nil
	}
	if wait <= 500*time.Microsecond {
		deadline := now.Add(wait)
		for time.Now().Before(deadline) && ctx.Err() == nil {
		}
	} else {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		// Only refund the last reservation. Earlier refunds could assign a
		// new waiter the same deadline as an outstanding reservation.
		l.mu.Lock()
		if l.reservation == ticket {
			l.tokens = min(l.maxBurst, l.tokens+1)
		}
		l.mu.Unlock()
		return err
	}
	return nil
}

// reserve accounts for earlier waiters as negative tokens. Caller holds mu.
func (l *TokenBucketLimiter) reserve(now time.Time) time.Duration {
	l.tokens = min(l.maxBurst, l.tokens+float64(now.Sub(l.last))*l.rate) - 1
	l.last = now
	if l.tokens >= 0 {
		return 0
	}
	return time.Duration(math.Ceil(-l.tokens / l.rate))
}

// SendWithLimiter sends a packet at L3 after waiting for the rate limiter.
func SendWithLimiter(ctx context.Context, pkt *packet.Packet, iface string, limiter RateLimiter) error {
	if ctx == nil {
		return fmt.Errorf("sendrecv: nil context")
	}
	if pkt == nil {
		return fmt.Errorf("sendrecv: nil packet")
	}
	if limiter == nil {
		return fmt.Errorf("sendrecv: nil rate limiter")
	}
	if err := limiter.Wait(ctx); err != nil {
		return err
	}
	return sendL3(pkt, iface)
}

// SendpWithLimiter sends a packet at L2 after waiting for the rate limiter.
func SendpWithLimiter(ctx context.Context, pkt *packet.Packet, iface string, limiter RateLimiter) error {
	if ctx == nil {
		return fmt.Errorf("sendrecv: nil context")
	}
	if pkt == nil {
		return fmt.Errorf("sendrecv: nil packet")
	}
	if limiter == nil {
		return fmt.Errorf("sendrecv: nil rate limiter")
	}
	if err := limiter.Wait(ctx); err != nil {
		return err
	}
	return sendL2(pkt, iface)
}
