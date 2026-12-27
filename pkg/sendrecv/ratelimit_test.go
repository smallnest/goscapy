package sendrecv

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/smallnest/goscapy/pkg/packet"
)

func TestTokenBucketLimiterRate(t *testing.T) {
	// Check reservation deadlines independently of OS scheduling delays.
	for _, burst := range []int{1, 10} {
		l := NewTokenBucketLimiter(5000, burst)
		now := l.last
		for i := range burst + 100 {
			want := time.Duration(max(0, i+1-burst)) * 200 * time.Microsecond
			if got := l.reserve(now); got < want-time.Nanosecond || got > want+time.Nanosecond {
				t.Fatalf("burst %d, reservation %d: got %s want %s", burst, i, got, want)
			}
		}
		if l.reserve(now.Add(time.Second)) != 0 {
			t.Fatal("burst did not refill")
		}
	}
}

func TestTokenBucketLimiterContextCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewTokenBucketLimiter(1, 1)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := l.Wait(ctx); err != context.Canceled {
			t.Fatalf("already canceled: %v", err)
		}
		start := time.Now()
		if err := l.Wait(t.Context()); err != nil || time.Since(start) != 0 {
			t.Fatal("first token unavailable")
		}
		ctx, cancel = context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		if err := l.Wait(ctx); err != context.DeadlineExceeded {
			t.Fatalf("waiting: %v", err)
		}
		if err := l.Wait(t.Context()); err != nil || time.Since(start) != time.Second {
			t.Fatal("cancelled wait consumed token")
		}
	})
}

func TestInvalidRate(t *testing.T) {
	for _, rate := range []int{0, -1} {
		if NewTokenBucketLimiter(rate, 1).Wait(t.Context()) == nil {
			t.Fatal("accepted invalid rate")
		}
	}
}

func TestRateLimitValidation(t *testing.T) {
	limiter := NewTokenBucketLimiter(1, 1)
	if err := limiter.Wait(nil); err == nil {
		t.Fatal("Wait accepted nil context")
	}
	pkt := packet.New()
	if err := SendWithLimiter(nil, pkt, "lo", limiter); err == nil {
		t.Fatal("SendWithLimiter accepted nil context")
	}
	if err := SendWithLimiter(t.Context(), nil, "lo", limiter); err == nil {
		t.Fatal("SendWithLimiter accepted nil packet")
	}
	if err := SendWithLimiter(t.Context(), pkt, "lo", nil); err == nil {
		t.Fatal("SendWithLimiter accepted nil limiter")
	}
	if err := SendpWithLimiter(t.Context(), nil, "lo", limiter); err == nil {
		t.Fatal("SendpWithLimiter accepted nil packet")
	}
	if err := Send(nil, "lo"); err == nil {
		t.Fatal("Send accepted nil packet")
	}
	if err := Sendp(nil, "lo"); err == nil {
		t.Fatal("Sendp accepted nil packet")
	}
}

func TestTokenBucketLimiterDefaultBurst(t *testing.T) {
	// pps=1000, burst not specified → default = pps/10 = 100
	limiter := NewTokenBucketLimiter(1000, 0)
	if limiter.maxBurst != 100 {
		t.Errorf("expected default burst=100, got %v", limiter.maxBurst)
	}

	// pps=5, burst not specified → default = max(1, 5/10) = 1
	limiter = NewTokenBucketLimiter(5, 0)
	if limiter.maxBurst != 1 {
		t.Errorf("expected default burst=1, got %v", limiter.maxBurst)
	}

	// pps=50000, burst not specified → default = min(5000, 100) = 100
	limiter = NewTokenBucketLimiter(50000, 0)
	if limiter.maxBurst != 100 {
		t.Errorf("expected default burst=100, got %v", limiter.maxBurst)
	}
}

func TestTokenBucketLimiterConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Exercise the timer path with the Go test clock, including a burst.
		l := NewTokenBucketLimiter(500, 10)
		start := time.Now()
		for range 10 {
			if err := l.Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if time.Since(start) != 0 {
			t.Fatal("burst blocked")
		}
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 50 {
					if err := l.Wait(t.Context()); err != nil {
						t.Error(err)
						return
					}
				}
			})
		}
		wg.Wait()
		if got := time.Since(start); got != 400*time.Millisecond {
			t.Fatalf("200 reservations took %v", got)
		}
	})
}

func BenchmarkTokenBucketLimiter(b *testing.B) {
	l := NewTokenBucketLimiter(10000, 1)
	ctx := context.Background()
	for b.Loop() {
		if err := l.Wait(ctx); err != nil {
			b.Fatal(err)
		}
	}
}
