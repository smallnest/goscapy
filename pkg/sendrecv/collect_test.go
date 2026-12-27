package sendrecv

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/smallnest/goscapy/pkg/packet"
)

type responseReceiver struct {
	Receiver
	next *packet.Packet
	err  error
}

func (r *responseReceiver) Recv(time.Duration) (*packet.Packet, error) {
	if p := r.next; p != nil {
		r.next = nil
		return p, nil
	}
	return nil, r.err
}

func TestCollectPartialResponses(t *testing.T) {
	p := packet.New()
	rx := &responseReceiver{next: p, err: io.ErrUnexpectedEOF}
	deadline := time.Now().Add(time.Second)
	got, err := collectResponses(context.Background(), rx, deadline, nil, nil)
	if len(got) != 1 || got[0] != p || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(got, err)
	}
	if _, err := collectFirstResponse(context.Background(), rx, deadline, nil, nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	rx.err = fmt.Errorf("read: %w", ErrTimeout)
	if got, err := collectResponses(context.Background(), rx, deadline, nil, nil); len(got) != 0 || err != nil {
		t.Fatal(got, err)
	}
}

func TestCollectResponsesCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	p := packet.New()
	rx := &responseReceiver{next: p, err: ErrTimeout}
	got, err := collectResponses(ctx, rx, time.Now().Add(time.Second), nil, nil)
	if len(got) != 1 || got[0] != p || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(got, err)
	}
}

func TestRecvContextDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	rx := &responseReceiver{err: ErrTimeout}
	if _, err := RecvContext(ctx, rx, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestRecvContextValidation(t *testing.T) {
	rx := &responseReceiver{err: ErrTimeout}
	if _, err := RecvContext(nil, rx, 0); err == nil {
		t.Fatal("RecvContext accepted nil context")
	}
	if _, err := RecvContext(context.Background(), nil, 0); err == nil {
		t.Fatal("RecvContext accepted nil receiver")
	}
}
