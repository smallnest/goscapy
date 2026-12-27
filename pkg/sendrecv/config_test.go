package sendrecv

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/smallnest/goscapy/pkg/packet"
)

type scriptedReceiver struct {
	Receiver
	packets []*packet.Packet
	err     error
	delay   time.Duration
	closed  bool
}

func (r *scriptedReceiver) Recv(time.Duration) (*packet.Packet, error) {
	if r.delay > 0 {
		time.Sleep(r.delay)
	}
	if len(r.packets) == 0 {
		if r.err != nil {
			return nil, r.err
		}
		return nil, ErrTimeout
	}
	pkt := r.packets[0]
	r.packets = r.packets[1:]
	return pkt, nil
}

func (r *scriptedReceiver) RecvInto([]byte, time.Duration) (*packet.Packet, int, error) {
	pkt, err := r.Recv(0)
	return pkt, 0, err
}

func (r *scriptedReceiver) Close() error {
	r.closed = true
	return nil
}

func TestResponseMethodsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cfg := SendRecvConfig{Interface: "unused", Timeout: time.Second}
	pkt := packet.New()
	if response, err := cfg.FirstResponse(ctx, pkt); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("FirstResponse = %v, %v", response, err)
	}
	if cfg.FirstOnly {
		t.Fatal("FirstResponse changed the caller's configuration")
	}
	if responses, err := cfg.Responses(ctx, pkt); responses != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Responses = %v, %v", responses, err)
	}
}

func TestLegacyExchangeValidation(t *testing.T) {
	pkt := packet.New()
	for _, exchange := range []func(*packet.Packet, string, time.Duration, MatchFunc) (*packet.Packet, *packet.Packet, error){Sr1, Srp1} {
		sent, response, err := exchange(pkt, "", time.Second, nil)
		if sent != pkt || response != nil || err == nil {
			t.Fatalf("expected original packet and validation error, got %v, %v, %v", sent, response, err)
		}
	}
}

func TestSendRecvWithConfig(t *testing.T) {
	sent, skipped, matched := packet.New(), packet.New(), packet.New()
	rx := &scriptedReceiver{packets: []*packet.Packet{skipped, matched}, err: io.EOF}
	registry := packet.NewRegistry()
	filter := []BPFInstruction{{Op: 6}}
	var (
		openIface   string
		openFilter  []BPFInstruction
		openReg     *packet.Registry
		sentIface   string
		sentL2      bool
		sendInvoked bool
	)
	deps := exchangeDeps{
		open: func(iface string, instructions []BPFInstruction, reg *packet.Registry) (Receiver, error) {
			openIface, openFilter, openReg = iface, instructions, reg
			return rx, nil
		},
		send: func(pkt *packet.Packet, iface string, l2 bool) error {
			if pkt != sent {
				t.Fatalf("sent packet = %p, want %p", pkt, sent)
			}
			sendInvoked = true
			sentIface, sentL2 = iface, l2
			return nil
		},
	}

	gotSent, responses, err := sendRecvWithConfig(context.Background(), sent, SendRecvConfig{
		Interface: "en0",
		Timeout:   time.Second,
		Filter:    filter,
		Match:     func(_, received *packet.Packet) bool { return received == matched },
		L2:        true,
		FirstOnly: true,
		Registry:  registry,
	}, deps)
	if err != nil {
		t.Fatal(err)
	}
	if gotSent != sent || len(responses) != 1 || responses[0] != matched {
		t.Fatalf("got sent=%p responses=%v", gotSent, responses)
	}
	if !sendInvoked || sentIface != "en0" || !sentL2 {
		t.Fatalf("send called=%v iface=%q l2=%v", sendInvoked, sentIface, sentL2)
	}
	if openIface != "en0" || len(openFilter) != 1 || openFilter[0] != filter[0] || openReg != registry {
		t.Fatal("open did not receive config")
	}
	if !rx.closed {
		t.Fatal("receiver was not closed")
	}
}

func TestSendRecvWithConfigReturnsPartialResponses(t *testing.T) {
	sent, matched := packet.New(), packet.New()
	rx := &scriptedReceiver{packets: []*packet.Packet{matched}, err: io.EOF}
	deps := exchangeDeps{
		open: func(string, []BPFInstruction, *packet.Registry) (Receiver, error) { return rx, nil },
		send: func(*packet.Packet, string, bool) error { return nil },
	}
	_, responses, err := sendRecvWithConfig(context.Background(), sent, SendRecvConfig{
		Interface: "en0",
		Timeout:   time.Second,
		Match:     func(_, received *packet.Packet) bool { return received == matched },
	}, deps)
	if len(responses) != 1 || responses[0] != matched || !errors.Is(err, io.EOF) {
		t.Fatal(responses, err)
	}
}

func TestSendRecvWithConfigValidation(t *testing.T) {
	pkt := packet.New()
	deps := platformExchangeDeps()
	if _, _, err := sendRecvWithConfig(nil, pkt, SendRecvConfig{Interface: "en0"}, deps); err == nil {
		t.Fatal("nil context accepted")
	}
	if _, _, err := sendRecvWithConfig(context.Background(), nil, SendRecvConfig{Interface: "en0"}, deps); err == nil {
		t.Fatal("nil packet accepted")
	}
	if _, _, err := sendRecvWithConfig(context.Background(), pkt, SendRecvConfig{}, deps); err == nil {
		t.Fatal("empty interface accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := sendRecvWithConfig(ctx, pkt, SendRecvConfig{Interface: "en0"}, deps); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestSrFloodSendErrorStopsCollector(t *testing.T) {
	sendErr := errors.New("send failed")
	registry := packet.NewRegistry()
	rx := &scriptedReceiver{err: ErrTimeout, delay: time.Millisecond}
	var openRegistry *packet.Registry
	deps := exchangeDeps{
		open: func(_ string, _ []BPFInstruction, reg *packet.Registry) (Receiver, error) {
			openRegistry = reg
			return rx, nil
		},
		send: func(*packet.Packet, string, bool) error { return sendErr },
	}

	type result struct {
		err error
	}
	done := make(chan result, 1)
	go func() {
		_, _, err := srFloodWith(context.Background(), packet.New(), "en0", SrFloodOptions{
			Collect:  true,
			Registry: registry,
		}, false, deps)
		done <- result{err: err}
	}()

	select {
	case got := <-done:
		if !errors.Is(got.err, sendErr) {
			t.Fatalf("error = %v, want %v", got.err, sendErr)
		}
	case <-time.After(time.Second):
		t.Fatal("SrFlood deadlocked after send error")
	}
	if openRegistry != registry || !rx.closed {
		t.Fatal("collector did not receive registry or close receiver")
	}
}
