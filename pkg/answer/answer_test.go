package answer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/sendrecv"
)

func TestAnsweringMachineValidation(t *testing.T) {
	// Missing iface.
	am := New(Config{}, Funcs{
		IsRequest: func(*packet.Packet) bool { return true },
		MakeReply: func(*packet.Packet) (*packet.Packet, bool) { return nil, false },
	})
	if _, err := am.Run(context.Background()); err == nil {
		t.Error("expected error for missing interface")
	}

	// Missing callbacks.
	am2 := New(Config{Iface: "lo"}, Funcs{})
	if _, err := am2.Run(context.Background()); err == nil {
		t.Error("expected error for missing callbacks")
	}
}

// TestAnsweringMachineContextCancel ensures Run returns when ctx is cancelled
// even if the receiver fails to open (invalid iface) — it should not hang.
func TestAnsweringMachineContextCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	am := New(Config{Iface: "nonexistent-iface-xyz"}, Funcs{
		IsRequest: func(*packet.Packet) bool { return true },
		MakeReply: func(p *packet.Packet) (*packet.Packet, bool) { return p, true },
	})

	done := make(chan struct{})
	go func() {
		_, _ = am.Run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return promptly")
	}
}

type answerTestReceiver struct {
	sendrecv.Receiver
	pkt    *packet.Packet
	closed int
}

func (r *answerTestReceiver) Recv(time.Duration) (*packet.Packet, error) {
	if r.pkt != nil {
		pkt := r.pkt
		r.pkt = nil
		return pkt, nil
	}
	return nil, sendrecv.ErrTimeout
}

func (r *answerTestReceiver) Close() error {
	r.closed++
	return nil
}

func TestAnsweringMachineForwardsRegistry(t *testing.T) {
	registry := packet.NewRegistry()
	registry.RegisterLayer("Request", packet.NewLayerFactory("Request", func() []fields.Field {
		return []fields.Field{fields.NewByteField("value", 0)}
	}))
	request := registry.NewFrom(packet.NewLayer("Request", []fields.Field{fields.NewByteField("value", 7)}))
	reply := registry.NewFrom(packet.NewLayer("Reply", nil))
	rx := &answerTestReceiver{pkt: request}

	var (
		gotRegistry *packet.Registry
		gotReply    *packet.Packet
		gotL2       bool
	)
	deps := answerDeps{
		open: func(iface string, _ []sendrecv.BPFInstruction, r *packet.Registry) (sendrecv.Receiver, error) {
			if iface != "eth0" {
				t.Fatalf("iface = %q", iface)
			}
			gotRegistry = r
			return rx, nil
		},
		send: func(pkt *packet.Packet, iface string, l2 bool) error {
			if iface != "eth0" {
				t.Fatalf("send iface = %q", iface)
			}
			gotReply, gotL2 = pkt, l2
			return nil
		},
	}

	am := New(Config{Iface: "eth0", Registry: registry, Count: 1, SendL2: true}, Funcs{
		IsRequest: func(pkt *packet.Packet) bool {
			return pkt.Registry() == registry
		},
		MakeReply: func(pkt *packet.Packet) (*packet.Packet, bool) {
			if pkt.Registry() != registry {
				t.Fatal("request did not retain registry")
			}
			return reply, true
		},
	})
	replies, err := am.run(context.Background(), deps)
	if err != nil {
		t.Fatal(err)
	}
	if replies != 1 || gotRegistry != registry || gotReply != reply || !gotL2 || rx.closed != 1 {
		t.Fatalf("replies=%d registry=%p reply=%p l2=%v closed=%d", replies, gotRegistry, gotReply, gotL2, rx.closed)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := am.run(ctx, answerDeps{
		open: func(string, []sendrecv.BPFInstruction, *packet.Registry) (sendrecv.Receiver, error) {
			return nil, errors.New("must not open")
		},
		send: func(*packet.Packet, string, bool) error { return nil },
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled run error = %v", err)
	}
}
