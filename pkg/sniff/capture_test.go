package sniff

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/sendrecv"
)

type testReceiver struct {
	sendrecv.Receiver
	read   func(time.Duration) (*packet.Packet, error)
	closed int
}

func (r *testReceiver) Recv(d time.Duration) (*packet.Packet, error) { return r.read(d) }
func (r *testReceiver) Close() error                                 { r.closed++; return nil }

func TestLiveCancellation(t *testing.T) {
	for _, busy := range []bool{false, true} {
		entered := make(chan struct{})
		reads := 0
		rx := &testReceiver{read: func(d time.Duration) (*packet.Packet, error) {
			reads++
			if busy {
				if reads == 65 {
					close(entered)
				}
				return packet.New(), nil
			}
			if reads == 1 {
				close(entered)
			}
			time.Sleep(d)
			return nil, sendrecv.ErrTimeout
		}}
		c := startLive(context.Background(), rx, SniffConfig{})
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("receiver never entered")
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { _ = c.Stop() })
		}
		wg.Wait()
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		select {
		case err := <-done:
			if err != nil || rx.closed != 1 {
				t.Fatal(err, rx.closed)
			}
		case <-time.After(time.Second):
			t.Fatal("capture did not stop")
		}
		for range c.Packets() {
		}
	}
}

func TestCaptureCompletion(t *testing.T) {
	rx := &testReceiver{read: func(time.Duration) (*packet.Packet, error) { return nil, io.ErrUnexpectedEOF }}
	c := startLive(context.Background(), rx, SniffConfig{})
	if !errors.Is(c.Wait(), io.ErrUnexpectedEOF) || !errors.Is(c.Wait(), io.ErrUnexpectedEOF) {
		t.Fatal(c.Wait())
	}
	if err := StartOffline(context.Background(), OfflineConfig{Path: t.TempDir() + "/missing"}).Wait(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Start(ctx, SniffConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := startLive(ctx, rx, SniffConfig{}).Wait(); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	rx.read = func(time.Duration) (*packet.Packet, error) { return packet.New(), nil }
	if err := startLive(context.Background(), rx, SniffConfig{Timeout: 20 * time.Millisecond}).Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestContextAPIsRejectNilContext(t *testing.T) {
	handler := func(*packet.Packet) bool { return true }
	if err := SniffContext(nil, SniffConfig{Iface: "lo"}, handler); err == nil {
		t.Fatal("SniffContext accepted nil context")
	}
	if _, err := Start(nil, SniffConfig{Iface: "lo"}); err == nil {
		t.Fatal("Start accepted nil context")
	}
	if err := SniffOfflineContext(nil, OfflineConfig{Path: "capture.pcap"}, handler); err == nil {
		t.Fatal("SniffOfflineContext accepted nil context")
	}
	if err := SniffOfflineReaderContext(nil, bytes.NewReader(nil), OfflineConfig{}, handler); err == nil {
		t.Fatal("SniffOfflineReaderContext accepted nil context")
	}
	if err := StartOffline(nil, OfflineConfig{}).Wait(); err == nil {
		t.Fatal("StartOffline accepted nil context")
	}
}
