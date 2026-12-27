package sniff_test

import (
	"context"
	"errors"
	"iter"
	"os"
	"path/filepath"
	"testing"

	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/sniff"
)

func TestOfflinePackets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.pcap")
	cfg := sniff.OfflineConfig{Path: path, Count: 2, FilterExpr: "icmp"}
	packets := cfg.Packets(t.Context())
	if err := writeFile(t, path, makeCapture(t, 3).Bytes()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		count := 0
		for pkt, err := range packets {
			if err != nil || !pkt.HasLayer("ICMP") {
				t.Fatalf("got %v, %v", pkt, err)
			}
			count++
		}
		if count != 2 {
			t.Fatalf("got %d packets, want 2", count)
		}
	}
}

func TestPacketsBreak(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	seen := 0
	cfg := sniff.OfflineConfig{Filter: func(_ *packet.Packet) bool {
		seen++
		return true
	}}
	for _, err := range cfg.PacketsFrom(ctx, makeCapture(t, 3)) {
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		break
	}
	if seen != 1 {
		t.Fatalf("processed %d packets before stopping, want 1", seen)
	}
}

func TestPacketsCancelDuringRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfg := sniff.OfflineConfig{}
	count := 0
	for pkt, err := range cfg.PacketsFrom(ctx, makeCapture(t, 3)) {
		if count == 0 {
			if err != nil || pkt == nil {
				t.Fatalf("first result = %v, %v", pkt, err)
			}
			cancel()
		} else if pkt != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("after cancellation = %v, %v", pkt, err)
		}
		count++
	}
	if count != 2 {
		t.Fatalf("got %d results, want one packet and one cancellation", count)
	}
}

func TestPacketsErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	live := sniff.SniffConfig{}
	file := sniff.OfflineConfig{Path: filepath.Join(t.TempDir(), "missing.pcap")}
	for _, test := range []struct {
		packets iter.Seq2[*packet.Packet, error]
		want    error
	}{
		{live.Packets(ctx), context.Canceled},
		{file.Packets(t.Context()), os.ErrNotExist},
		{file.PacketsFrom(ctx, makeCapture(t, 1)), context.Canceled},
	} {
		count := 0
		for pkt, err := range test.packets {
			if pkt != nil || !errors.Is(err, test.want) {
				t.Fatalf("got %v, %v; want nil, %v", pkt, err, test.want)
			}
			count++
		}
		if count != 1 {
			t.Fatalf("got %d results, want one terminal error", count)
		}
	}
}
