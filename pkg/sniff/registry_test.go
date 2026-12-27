package sniff_test

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/pcap"
	"github.com/smallnest/goscapy/pkg/sendrecv"
	"github.com/smallnest/goscapy/pkg/sniff"
)

func TestSniffOfflineReaderRegistry(t *testing.T) {
	var raw bytes.Buffer
	writer, err := pcap.NewWriter(&raw, pcap.LinkTypeEthernet, 65535)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.WritePacket([]byte{42}, time.Time{}); err != nil {
		t.Fatal(err)
	}

	registry := packet.NewRegistry()
	registry.RegisterLayer("Ethernet", packet.NewLayerFactory("Ethernet", func() []fields.Field {
		return []fields.Field{fields.NewByteField("marker", 0)}
	}))
	var got int
	err = sniff.SniffOfflineReader(&raw, sniff.OfflineConfig{Registry: registry}, func(pkt *packet.Packet) bool {
		got++
		marker, err := pkt.First().Get("marker")
		if err != nil || marker != uint8(42) {
			t.Fatalf("marker = %v, %v", marker, err)
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != 1 {
		t.Fatalf("handled %d packets, want 1", got)
	}
}

func TestSniffContextRegistry(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("skipping TestSniffContextRegistry: requires root privileges")
	}

	registry := packet.NewRegistry()
	registry.RegisterLayer("Ethernet", packet.NewLayerFactory("Ethernet", func() []fields.Field {
		return []fields.Field{fields.NewByteField("marker", 0)}
	}))
	iface := sendrecv.LoopbackName()
	sendErr := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		ip := layers.NewIP()
		_ = ip.Set("src", "127.0.0.1")
		_ = ip.Set("dst", "127.0.0.1")
		_ = ip.Set("proto", layers.IPProtoICMP)
		icmp := layers.NewICMPEcho(1, 1)
		sendErr <- sendrecv.Send(packet.NewFrom(ip, icmp), iface)
	}()

	handled := false
	err := sniff.SniffContext(context.Background(), sniff.SniffConfig{
		Iface:    iface,
		Count:    1,
		Timeout:  2 * time.Second,
		Registry: registry,
	}, func(pkt *packet.Packet) bool {
		handled = true
		if _, err := pkt.First().Get("marker"); err != nil {
			t.Errorf("custom registry field missing: %v", err)
		}
		return false
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-sendErr; err != nil {
		t.Fatal(err)
	}
	if !handled {
		t.Fatal("sniff did not capture a packet")
	}
}
