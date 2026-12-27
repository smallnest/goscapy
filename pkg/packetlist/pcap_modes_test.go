package packetlist_test

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/packetlist"
	"github.com/smallnest/goscapy/pkg/pcap"
)

func makeCapturedTCP(t *testing.T, src, payload string) []byte {
	t.Helper()
	eth := layers.NewEthernetWith("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", layers.EtherTypeIPv4)
	ip := layers.NewIP()
	_ = ip.Set("src", net.ParseIP(src))
	_ = ip.Set("dst", net.ParseIP("198.51.100.2"))
	tcp := layers.NewTCP()
	_ = tcp.Set("sport", uint16(12345))
	_ = tcp.Set("dport", uint16(80))
	data, err := packet.NewFrom(eth, ip, tcp, layers.NewRawWith([]byte(payload))).Build()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeAndReadCaptured(t *testing.T, pl *packetlist.PacketList, mode packetlist.PcapWriteMode) *packetlist.PacketList {
	t.Helper()
	var buf bytes.Buffer
	if err := pl.WritePcapWriterMode(&buf, pcap.LinkTypeEthernet, mode); err != nil {
		t.Fatalf("WritePcapWriterMode(%v): %v", mode, err)
	}
	got, err := packetlist.ReadPcapReader(&buf)
	if err != nil {
		t.Fatalf("ReadPcapReader: %v", err)
	}
	return got
}

func TestWritePcapModesPreserveOrRebuild(t *testing.T) {
	pl := packetlist.New("captured")
	pl.AppendEntry(packetlist.Entry{
		Time: time.Unix(1700000000, 0).UTC(),
		Data: makeCapturedTCP(t, "192.0.2.1", "before"),
	})
	captured, err := packetlist.ReadPcapReader(bytes.NewReader(mustReadPcap(t, pl)))
	if err != nil {
		t.Fatal(err)
	}
	if captured.Len() != 1 {
		t.Fatalf("captured len = %d", captured.Len())
	}

	pkt := captured.Get(0)
	if err := pkt.GetLayer("IP").Set("src", net.ParseIP("203.0.113.9")); err != nil {
		t.Fatal(err)
	}
	if err := pkt.GetLayer("Raw").Set("load", []byte("after")); err != nil {
		t.Fatal(err)
	}
	originalData := captured.Entries()[0].Data

	original := writeAndReadCaptured(t, captured, packetlist.PcapWriteOriginal)
	assertPacketValues(t, original.Get(0), "192.0.2.1", "before")
	if !bytes.Equal(captured.Entries()[0].Data, originalData) {
		t.Fatal("original-mode write mutated Entry.Data")
	}

	rebuilt := writeAndReadCaptured(t, captured, packetlist.PcapWriteRebuilt)
	assertPacketValues(t, rebuilt.Get(0), "203.0.113.9", "after")
}

func TestWritePcapModeValidationAndNilEntries(t *testing.T) {
	data := makeCapturedTCP(t, "192.0.2.1", "data-only")
	dataOnly := packetlist.New("data-only")
	dataOnly.AppendEntry(packetlist.Entry{Data: data})

	var buf bytes.Buffer
	if err := dataOnly.WritePcapWriterMode(&buf, pcap.LinkTypeEthernet, packetlist.PcapWriteOriginal); err != nil {
		t.Fatalf("original data-only write: %v", err)
	}
	if err := dataOnly.WritePcapWriterMode(&bytes.Buffer{}, pcap.LinkTypeEthernet, packetlist.PcapWriteRebuilt); err == nil {
		t.Fatal("rebuilt write accepted a nil Packet")
	}

	empty := packetlist.New("empty")
	empty.AppendEntry(packetlist.Entry{})
	if err := empty.WritePcapWriterMode(&bytes.Buffer{}, pcap.LinkTypeEthernet, packetlist.PcapWriteOriginal); err == nil {
		t.Fatal("original write accepted an entry with neither Packet nor Data")
	}

	valid := packetlist.FromPackets(packet.NewFrom(layers.NewRawWith(data)))
	var untouched bytes.Buffer
	if err := valid.WritePcapWriterMode(&untouched, pcap.LinkTypeEthernet, packetlist.PcapWriteMode(99)); err == nil {
		t.Fatal("invalid write mode succeeded")
	}
	if untouched.Len() != 0 {
		t.Fatal("invalid mode wrote bytes before returning an error")
	}

	path := filepath.Join(t.TempDir(), "invalid.pcap")
	if err := valid.WritePcapMode(path, pcap.LinkTypeEthernet, packetlist.PcapWriteMode(99)); err == nil {
		t.Fatal("WritePcapMode accepted invalid mode")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("invalid WritePcapMode created output file: %v", err)
	}
}

func mustReadPcap(t *testing.T, pl *packetlist.PacketList) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := pl.WritePcapWriter(&buf, pcap.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func assertPacketValues(t *testing.T, pkt *packet.Packet, src, payload string) {
	t.Helper()
	if pkt == nil {
		t.Fatal("missing packet")
	}
	srcVal, err := pkt.GetLayer("IP").Get("src")
	if err != nil {
		t.Fatal(err)
	}
	if !srcVal.(net.IP).Equal(net.ParseIP(src)) {
		t.Fatalf("src = %v, want %s", srcVal, src)
	}
	load, err := pkt.GetLayer("Raw").Get("load")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(load.([]byte)); got != payload {
		t.Fatalf("payload = %q, want %q", got, payload)
	}
}
