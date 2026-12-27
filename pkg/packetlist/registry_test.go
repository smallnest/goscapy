package packetlist_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/packetlist"
	"github.com/smallnest/goscapy/pkg/pcap"
)

func TestReadPcapReaderWithOptionsRegistry(t *testing.T) {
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
	list, err := packetlist.ReadPcapReaderWithOptions(&raw, packetlist.ReadOptions{Registry: registry})
	if err != nil {
		t.Fatal(err)
	}
	if list.Len() != 1 {
		t.Fatalf("len = %d, want 1", list.Len())
	}
	marker, err := list.Get(0).First().Get("marker")
	if err != nil || marker != uint8(42) {
		t.Fatalf("marker = %v, %v", marker, err)
	}
}
