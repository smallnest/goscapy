package pcap

import (
	"testing"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
)

func TestPacketRecordPacketWithRegistry(t *testing.T) {
	registry := packet.NewRegistry()
	registry.RegisterLayer("Ethernet", packet.NewLayerFactory("Ethernet", func() []fields.Field {
		return []fields.Field{fields.NewByteField("marker", 0)}
	}))
	record := PacketRecord{LinkType: LinkTypeEthernet, Data: []byte{42}}

	pkt, err := record.PacketWithRegistry(registry)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := pkt.First().Get("marker")
	if err != nil || marker != uint8(42) {
		t.Fatalf("marker = %v, %v", marker, err)
	}
}
