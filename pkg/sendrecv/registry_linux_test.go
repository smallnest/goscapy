//go:build linux

package sendrecv

import (
	"testing"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
)

func TestHighThroughputReceiversUseRegistry(t *testing.T) {
	registry := packet.NewRegistry()
	registry.RegisterLayer("Ethernet", packet.NewLayerFactory("Ethernet", func() []fields.Field {
		return []fields.Field{fields.NewByteField("marker", 0)}
	}))

	for name, decode := range map[string]func([]byte) (*packet.Packet, error){
		"mmap": func(raw []byte) (*packet.Packet, error) {
			return (&PacketMMAP{registry: registry}).dissect(raw)
		},
		"fanout": func(raw []byte) (*packet.Packet, error) {
			fr := &FanoutReceiver{}
			WithFanoutRegistry(registry)(fr)
			return fr.dissect(raw)
		},
	} {
		t.Run(name, func(t *testing.T) {
			pkt, err := decode([]byte{42})
			if err != nil {
				t.Fatal(err)
			}
			marker, err := pkt.First().Get("marker")
			if err != nil || marker != uint8(42) || pkt.Registry() != registry {
				t.Fatalf("marker=%v err=%v registry=%p", marker, err, pkt.Registry())
			}
		})
	}
}
