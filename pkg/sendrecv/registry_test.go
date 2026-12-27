package sendrecv

import (
	"testing"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
)

func TestDissectCapturedUsesRegistry(t *testing.T) {
	registry := packet.NewRegistry()
	registry.RegisterLayer("Custom", packet.NewLayerFactory("Custom", func() []fields.Field {
		return []fields.Field{fields.NewByteField("marker", 0)}
	}))
	pkt, err := dissectCaptured(registry, []byte{42}, func([]byte) (string, error) {
		return "Custom", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if pkt.Len() != 1 || pkt.First().Proto() != "Custom" {
		t.Fatalf("layers = %s", pkt)
	}
	marker, err := pkt.First().Get("marker")
	if err != nil || marker != uint8(42) {
		t.Fatalf("marker = %v, %v", marker, err)
	}
}
