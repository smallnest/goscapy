package reassembly

import (
	"testing"
	"time"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/layers"
	"github.com/smallnest/goscapy/pkg/packet"
)

func TestReassemblyWithRegistry(t *testing.T) {
	registry := packet.NewRegistry()
	registry.RegisterLayer("TCP", packet.NewLayerFactory("TCP", func() []fields.Field {
		return []fields.Field{fields.NewByteField("marker", 0)}
	}))
	r := New(WithTimeout(time.Second), WithRegistry(registry))
	defer r.Close()

	first := buildFragment("10.0.0.1", "10.0.0.2", 7, layers.IPProtoTCP, 0, true,
		[]byte{42, 1, 2, 3, 4, 5, 6, 7})
	if r.Submit(first) != nil {
		t.Fatal("first fragment completed reassembly")
	}
	second := buildFragment("10.0.0.1", "10.0.0.2", 7, layers.IPProtoTCP, 1, false,
		[]byte{8, 9, 10, 11, 12, 13, 14, 15})
	result := r.Submit(second)
	if result == nil {
		t.Fatal("reassembly returned nil")
	}
	tcp := result.GetLayer("TCP")
	if tcp == nil {
		t.Fatalf("missing TCP layer: %s", result)
	}
	marker, err := tcp.Get("marker")
	if err != nil || marker != uint8(42) {
		t.Fatalf("marker = %v, %v", marker, err)
	}
}
