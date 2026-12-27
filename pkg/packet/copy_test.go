package packet_test

import (
	"bytes"
	"net"
	"testing"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
)

type testMeta struct {
	Labels []string
	Data   []byte
}

type testCycle struct {
	Value   int
	Payload []byte
	Next    *testCycle
}

func TestLayerDeepCopyOwnsMutableValues(t *testing.T) {
	layer := packet.NewLayer("Test", []fields.Field{
		fields.NewMACField("mac", nil),
		fields.NewIPField("ip", nil),
		fields.NewStrField("payload", ""),
		fields.NewStrField("meta", ""),
	})

	mac := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	ip := net.IP{10, 0, 0, 1}
	payload := []byte{1, 2, 3}
	meta := testMeta{Labels: []string{"a", "b"}, Data: []byte{4, 5}}
	_ = layer.Set("mac", mac)
	_ = layer.Set("ip", ip)
	_ = layer.Set("payload", payload)
	_ = layer.Set("meta", meta)

	cp := layer.DeepCopy()
	if cp == layer {
		t.Fatal("DeepCopy returned the original layer")
	}
	if cp.FindField("payload") != layer.FindField("payload") {
		t.Fatal("field definitions should be shared")
	}

	cpMAC, _ := cp.Get("mac")
	cpMAC.(net.HardwareAddr)[0] = 0xAA
	cpIP, _ := cp.Get("ip")
	cpIP.(net.IP)[0] = 192
	cpPayload, _ := cp.Get("payload")
	cpPayload.([]byte)[0] = 9
	cpMeta, _ := cp.Get("meta")
	cpMeta.(testMeta).Labels[0] = "changed"
	cpMeta.(testMeta).Data[0] = 8

	origMAC, _ := layer.Get("mac")
	origIP, _ := layer.Get("ip")
	origPayload, _ := layer.Get("payload")
	origMeta, _ := layer.Get("meta")
	if !bytes.Equal(origMAC.(net.HardwareAddr), mac) {
		t.Fatal("modifying copied MAC changed original")
	}
	if !bytes.Equal(origIP.(net.IP), ip) {
		t.Fatal("modifying copied IP changed original")
	}
	if !bytes.Equal(origPayload.([]byte), []byte{1, 2, 3}) {
		t.Fatal("modifying copied payload changed original")
	}
	if got := origMeta.(testMeta); got.Labels[0] != "a" || got.Data[0] != 4 {
		t.Fatalf("modifying copied struct changed original: %#v", got)
	}

	mac[1] = 0xEE
	ip[1] = 99
	payload[1] = 7
	meta.Labels[1] = "origin"
	meta.Data[1] = 6

	cpMAC, _ = cp.Get("mac")
	cpIP, _ = cp.Get("ip")
	cpPayload, _ = cp.Get("payload")
	cpMeta, _ = cp.Get("meta")
	if cpMAC.(net.HardwareAddr)[1] != 0x11 {
		t.Fatal("modifying original MAC changed copy")
	}
	if cpIP.(net.IP)[1] != 0 {
		t.Fatal("modifying original IP changed copy")
	}
	if cpPayload.([]byte)[1] != 2 {
		t.Fatal("modifying original payload changed copy")
	}
	if got := cpMeta.(testMeta); got.Labels[1] != "b" || got.Data[1] != 5 {
		t.Fatalf("modifying original struct changed copy: %#v", got)
	}
}

func TestPacketDeepCopyOwnsLayersAndRegistry(t *testing.T) {
	lower := packet.NewLayer("Lower", []fields.Field{
		fields.NewByteField("kind", 0),
	})
	upper := packet.NewLayer("Upper", []fields.Field{
		fields.NewByteField("value", 0),
	})

	r := packet.NewRegistry()
	r.RegisterBinding("Upper", "Lower", "kind", uint16(42))
	pkt := r.NewFrom(lower, upper)
	cp := pkt.DeepCopy()

	if cp == pkt || cp.First() == pkt.First() || cp.Last() == pkt.Last() {
		t.Fatal("DeepCopy shared packet or layers")
	}
	cp.Sync()
	kind, _ := cp.First().Get("kind")
	if kind != uint16(42) {
		t.Fatalf("copied packet lost custom registry: kind = %v", kind)
	}
	origKind, _ := pkt.First().Get("kind")
	if origKind != uint8(0) {
		t.Fatalf("Sync on copy modified original: kind = %v", origKind)
	}

	if got := pkt.Copy(); got.First() != pkt.First() {
		t.Fatal("Copy should remain shallow")
	}
	if (*packet.Packet)(nil).DeepCopy() != nil {
		t.Fatal("nil Packet.DeepCopy should return nil")
	}
	if (*packet.Layer)(nil).DeepCopy() != nil {
		t.Fatal("nil Layer.DeepCopy should return nil")
	}
}

func TestLayerDeepCopyPreservesCyclesAndCopiesPointers(t *testing.T) {
	layer := packet.NewLayer("Cycle", []fields.Field{
		fields.NewStrField("meta", ""),
	})
	node := &testCycle{Value: 7, Payload: []byte{1, 2}}
	node.Next = node
	_ = layer.Set("meta", map[string]any{"node": node})

	cp := layer.DeepCopy()
	copiedValue, _ := cp.Get("meta")
	copiedNode := copiedValue.(map[string]any)["node"].(*testCycle)
	if copiedNode == node {
		t.Fatal("DeepCopy shared pointer value")
	}
	if copiedNode.Next != copiedNode {
		t.Fatal("DeepCopy did not preserve pointer cycle")
	}

	copiedNode.Value = 9
	copiedNode.Payload[0] = 8
	if node.Value != 7 || node.Payload[0] != 1 {
		t.Fatal("modifying copied pointer graph changed original")
	}
}
