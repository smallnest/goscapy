package packet

import (
	"bytes"
	"fmt"
	"net"
	"testing"

	"github.com/smallnest/goscapy/pkg/fields"
)

func TestParseFieldsEthernet(t *testing.T) {
	// Ethernet frame: dst=ff:ff:ff:ff:ff:ff, src=00:11:22:33:44:55, type=0x0800
	raw := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x08, 0x00,
	}

	l := NewLayer("Ethernet", []fields.Field{
		fields.NewMACField("dst", nil),
		fields.NewMACField("src", nil),
		fields.NewShortField("type", 0),
	})

	consumed, err := l.ParseFields(raw)
	if err != nil {
		t.Fatal(err)
	}
	if consumed != 14 {
		t.Fatalf("consumed = %d, want 14", consumed)
	}

	dst, _ := l.Get("dst")
	mac := dst.(net.HardwareAddr)
	if mac.String() != "ff:ff:ff:ff:ff:ff" {
		t.Errorf("dst = %v, want ff:ff:ff:ff:ff:ff", mac)
	}

	src, _ := l.Get("src")
	mac = src.(net.HardwareAddr)
	if mac.String() != "00:11:22:33:44:55" {
		t.Errorf("src = %v, want 00:11:22:33:44:55", mac)
	}

	etype, _ := l.Get("type")
	if etype.(uint16) != 0x0800 {
		t.Errorf("type = %#x, want 0x0800", etype)
	}
}

func TestParseFieldsEmptyInput(t *testing.T) {
	l := NewLayer("Test", []fields.Field{
		fields.NewByteField("a", 0),
	})

	consumed, err := l.ParseFields([]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if consumed != 0 {
		t.Errorf("consumed = %d, want 0 for empty input", consumed)
	}
}

func TestParseFieldsInsufficientData(t *testing.T) {
	l := NewLayer("Test", []fields.Field{
		fields.NewShortField("a", 0), // needs 2 bytes
	})

	_, err := l.ParseFields([]byte{0x01}) // only 1 byte
	if err == nil {
		t.Fatal("expected error for insufficient data")
	}
}

func TestParseFieldsMultipleFields(t *testing.T) {
	// Byte + Short + Int + MAC + IP = 1 + 2 + 4 + 6 + 4 = 17 bytes
	raw := []byte{
		0x42,       // byte
		0x12, 0x34, // short
		0x00, 0x00, 0x03, 0xe8, // int (1000)
		0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // MAC
		0xc0, 0xa8, 0x01, 0x01, // IP (192.168.1.1)
	}

	l := NewLayer("Test", []fields.Field{
		fields.NewByteField("a", 0),
		fields.NewShortField("b", 0),
		fields.NewIntField("c", 0),
		fields.NewMACField("d", nil),
		fields.NewIPField("e", nil),
	})

	consumed, err := l.ParseFields(raw)
	if err != nil {
		t.Fatal(err)
	}
	if consumed != 17 {
		t.Fatalf("consumed = %d, want 17", consumed)
	}

	a, _ := l.Get("a")
	if a.(uint8) != 0x42 {
		t.Errorf("a = %#x, want 0x42", a)
	}

	b, _ := l.Get("b")
	if b.(uint16) != 0x1234 {
		t.Errorf("b = %#x, want 0x1234", b)
	}

	c, _ := l.Get("c")
	if c.(uint32) != 1000 {
		t.Errorf("c = %d, want 1000", c)
	}

	d, _ := l.Get("d")
	mac := d.(net.HardwareAddr)
	if mac.String() != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("d = %v, want aa:bb:cc:dd:ee:ff", mac)
	}

	e, _ := l.Get("e")
	ip := e.(net.IP)
	if !ip.Equal(net.ParseIP("192.168.1.1")) {
		t.Errorf("e = %v, want 192.168.1.1", ip)
	}
}

func TestParseFieldsExtraData(t *testing.T) {
	// Parse should consume only the defined fields, leaving extra bytes.
	raw := []byte{
		0x42,       // byte field
		0xFF, 0xFF, // extra bytes
	}

	l := NewLayer("Test", []fields.Field{
		fields.NewByteField("a", 0),
	})

	consumed, err := l.ParseFields(raw)
	if err != nil {
		t.Fatal(err)
	}
	if consumed != 1 {
		t.Errorf("consumed = %d, want 1", consumed)
	}
}

func TestRegisterHeuristic(t *testing.T) {
	r := NewRegistry()
	// Register a heuristic for a test protocol.
	r.RegisterHeuristic("TestLower", "type", uint16(0x9999), "TestUpper")

	l := NewLayer("TestLower", []fields.Field{fields.NewShortField("type", 0x9999)})
	if got := resolveNextLayerSpec(r.specs["TestLower"], l); got != "TestUpper" {
		t.Fatalf("got %q", got)
	}
}

func TestRegisterHeuristicMultipleValues(t *testing.T) {
	r := NewRegistry()
	l := NewLayer("MultiProto", []fields.Field{fields.NewShortField("port", 80)})
	r.RegisterHeuristic("MultiProto", "port", uint16(80), "HTTP")
	r.RegisterHeuristic("MultiProto", "port", uint16(443), "HTTPS")
	for port, want := range map[uint16]string{80: "HTTP", 443: "HTTPS"} {
		_ = l.Set("port", port)
		if got := resolveNextLayerSpec(r.specs["MultiProto"], l); got != want {
			t.Errorf("port %d got %q want %q", port, got, want)
		}
	}
}

func TestRegisterTunnelPayload(t *testing.T) {
	r := NewRegistry()
	for _, name := range []string{"TunnelProto", "InnerProto"} {
		r.RegisterLayer(name, func() *Layer { return NewLayer(name, []fields.Field{fields.NewByteField("id", 0)}) })
	}
	r.RegisterTunnelPayload("TunnelProto", "InnerProto")
	pkt, err := r.DissectByProto([]byte{1, 2, 3}, "TunnelProto")
	if err != nil || pkt.String() != "TunnelProto / InnerProto / Raw" {
		t.Fatal(pkt, err)
	}
	if got, err := pkt.Build(); err != nil || !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatal(got, err)
	}
}

func TestRegisterDissector(t *testing.T) {
	r := NewRegistry()
	called := false
	fn := func(data []byte) (string, int, error) {
		called = true
		return "TestProto", 0, nil
	}
	r.RegisterDissector("TestProto", fn)

	d := r.Dissector("TestProto")
	if d == nil {
		t.Fatal("missing detector")
	}
	proto, skip, err := d([]byte{1, 2, 3})
	if err != nil || proto != "TestProto" || skip != 0 {
		t.Errorf("dissector: proto=%q, skip=%d, err=%v", proto, skip, err)
	}
	if !called {
		t.Error("DissectorFunc: not called")
	}
}

func TestDissectByProto(t *testing.T) {
	r := NewRegistry()
	// Register a simple layer and its dissector.
	r.RegisterLayer("StartLayer", func() *Layer {
		return NewLayer("StartLayer", []fields.Field{
			fields.NewByteField("x", 0),
		})
	})
	r.RegisterDissector("StartLayer", func(data []byte) (string, int, error) {
		if len(data) < 1 {
			return "", 0, fmt.Errorf("too short")
		}
		return "StartLayer", 0, nil
	})

	raw := []byte{0x42, 0xFF, 0xFF} // 1 byte for StartLayer + 2 extra → Raw
	pkt, err := r.DissectByProto(raw, "StartLayer")
	if err != nil {
		t.Fatal(err)
	}

	if pkt.Len() != 2 {
		t.Fatalf("got %d layers, want 2 (StartLayer + Raw)", pkt.Len())
	}
	if !pkt.HasLayer("StartLayer") {
		t.Error("missing StartLayer")
	}
	if !pkt.HasLayer("Raw") {
		t.Error("missing Raw layer for extra bytes")
	}
	load, err := pkt.GetLayer("Raw").Get("load")
	if err != nil || !bytes.Equal(load.([]byte), raw[1:]) {
		t.Fatalf("Raw load = %v, %v; want %x", load, err, raw[1:])
	}
	if got, err := pkt.Build(); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("Build = %x, %v; want %x", got, err, raw)
	}
}

func TestDissectByProtoUnknownProtocol(t *testing.T) {
	_, err := DissectByProto([]byte{1}, "NoSuchProto")
	if err == nil {
		t.Fatal("expected error for unknown protocol")
	}
}

func TestDissectByProtoEmptyInput(t *testing.T) {
	_, err := DissectByProto([]byte{}, "Ethernet")
	if err == nil {
		t.Fatal("expected error for empty input")
	}
}

func TestMaxTunnelDepth(t *testing.T) {
	r := NewRegistry()
	// Register two layers that reference each other in a tunnel loop.
	r.RegisterLayer("LoopA", func() *Layer {
		return NewLayer("LoopA", []fields.Field{
			fields.NewByteField("x", 0),
		})
	})
	r.RegisterLayer("LoopB", func() *Layer {
		return NewLayer("LoopB", []fields.Field{
			fields.NewByteField("y", 0),
		})
	})
	r.RegisterTunnelPayload("LoopA", "LoopB")
	r.RegisterTunnelPayload("LoopB", "LoopA")

	r.RegisterDissector("LoopA", func(data []byte) (string, int, error) {
		return "LoopA", 0, nil
	})

	// This should fail with max tunnel depth exceeded.
	_, err := r.DissectByProto([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, "LoopA")
	if err == nil {
		t.Fatal("expected error for max tunnel depth exceeded")
	}
}

func TestToUint64(t *testing.T) {
	tests := []struct {
		input any
		want  uint64
	}{
		{uint8(42), 42},
		{uint16(1000), 1000},
		{uint32(100000), 100000},
		{uint64(9999999999), 9999999999},
		{int(7), 7},
		{int32(-1), 18446744073709551615},
	}

	for _, tt := range tests {
		got := toUint64(tt.input)
		if got != tt.want {
			t.Errorf("toUint64(%v) = %d, want %d", tt.input, got, tt.want)
		}
	}

	// Non-integer types should return 0.
	if got := toUint64("hello"); got != 0 {
		t.Errorf("toUint64(string) = %d, want 0", got)
	}
	if got := toUint64(nil); got != 0 {
		t.Errorf("toUint64(nil) = %d, want 0", got)
	}
}

func TestParseFieldsConditional(t *testing.T) {
	inner := fields.NewByteField("opt", 0)
	cond := func(vals map[string]any) bool {
		return vals["hasOpt"] == uint8(1)
	}
	cf := fields.NewConditionalField(inner, cond)

	l := NewLayer("Test", []fields.Field{
		fields.NewByteField("hasOpt", 0),
		cf,
	})

	// With hasOpt=1, should parse both fields.
	raw := []byte{0x01, 0x42}
	consumed, err := l.ParseFields(raw)
	if err != nil {
		t.Fatal(err)
	}
	if consumed != 2 {
		t.Fatalf("consumed = %d, want 2 (with conditional active)", consumed)
	}

	opt, err := l.Get("opt")
	if err != nil {
		t.Fatal(err)
	}
	if opt.(uint8) != 0x42 {
		t.Errorf("opt = %#x, want 0x42", opt)
	}

	// With hasOpt=0, should skip the conditional field.
	l2 := NewLayer("Test", []fields.Field{
		fields.NewByteField("hasOpt", 0),
		cf,
	})
	raw2 := []byte{0x00}
	consumed2, err := l2.ParseFields(raw2)
	if err != nil {
		t.Fatal(err)
	}
	if consumed2 != 1 {
		t.Errorf("consumed = %d, want 1 (with conditional inactive)", consumed2)
	}
}

func TestIndependentHeuristicFields(t *testing.T) {
	r := NewRegistry()
	const proto = "DualPortTest"

	r.RegisterHeuristic(proto, "dport", uint16(10), "Destination")
	r.RegisterHeuristic(proto, "sport", uint16(20), "Source")
	l := NewLayer(proto, []fields.Field{fields.NewShortField("dport", 0), fields.NewShortField("sport", 0)})
	for _, tc := range []struct {
		src, dst uint16
		want     string
	}{{0, 10, "Destination"}, {20, 0, "Source"}, {10, 20, ""}, {20, 10, "Destination"}} {
		_ = l.Set("sport", tc.src)
		_ = l.Set("dport", tc.dst)
		if got := resolveNextLayerSpec(r.specs[proto], l); got != tc.want {
			t.Errorf("%d -> %d: got %q, want %q", tc.src, tc.dst, got, tc.want)
		}
	}
}

func TestDissectRequiresProgress(t *testing.T) {
	r := NewRegistry()
	const proto = "NoProgress"
	r.RegisterLayer(proto, func() *Layer { return NewLayer(proto, nil) })

	if _, err := r.DissectByProto([]byte{1}, proto); err == nil {
		t.Fatal("zero-length layer accepted")
	}
}
