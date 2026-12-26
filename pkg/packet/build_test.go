package packet

import (
	"bytes"
	"testing"

	"github.com/smallnest/goscapy/pkg/fields"
)

func TestRegisterBuildHook(t *testing.T) {
	called := false
	hook := func(pkt *Packet, layerIdx int, upperBytes []byte, buf []byte) (int, error) {
		called = true
		return 0, nil
	}

	// Register a hook for a test protocol.
	RegisterBuildHook("TestProto", hook)

	// Verify it can be looked up.
	h := lookupBuildHook("TestProto")
	if h == nil {
		t.Fatal("lookupBuildHook(TestProto) returned nil")
	}

	// Call it to verify it's the right hook.
	_, _ = h(nil, 0, nil, nil)
	if !called {
		t.Error("BuildHook: not called")
	}

	// Non-existent protocol should return nil.
	if lookupBuildHook("NoSuchProto") != nil {
		t.Error("expected nil for unregistered protocol")
	}

	// Clean up to avoid polluting other tests.
	delete(buildHooks, "TestProto")
}

func TestSerializeFieldsBasic(t *testing.T) {
	l := NewLayer("Test", []fields.Field{
		fields.NewByteField("a", 0),
		fields.NewShortField("b", 0),
	})

	_ = l.Set("a", uint8(0x42))
	_ = l.Set("b", uint16(0x1234))

	got, err := l.SerializeFields()
	if err != nil {
		t.Fatal(err)
	}

	expected := []byte{0x42, 0x12, 0x34}
	if len(got) != len(expected) {
		t.Fatalf("len = %d, want %d", len(got), len(expected))
	}
	for i, b := range got {
		if b != expected[i] {
			t.Errorf("byte %d = %#x, want %#x", i, b, expected[i])
		}
	}
}

func TestSerializeFieldsConditionalActive(t *testing.T) {
	inner := fields.NewByteField("opt", 0)
	cond := func(vals map[string]any) bool {
		return vals["hasOpt"] == uint8(1)
	}
	cf := fields.NewConditionalField(inner, cond)

	l := NewLayer("Test", []fields.Field{
		fields.NewByteField("hasOpt", 0),
		cf,
	})

	// Inactive: opt should not be serialized.
	got, err := l.SerializeFields()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Errorf("inactive conditional: len = %d, want 1", len(got))
	}

	// Active: opt should be serialized.
	_ = l.Set("hasOpt", uint8(1))
	// Note: NewLayer skips conditional field defaults when inactive.
	// We need to manually add the value when activating.
	l.values["opt"] = uint8(0xFF)

	got, err = l.SerializeFields()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Errorf("active conditional: len = %d, want 2", len(got))
	}
	if got[1] != 0xFF {
		t.Errorf("opt byte = %#x, want 0xFF", got[1])
	}
}

func TestBuildEmptyPacket(t *testing.T) {
	p := New()
	_, err := p.Build()
	if err == nil {
		t.Error("expected error for empty packet")
	}
}

func TestBuildFromOutOfRange(t *testing.T) {
	p := NewFrom(NewLayer("A", nil))
	_, err := p.BuildFrom(-1)
	if err == nil {
		t.Error("expected error for negative index")
	}
	_, err = p.BuildFrom(5)
	if err == nil {
		t.Error("expected error for out-of-range index")
	}
}

func TestBuildSingleLayer(t *testing.T) {
	l := NewLayer("Test", []fields.Field{
		fields.NewByteField("x", 0x42),
	})
	p := NewFrom(l)

	got, err := p.Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	if got[0] != 0x42 {
		t.Errorf("byte = %#x, want 0x42", got[0])
	}
}

func TestBuildMultipleLayers(t *testing.T) {
	l1 := NewLayer("L1", []fields.Field{
		fields.NewByteField("a", 0x11),
	})
	l2 := NewLayer("L2", []fields.Field{
		fields.NewByteField("b", 0x22),
	})
	l3 := NewLayer("L3", []fields.Field{
		fields.NewByteField("c", 0x33),
	})

	p := NewFrom(l1, l2, l3)
	got, err := p.Build()
	if err != nil {
		t.Fatal(err)
	}

	expected := []byte{0x11, 0x22, 0x33}
	if len(got) != len(expected) {
		t.Fatalf("len = %d, want %d", len(got), len(expected))
	}
	for i, b := range got {
		if b != expected[i] {
			t.Errorf("byte %d = %#x, want %#x", i, b, expected[i])
		}
	}
}

func TestBuildFromSkipLayer(t *testing.T) {
	l1 := NewLayer("L1", []fields.Field{
		fields.NewByteField("a", 0x11),
	})
	l2 := NewLayer("L2", []fields.Field{
		fields.NewByteField("b", 0x22),
	})

	p := NewFrom(l1, l2)

	got, err := p.BuildFrom(1)
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	if got[0] != 0x22 {
		t.Errorf("byte = %#x, want 0x22", got[0])
	}
}

func TestSerializeInto(t *testing.T) {
	l := NewLayer("Test", []fields.Field{
		fields.NewByteField("a", 0),
		fields.NewShortField("b", 0),
		fields.NewIntField("c", 0),
	})
	_ = l.Set("a", uint8(0x42))
	_ = l.Set("b", uint16(0x1234))
	_ = l.Set("c", uint32(0xAABBCCDD))

	buf := make([]byte, 7)
	n, err := l.SerializeInto(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != 7 {
		t.Fatalf("SerializeInto returned %d, want 7", n)
	}

	expected := []byte{0x42, 0x12, 0x34, 0xAA, 0xBB, 0xCC, 0xDD}
	for i, b := range buf {
		if b != expected[i] {
			t.Errorf("byte %d = %#x, want %#x", i, b, expected[i])
		}
	}
}

func TestBuildInto(t *testing.T) {
	l1 := NewLayer("L1", []fields.Field{
		fields.NewByteField("a", 0x11),
	})
	l2 := NewLayer("L2", []fields.Field{
		fields.NewShortField("b", 0x2233),
	})

	p := NewFrom(l1, l2)

	buf := make([]byte, 128)
	got, err := p.BuildInto(buf)
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}

	expected := []byte{0x11, 0x22, 0x33}
	for i, b := range got {
		if b != expected[i] {
			t.Errorf("byte %d = %#x, want %#x", i, b, expected[i])
		}
	}
}

func TestBuildFromInto(t *testing.T) {
	l1 := NewLayer("L1", []fields.Field{
		fields.NewByteField("a", 0x11),
	})
	l2 := NewLayer("L2", []fields.Field{
		fields.NewShortField("b", 0x2233),
	})

	p := NewFrom(l1, l2)

	buf := make([]byte, 128)
	got, err := p.BuildFromInto(1, buf)
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	if got[0] != 0x22 || got[1] != 0x33 {
		t.Errorf("got %x, want 2233", got)
	}
}

func TestBuildIntoMatchesBuild(t *testing.T) {
	l1 := NewLayer("L1", []fields.Field{
		fields.NewByteField("a", 0),
		fields.NewShortField("b", 0),
	})
	_ = l1.Set("a", uint8(0xAB))
	_ = l1.Set("b", uint16(0x1234))

	p := NewFrom(l1)

	buildOut, err := p.Build()
	if err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 128)
	intoOut, err := p.BuildInto(buf)
	if err != nil {
		t.Fatal(err)
	}

	if len(buildOut) != len(intoOut) {
		t.Fatalf("Build len=%d, BuildInto len=%d", len(buildOut), len(intoOut))
	}
	for i, b := range buildOut {
		if intoOut[i] != b {
			t.Errorf("byte %d: Build=%#x, BuildInto=%#x", i, b, intoOut[i])
		}
	}
}

func TestBuildIntoBounds(t *testing.T) {
	const proto = "TestBounds"
	RegisterBuildHook(proto, func(_ *Packet, index int, upper, buf []byte) (int, error) {
		if index != 1 || len(buf) != 1 || !bytes.Equal(upper, []byte{0x22, 0x33}) {
			t.Fatalf("hook index %d, size %d, upper %x", index, len(buf), upper)
		}
		buf[0] = 0x11
		return 1, nil
	})
	t.Cleanup(func() { delete(buildHooks, proto) })
	p := NewFrom(
		NewLayer("Skipped", []fields.Field{fields.NewByteField("a", 0x99)}),
		NewLayer(proto, []fields.Field{fields.NewByteField("b", 0)}),
		NewLayer("Payload", []fields.Field{fields.NewShortField("c", 0x2233)}),
	)
	for start := range 2 {
		build := p.BuildInto
		if start == 1 {
			build = func(buf []byte) ([]byte, error) { return p.BuildFromInto(1, buf) }
		}
		want := []byte{0x99, 0x11, 0x22, 0x33}[start:]
		short := bytes.Repeat([]byte{0xee}, len(want)-1)
		original := bytes.Clone(short)
		if _, err := build(short[:len(short):len(short)]); err == nil || !bytes.Equal(short, original) {
			t.Fatalf("start %d, short buffer %x, error %v", start, short, err)
		}
		for _, buf := range [][]byte{make([]byte, 0, len(want)), bytes.Repeat([]byte{0xee}, 16)} {
			got, err := build(buf)
			if err != nil || !bytes.Equal(got, want) || &got[0] != &buf[:cap(buf)][0] {
				t.Fatalf("start %d: got %x, want %x, error %v", start, got, want, err)
			}
			if len(buf) > len(want) && !bytes.Equal(buf[len(want):], bytes.Repeat([]byte{0xee}, len(buf)-len(want))) {
				t.Fatal("wrote beyond packet")
			}
		}
	}
}

func TestBuildHookDependencies(t *testing.T) {
	const lower, upper = "TestLower", "TestUpper"
	RegisterBuildHook(lower, func(pkt *Packet, i int, _, buf []byte) (int, error) {
		buf[0] = 0x5a
		return 1, pkt.Layers()[i].Set("derived", buf[0])
	})
	RegisterBuildHook(upper, func(pkt *Packet, i int, _, buf []byte) (int, error) {
		v, _ := pkt.Layers()[i-1].Get("derived")
		buf[0] = v.(uint8)
		return 1, nil
	})
	t.Cleanup(func() { delete(buildHooks, lower); delete(buildHooks, upper) })
	p := NewFrom(NewLayer(lower, []fields.Field{fields.NewByteField("derived", 0)}),
		NewLayer(upper, []fields.Field{fields.NewByteField("value", 0)}))
	if got, err := p.Build(); err != nil || !bytes.Equal(got, []byte{0x5a, 0x5a}) {
		t.Fatalf("upper hook did not see derived field: %x, %v", got, err)
	}
}

func BenchmarkBuildAlloc(b *testing.B) {
	l := NewLayer("Bench", []fields.Field{
		fields.NewByteField("a", 0x42),
		fields.NewShortField("b", 0x1234),
		fields.NewShortField("c", 0),
		fields.NewIntField("d", 0xAABBCCDD),
	})
	p := NewFrom(l)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := p.Build()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildIntoAlloc(b *testing.B) {
	l := NewLayer("Bench", []fields.Field{
		fields.NewByteField("a", 0x42),
		fields.NewShortField("b", 0x1234),
		fields.NewShortField("c", 0),
		fields.NewIntField("d", 0xAABBCCDD),
	})
	p := NewFrom(l)
	buf := make([]byte, 128)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := p.BuildInto(buf)
		if err != nil {
			b.Fatal(err)
		}
	}
}
